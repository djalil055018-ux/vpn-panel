"""Read the 0.1.1 source without switching traffic or opening SQLite as root."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import tempfile
import time
from uuid import UUID

SCRATCH = Path('var/lib/pauk-activity-staging')
OUTPUT = Path('var/lib/pauk-activity-migration')
DB = 'activity.sqlite3'
NOTE = 'receipt.json'
PROGRAMS = ('support/observer_legacy.py', 'observer/common.py', 'observer/service.py', 'observer/snapshot.py')
WRITERS = ('pauk-subscription-activity.service', 'pauk-subscription-account-map.service',
           'pauk-subscription-account-map.timer', 'nginx.service')


def need(value):
    if not value:
        raise ValueError('Legacy observation staging is incomplete')


def stopped(units=WRITERS):
    for unit in units:
        result = subprocess.run(['systemctl', 'show', '-pActiveState', '-pLoadState', unit],
                                capture_output=True, timeout=12, check=True, text=True)
        if set(result.stdout.splitlines()) != {'ActiveState=inactive', 'LoadState=loaded'}:
            raise RuntimeError('Staging requires offline writers. Use check-legacy for a rehearsal.')


def write_programs(job, rec, release, manifest):
    # The release checkout may be under /root. Copy only the pinned programs
    # needed by the two unprivileged processes, never the active configuration.
    for name in PROGRAMS:
        target = job/name
        target.parent.mkdir(exist_ok=True)
        target.parent.chmod(0o755)
        raw = rec.read(release/name, 1 << 20)
        need(rec.checksum(raw) == manifest['distribution/0.12.113/'+name])
        rec.new_root_file(target, raw, 0, 0o644)


def clone(source, destination, digests, account):
    # Caller still owns the entire branch until the last chown.
    destination.mkdir(mode=0o700)
    (destination/'logs').mkdir(mode=0o700)
    for name, digest in digests.items():
        dest = destination/name
        h = hashlib.sha256()
        with (source/name).open('rb') as src, dest.open('xb') as dst:
            while chunk := src.read(1 << 20):
                h.update(chunk)
                dst.write(chunk)
            need(h.hexdigest() == digest)
            dst.flush()
            os.fchmod(dst.fileno(), 0o600)
            os.fchown(dst.fileno(), account.pw_uid, account.pw_gid)
    for directory in (destination/'logs', destination):
        os.chown(directory, account.pw_uid, account.pw_gid)


def run_once(job, capture, digests, account, rec, tenant, as_of, label, *, v2=False):
    with tempfile.TemporaryDirectory(dir=job, prefix=label) as temp:
        sandbox = Path(temp)
        src, out = sandbox/'inputs', sandbox/'output'
        clone(capture, src, digests, account)
        out.mkdir(mode=0o700)
        os.chown(out, account.pw_uid, account.pw_gid)
        sandbox.chmod(0o711)
        target = out/DB
        args = [job, str(job/PROGRAMS[0]), str(src), str(target), tenant, str(as_of)]
        if v2:
            args.append('--source-v2')
        data = rec.run(account, args, 80)
        report = json.loads(data, object_pairs_hook=rec.unique)
        need(set(report) == {'database_sha256', 'counts', 'input_sha256', 'logs', 'log_rows', 'fresh_map', 'wal','started_at'})
        need(type(report['started_at']) in (int, float) and 0 < report['started_at'] <= as_of + 60)
        need(type(report['fresh_map']) is bool and type(report['wal']) is bool)
        need(type(report['logs']) is int and 1 <= report['logs'] <= 16)
        need(type(report['log_rows']) is int and report['log_rows'] >= 0)
        # Pin the complete worker output in a root-owned inode before a
        # different uid checks it. No worker may edit the published path.
        trusted = job/(label+'.sqlite3')
        with rec.regular(target, rec.LIMIT, uid=account.pw_uid) as stream, trusted.open('xb') as dst:
            info = os.fstat(stream.fileno())
            need(stat.S_IMODE(info.st_mode) == 0o600)
            digest = rec.copy(stream, dst, info.st_size)
            need(os.fstat(stream.fileno()).st_ctime_ns == info.st_ctime_ns)
        need(digest == report['database_sha256'])
        return trusted, report


def encoding(data):
    return (json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n').encode()


def saved(folder, note, rec):
    rec.parents(folder)
    need(stat.S_IMODE(folder.stat().st_mode) == 0o700 and folder.stat().st_gid == 0)
    need({p.name for p in folder.iterdir()} == {DB, NOTE})
    for name in (DB, NOTE):
        info = (folder/name).lstat()
        need(stat.S_IMODE(info.st_mode) == 0o600 and info.st_gid == 0)
    need(rec.read(folder/NOTE, 4096) == encoding(note))
    with rec.regular(folder/DB, rec.LIMIT) as stream:
        digest = hashlib.sha256()
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
        need(digest.hexdigest() == note['database_sha256'])


def persist(parent, trusted, note, rec, rename_new, confirm):
    rec.parents(parent.parent)
    if not os.path.lexists(parent):
        parent.mkdir(mode=0o700)
        rec.sync(parent.parent)
    rec.parents(parent)
    need(stat.S_IMODE(parent.stat().st_mode) == 0o700 and parent.stat().st_gid == 0)
    folder = parent/note['input_sha256']
    if os.path.lexists(folder):
        saved(folder, note, rec)
        confirm()
        return False
    # A complete immutable pair of receipt and DB appears at once. No update
    # of a previous directory, including an apparently empty one, is allowed.
    with tempfile.TemporaryDirectory(dir=parent, prefix='.preparing-') as name:
        pending = Path(name)/'history'
        pending.mkdir(mode=0o700)
        with rec.regular(trusted, rec.LIMIT) as src, (pending/DB).open('xb') as dst:
            need(rec.copy(src, dst, os.fstat(src.fileno()).st_size) == note['database_sha256'])
            dst.flush()
            os.fsync(dst.fileno())
        rec.new_root_file(pending/NOTE, encoding(note), 0, 0o600)
        rec.sync(pending)
        saved(pending, note, rec)
        confirm()
        rename_new(pending, folder)
        rec.sync(parent)
        saved(folder, note, rec)
    return True


def rebuild(job, capture, original, key, worker, checker, rec, tenant, previous, *, v2=False):
    as_of = time.time()
    if previous is not None and os.path.lexists(previous):
        # A retry must reproduce the original decision on mapping freshness.
        rec.parents(previous)
        note = json.loads(rec.read(previous/NOTE, 4096), object_pairs_hook=rec.unique)
        need(note['input_sha256'] == key and note['tenant_id'] == tenant)
        need(type(note['captured_at']) is float and 0 < note['captured_at'] <= as_of + 60)
        as_of = note['captured_at']
    options = {'v2': True} if v2 else {}
    trusted, result = run_once(job, capture, original.digests, worker, rec, tenant, as_of, 'first', **options)
    need(result['input_sha256'] == key)
    # Each process consumes its own copy of the exact root-owned input bytes.
    _, second = run_once(job, capture, original.digests, checker, rec, tenant, as_of, 'second', **options)
    need(result == second)
    counts = rec.validate(trusted, tenant, checker)
    need(counts == result['counts'] and counts['meta'] == counts['identity'] == 1 and counts['offsets'] == 0)
    return trusted, result, as_of


def stage(rec, inputs, release, manifest, rename_new, tenant, *, publish=False,
          root=Path('/'), reader_name=None, checker_name=None, require_stopped=stopped):
    need(os.geteuid() == 0 and shutil.rmtree.avoids_symlink_attacks)
    need(isinstance(tenant, str) and str(UUID(tenant)) == tenant)
    rec.parents(root/'var/lib')
    worker, checker = rec.identities(reader_name or rec.USER, checker_name or rec.CHECKER)
    web = pwd.getpwnam('www-data')
    need(web.pw_uid not in (0, worker.pw_uid, checker.pw_uid))
    original = inputs.Inputs(root/inputs.STATE, root/inputs.LOGS, worker, nginx_uid=web.pw_uid)
    if publish:
        require_stopped()
    with rec.temporary(root/SCRATCH) as job:
        write_programs(job, rec, release, manifest)
        capture = job/'original'
        capture.mkdir(mode=0o700)
        key = original.capture(capture)
        need(rec.HEX.fullmatch(key))
        original.confirm()

        def confirm():
            if publish:
                require_stopped()
            original.confirm()

        trusted, result, as_of = rebuild(job, capture, original, key, worker, checker, rec, tenant,
                                         root/OUTPUT/key if publish else None)
        confirm()
        changed = False
        if publish:
            note = {'schema':1, 'purpose':'pauk-legacy-observer-stage', 'captured_at':as_of,
                    'tenant_id':tenant, 'source':'0.1.1', 'version':rec.VERSION, **result}
            changed = persist(root/OUTPUT, trusted, note, rec, rename_new, confirm)
            result['legacy_history'] = key + '.' + rec.checksum(encoding(note))
        return {'status':'staged' if publish else 'compatible', 'changed':changed, 'activated':False,
                'version':rec.VERSION, 'independently_rebuilt':True, **result}
