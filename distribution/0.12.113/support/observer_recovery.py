#!/usr/bin/env python3
"""Snapshot, independently verify and restore the portable activity database.

The parent never interprets SQLite as root. The worker folds bounded pending
events into a private copy. The validator reads only a root-owned pinned copy.
No raw logs, live sidecars or time-limited account maps are recovery inputs.
"""
from contextlib import contextmanager
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import tarfile
import tempfile
from uuid import UUID

VERSION = '0.2.0'
USER = 'vpnplatform-activity'
CHECKER = 'vpnplatform-backup-check'
STAGING = Path('/run/pauk-observer-snapshots')
CODE = 'usr/local/share/pauk-subscription-activity'
CONFIG = CODE + '/config.json'
DATA = 'var/lib/pauk-subscription-activity-v2'
DATABASE = DATA + '/activity.sqlite3'
MAP = 'var/lib/pauk-subscription-activity-map'
LOGS = 'var/lib/pauk-subscription-activity-logs'
ENV = 'etc/vpn-platform/observer-v2/observer.env'
UNITS = 'etc/systemd/system/'
DROPIN = UNITS + 'vpn-platform-managed-backup.service.d/observer.conf'
SYSUSERS = 'etc/sysusers.d/vpn-platform-subscription-activity.conf'
ROTATE = 'etc/logrotate.d/vpn-platform-subscription-activity'
INSTALLED = 'usr/local/libexec/vpn-platform/observer_recovery.py'
PROGRAMS = tuple(CODE + '/' + n for n in
                 ('common.py', 'service.py', 'account_map.py', 'snapshot.py', 'activity.js'))
FILES = (*PROGRAMS, CONFIG, SYSUSERS, ROTATE, DROPIN, ENV, INSTALLED,
         UNITS + 'vpn-platform-subscription-activity.service',
         UNITS + 'vpn-platform-subscription-account-map.service',
         UNITS + 'vpn-platform-subscription-account-map.timer')
EXTRA = (CODE, *PROGRAMS, CONFIG, SYSUSERS, ROTATE)
REQUIRED = (CODE, *FILES, DATA, DATABASE)
INDICATORS = (CODE, DATA, MAP, LOGS, DROPIN, SYSUSERS, ROTATE, ENV, *FILES[-3:])
TABLES = ('meta', 'offsets', 'identity', 'observations', 'direct')
LIMIT = 256 << 20
HEX = re.compile(r'[a-f0-9]{64}')
CLEAN_ENV = {'LANG': 'C.UTF-8', 'PATH': '/usr/bin:/bin'}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate observer metadata')
        result[key] = value
    return result


def parents(path):
    require(path.is_absolute() and path.resolve() == path, 'Unexpected activity directory')
    for p in (*reversed(path.parents), path):
        s = p.lstat()
        require(stat.S_ISDIR(s.st_mode) and not s.st_uid and not s.st_mode & 0o022,
                'Unprotected activity directory')


def regular(path, maximum, *, uid=0):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    stream = os.fdopen(fd, 'rb')
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == uid
                and not s.st_mode & 0o7022 and 0 < s.st_size <= maximum,
                'Invalid activity recovery file')
        return stream
    except BaseException:
        stream.close()
        raise


def read(path, maximum):
    parents(path.parent)
    with regular(path, maximum) as f:
        data = f.read(maximum + 1)
        require(len(data) <= maximum, 'Oversized recovery input')
        return data


def checksum(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_config(raw):
    fields = {'schema', 'purpose', 'nonce', 'tenant_id', 'key_sha256', 'port',
              'data_directory', 'map_directory', 'log_directory'}
    v = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(v, dict) and set(v) == fields and type(v['schema']) is int
            and v['schema'] == 1 and v['purpose'] == 'pauk-subscription-activity-v2'
            and type(v['port']) is int and 1024 <= v['port'] <= 65535
            and re.fullmatch('[a-f0-9]{48}', v['nonce']) and HEX.fullmatch(v['key_sha256'])
            and str(UUID(v['tenant_id'])) == v['tenant_id'], 'Invalid activity configuration')
    return v


def configuration(root):
    raw = read(root / CONFIG, 16384)
    v = validate_config(raw)
    for key, path in [('data_directory', DATA), ('map_directory', MAP), ('log_directory', LOGS)]:
        require(v[key] == str(root / path), 'Activity installation paths changed')
    return raw, v


def inputs(root):
    if not any(os.path.lexists(root / p) for p in INDICATORS):
        return ()
    parents(root / CODE)
    require(stat.S_IMODE((root / CODE).stat().st_mode) == 0o755, 'Invalid observer program directory')
    for name in FILES:
        path = root / name
        parents(path.parent)
        with regular(path, 8 << 20) as f:
            mode = stat.S_IMODE(os.fstat(f.fileno()).st_mode)
            require(mode == (0o600 if name in (ENV, INSTALLED) else 0o644),
                    'Unexpected activity installation permissions')
    configuration(root)
    return EXTRA


def identities(source_user, validator):
    reader, checker = pwd.getpwnam(source_user), pwd.getpwnam(validator)
    require(reader.pw_uid and reader.pw_gid and checker.pw_uid and checker.pw_gid
            and reader.pw_uid != checker.pw_uid
            and checker.pw_gid not in os.getgrouplist(reader.pw_name, reader.pw_gid),
            'Activity snapshot and checker need separate identities')
    return reader, checker


@contextmanager
def temporary(staging):
    parents(staging.parent)
    if not os.path.lexists(staging):
        staging.mkdir(mode=0o711)
        staging.chmod(0o711)
    parents(staging)
    require(stat.S_IMODE(staging.stat().st_mode) == 0o711, 'Invalid snapshot runtime permissions')
    with tempfile.TemporaryDirectory(prefix='activity-', dir=staging) as tmp:
        path = Path(tmp)
        path.chmod(0o711)
        yield path


def run(account, command, timeout):
    with tempfile.TemporaryFile(dir=command[0]) as out:
        p = subprocess.run(['/usr/bin/python3', '-I', '-B', *command[1:]], cwd='/',
                           user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                           env=CLEAN_ENV, stdin=subprocess.DEVNULL, stdout=out,
                           stderr=subprocess.DEVNULL, timeout=timeout, umask=0o077)
        require(p.returncode == 0, 'Activity copy or independent check failed')
        out.seek(0)
        raw = out.read(4097)
        require(len(raw) <= 4096, 'Oversized activity status')
        return raw


CHECK = r'''
import json, math, os, resource, sqlite3, sys, time
from pathlib import Path
from contextlib import closing
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
resource.setrlimit(resource.RLIMIT_CPU, (25, 25))
resource.setrlimit(resource.RLIMIT_AS, (384<<20, 384<<20))
if os.geteuid()==0:raise ValueError()
names = ('meta', 'offsets', 'identity', 'observations', 'direct')
deadline = time.monotonic() + 20
with closing(sqlite3.connect(Path(sys.argv[1]).as_uri()+'?mode=ro&immutable=1', uri=True)) as db:
    db.execute('PRAGMA trusted_schema=OFF')
    db.set_progress_handler(lambda: int(time.monotonic()>deadline), 1000)
    if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:raise ValueError()
    if set(db.execute("SELECT type,name FROM sqlite_master WHERE type!='index'"))!={('table',n) for n in names}:raise ValueError()
    if db.execute('SELECT singleton,tenant_id FROM identity').fetchall()!=[(1,sys.argv[2])]:raise ValueError()
    start, = db.execute("SELECT value FROM meta WHERE key='started_at'").fetchone()
    if not math.isfinite(start) or not 0 < start <= time.time()+60:raise ValueError()
    db.execute('SELECT file,position FROM offsets LIMIT 0')
    db.execute('SELECT fingerprint,native,origin,first,last,account FROM observations LIMIT 0')
    db.execute('SELECT account,origin,first,last FROM direct LIMIT 0')
    counts={n:db.execute('SELECT count(*) FROM '+n).fetchone()[0] for n in names}
    if counts['offsets']!=0:raise ValueError()
    print(json.dumps(counts))
'''


def validate(path, tenant, checker):
    os.chown(path, 0, checker.pw_gid)
    path.chmod(0o640)
    raw = run(checker, [path.parent, '-c', CHECK, str(path), tenant], 30)
    counts = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(counts, dict) and set(counts) == set(TABLES)
            and all(type(n) is int and n >= 0 for n in counts.values()), 'Invalid activity counts')
    return counts


def copy(source, output, size):
    require(0 < size <= LIMIT, 'Invalid activity snapshot size')
    total, sha = 0, hashlib.sha256()
    while chunk := source.read(1 << 20):
        total += len(chunk)
        require(total <= size, 'Growing activity snapshot')
        output.write(chunk)
        sha.update(chunk)
    require(total == size, 'Truncated activity snapshot')
    return sha.hexdigest()


def add(archive, root, *, staging=STAGING, source_user=USER, validator=CHECKER):
    reader, checker = identities(source_user, validator)
    raw, cfg = configuration(root)
    parents((root / DATA).parent)
    info = (root / DATA).lstat()
    require(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
            == (reader.pw_uid, reader.pw_gid, 0o750), 'Unexpected activity data directory')
    with temporary(staging) as job:
        export = job / 'out'
        export.mkdir(mode=0o700)
        os.chown(export, reader.pw_uid, reader.pw_gid)
        result = export / 'copy.sqlite3'
        run(reader, [job, str(root / CODE / 'snapshot.py'), '--config', str(root / CONFIG),
                     '--output', str(result)], 90)
        trusted = job / 'verified.sqlite3'
        with regular(result, LIMIT, uid=reader.pw_uid) as src, trusted.open('xb') as dst:
            s = os.fstat(src.fileno())
            require(stat.S_IMODE(s.st_mode) == 0o600, 'Unexpected worker snapshot permissions')
            digest = copy(src, dst, s.st_size)
        counts = validate(trusted, cfg['tenant_id'], checker)
        require(configuration(root)[0] == raw, 'Activity configuration changed during backup')
        for name, mode in ((DATA, 0o750), (DATABASE, 0o640)):
            meta = tarfile.TarInfo(name)
            meta.uid, meta.gid = reader.pw_uid, reader.pw_gid
            meta.uname = meta.gname = USER
            meta.mode, meta.mtime = mode, int(s.st_mtime)
            if name == DATA:
                meta.type = tarfile.DIRTYPE
                archive.addfile(meta)
            else:
                meta.size = s.st_size
                with trusted.open('rb') as stream:
                    archive.addfile(meta, stream)
        return {'version': VERSION, 'tenant_id': cfg['tenant_id'], 'configuration_sha256': checksum(raw),
                'database_sha256': digest, 'counts': counts, 'directory_member': DATA,
                'directory_mode': 0o750, 'restore_user': USER, 'restore_group': USER,
                'validation_user': CHECKER}


def check_report(report):
    required = {'version', 'tenant_id', 'configuration_sha256', 'database_sha256', 'counts',
                'directory_member', 'directory_mode', 'restore_user', 'restore_group', 'validation_user'}
    require(isinstance(report, dict) and set(report) == required and report['version'] == VERSION
            and report['directory_member'] == DATA and report['directory_mode'] == 0o750
            and report['restore_user'] == report['restore_group'] == USER
            and report['validation_user'] == CHECKER and HEX.fullmatch(report['configuration_sha256'])
            and HEX.fullmatch(report['database_sha256']) and str(UUID(report['tenant_id'])) == report['tenant_id']
            and isinstance(report['counts'], dict) and set(report['counts']) == set(TABLES)
            and all(type(n) is int and n >= 0 for n in report['counts'].values()),
            'Unsupported observer recovery report')


@contextmanager
def checked_payload(packet, report, required, staging, validator, source_user):
    check_report(report)
    _, checker = identities(source_user, validator)
    require(isinstance(required, (list, tuple)) and set(REQUIRED) <= set(required)
            and len(required) == len(set(required)), 'Missing observer recovery contract')
    with temporary(staging) as job:
        snapshot = job / 'activity.sqlite3'
        seen = set()
        with tarfile.open(packet, 'r|gz') as archive:
            for item in archive:
                name = item.name
                if name.startswith((DATA + '/', MAP + '/', LOGS + '/', 'var/lib/pauk-subscription-activity/')):
                    require(name == DATABASE, 'Unexpected activity state in archive')
                if name in REQUIRED:
                    require(name not in seen, 'Duplicate observer recovery member')
                    seen.add(name)
                    if name in (DATA, DATABASE):
                        require(item.uname == item.gname == USER, 'Unexpected database owner')
                        if name == DATA:
                            require(item.isdir() and item.mode == 0o750, 'Invalid restored activity directory')
                        else:
                            require(item.isfile() and item.mode == 0o640 and 0 < item.size <= LIMIT,
                                    'Invalid restored activity database')
                            with archive.extractfile(item) as src, snapshot.open('xb') as dst:
                                require(copy(src, dst, item.size) == report['database_sha256'],
                                        'Activity snapshot checksum mismatch')
                    elif name == CODE:
                        require(item.isdir() and item.uid == 0 and item.mode == 0o755, 'Invalid observer program directory')
                    else:
                        require(item.isfile() and item.uid == 0 and 0 < item.size <= 8 << 20
                                and item.mode == (0o600 if name in (ENV, INSTALLED) else 0o644),
                                'Invalid observer installation member')
                        if name == CONFIG:
                            require(item.size <= 16384, 'Invalid activity configuration size')
                            with archive.extractfile(item) as src:
                                raw = src.read(16385)
                            require(checksum(raw) == report['configuration_sha256']
                                    and validate_config(raw)['tenant_id'] == report['tenant_id'],
                                    'Activity configuration differs from snapshot')
                archive.members.clear()
        require(seen == set(REQUIRED), 'Activity installation is incomplete')
        counts = validate(snapshot, report['tenant_id'], checker)
        require(counts == report['counts'], 'Restored activity counts differ')
        yield snapshot, counts


def verify_archive(archive_path, expected, required, *, staging=STAGING, validator=CHECKER, source_user=USER):
    with checked_payload(archive_path, expected, required, staging, validator, source_user) as (_, counts):
        return counts


def new_root_file(path, data, gid, mode):
    parents(path.parent)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        f.flush()
        os.fchown(fd, 0, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def fresh_directories(root, config, account):
    # Existing client data is never replaced. Provision only empty state on a
    # stopped, restored installation. Account mappings come from its own PG.
    base = root / 'var/lib'
    parents(base)
    marker = root / MAP / '.pauk-owner.json'
    event = root / LOGS / 'events.log'
    wanted = {'purpose': 'pauk-subscription-activity-map-directory-v2',
              'nonce': config['nonce'], 'path': str(root / MAP)}
    for name, uid, allowed in ((DATA, account.pw_uid, set()), (MAP, 0, {marker}), (LOGS, 0, {event})):
        path = root / name
        if not os.path.lexists(path):
            continue
        s = path.lstat()
        require(stat.S_ISDIR(s.st_mode) and (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode))
                == (uid, account.pw_gid, 0o750) and set(path.iterdir()) <= allowed,
                'Restore requires empty, stopped observer state')
    if os.path.lexists(marker):
        s = marker.lstat()
        require(s.st_gid == account.pw_gid and stat.S_IMODE(s.st_mode) == 0o644
                and json.loads(read(marker, 1024), object_pairs_hook=unique) == wanted,
                'Activity map belongs to a different installation')
    if os.path.lexists(event):
        s = event.lstat()
        require(stat.S_ISREG(s.st_mode) and not s.st_uid and s.st_gid == account.pw_gid
                and s.st_nlink == 1 and not s.st_size and stat.S_IMODE(s.st_mode) == 0o640,
                'Restore would overwrite application events')
    for name, uid in ((MAP, 0), (LOGS, 0), (DATA, account.pw_uid)):
        path = root / name
        if not os.path.lexists(path):
            path.mkdir(mode=0o700)
            path.chmod(0o750)
            os.chown(path, uid, account.pw_gid)
    if not os.path.lexists(marker):
        new_root_file(marker, json.dumps(wanted, sort_keys=True).encode(), account.pw_gid, 0o644)
    if not os.path.lexists(event):
        new_root_file(event, b'', account.pw_gid, 0o640)
    sync(root / MAP)
    sync(root / LOGS)
    sync(base)


def restore(checkpoint, manifest_sha256, *, root=Path('/'), staging=STAGING, source_user=USER, validator=CHECKER):
    """Restore SQLite only after the independent digest and original config agree."""
    parents(checkpoint)
    raw = read(checkpoint / 'manifest.json', 2 << 20)
    require(HEX.fullmatch(manifest_sha256) and checksum(raw) == manifest_sha256,
            'Use the digest from the verified independent receipt')
    m = json.loads(raw, object_pairs_hook=unique)
    require(m['schema_version'] == 2 and m['role'] == 'control-plane' and m['status'] == 'verified'
            and m['id'] == checkpoint.name, 'Only a verified native checkpoint can be restored')
    report = m['components']['subscription_activity']
    check_report(report)
    packet = checkpoint / 'configuration.tgz'
    integrity = m['files'][packet.name]
    with regular(packet, 64 << 30) as f:
        sha = hashlib.sha256()
        while chunk := f.read(1 << 20):
            sha.update(chunk)
        require(sha.hexdigest() == integrity['sha256'] and f.tell() == integrity['size_bytes'],
                'Archive differs from the verified manifest')
    account, _ = identities(source_user, validator)
    require(inputs(root), 'Restore installation files first')
    cfg_raw, config = configuration(root)
    require(report['tenant_id'] == config['tenant_id'] and checksum(cfg_raw) == report['configuration_sha256'],
            'Snapshot was not produced by this installation')
    with checked_payload(packet, report, m['required_companion_members'], staging, validator, source_user) as (source, counts):
        fresh_directories(root, config, account)
        with tempfile.TemporaryDirectory(dir=root / 'var/lib', prefix='.pauk-activity-') as name:
            path = Path(name) / 'ready'
            with source.open('rb') as src, path.open('xb') as dst:
                require(copy(src, dst, source.stat().st_size) == report['database_sha256'],
                        'Activity snapshot changed during restore')
                dst.flush()
                os.fchown(dst.fileno(), account.pw_uid, account.pw_gid)
                os.fchmod(dst.fileno(), 0o640)
                os.fsync(dst.fileno())
            require(not any((root / DATA).iterdir()), 'Activity state changed while restoring')
            # link never replaces an existing path, even if a service starts.
            os.link(path, root / DATABASE, follow_symlinks=False)
            path.unlink()
            sync(root / DATA)
    return {'status': 'restored', 'counts': counts, 'account_refresh_required': True}


def main():
    parser = argparse.ArgumentParser(description='Restore activity history on a stopped clean installation')
    parser.add_argument('--checkpoint', type=Path, required=True)
    parser.add_argument('--manifest-sha256', required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0, 'Root is required')
    os.umask(0o077)
    for service in ('vpn-platform-subscription-activity', 'vpn-platform-subscription-account-map',
                    'vpn-platform-subscription-account-map.timer'):
        state = subprocess.check_output(['systemctl', 'show', service, '-p', 'ActiveState', '--value'],
                                        timeout=10, text=True).strip()
        require(state == 'inactive', 'Stop the subscription observer and its mapper before restoring')
    print(json.dumps(restore(args.checkpoint, args.manifest_sha256)))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise SystemExit('Activity restore failed. Check the checkpoint, installation identity and empty target.') from None
