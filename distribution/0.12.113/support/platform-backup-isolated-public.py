#!/usr/bin/env python3
"""Protected local snapshots and isolated restore verification. Never restores production."""
import argparse
import base64
import grp
import io
import pwd
import datetime as dt
import fcntl
import hashlib
import gc
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import Request,build_opener,HTTPRedirectHandler
import uuid

ROOT=Path('/var/backups/vpn-platform/managed')
STATUS=Path('/var/lib/vpn-platform/operations')
LOCK=Path('/run/lock/vpn-platform-backup.lock')
ID=re.compile(r'^\d{8}T\d{6}Z-[0-9a-f]{8}$')
VERIFY_DB=re.compile(r'^vpn_restore_verify_[0-9a-f]{16}$')
class BackupError(Exception):pass
class BackupReportError(BackupError):pass
# BEGIN ROOT-REVIEW-REQUIRED PERSISTENT TRANSACTION INTERLOCK
PENDING_WEB_TRANSACTION=Path('/var/lib/vpn-platform/web-write-boundary/pending.json')
class PendingTransactionDeferred(BackupError):pass
def require_no_pending_web_transaction():
    """Readonly fail-closed fence; marker presence is never an expiry lease."""
    parent=PENDING_WEB_TRANSACTION.parent
    def identity(info):return(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid)
    def defer():raise PendingTransactionDeferred('pending_web_write_boundary')
    def canonical(path):
        try:return path.resolve()==path
        except RuntimeError as error:
            if str(error).startswith('Symlink loop from '):defer()
            raise
    try:
        # A service-account-writable ancestor could rename away the Root marker.
        for directory in(Path('/var'),Path('/var/lib'),Path('/var/lib/vpn-platform')):
            if not canonical(directory):defer()
            try:info=directory.lstat()
            except FileNotFoundError:return
            if not stat.S_ISDIR(info.st_mode)or info.st_uid!=0 or info.st_mode&0o022:defer()
        if not canonical(parent):defer()
        try:before=parent.lstat()
        except FileNotFoundError:return
        if not stat.S_ISDIR(before.st_mode)or(before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode))!=(0,0,0o700):defer()
        try:entry=PENDING_WEB_TRANSACTION.lstat()
        except FileNotFoundError:
            if identity(parent.lstat())!=identity(before)or not canonical(parent):defer()
            return
        # Valid and unsafe entries BOTH defer. Do not follow/read marker contents,
        # trust a JSON state, or clear it based on PID/boot/time.
        expected=stat.S_ISREG(entry.st_mode)and(entry.st_uid,entry.st_gid,stat.S_IMODE(entry.st_mode),entry.st_nlink)==(0,0,0o600,1)and 0<entry.st_size<=8192
        if expected:defer()
        defer()
    except PendingTransactionDeferred:raise
    except OSError:defer()
# END ROOT-REVIEW-REQUIRED PERSISTENT TRANSACTION INTERLOCK

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args):raise BackupError('redirect refused')
def now():return dt.datetime.now(dt.timezone.utc).isoformat()
def atomic(path,value,mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,temp=tempfile.mkstemp(dir=path.parent,prefix='.'+path.name)
    try:
        with os.fdopen(fd,'w') as stream:json.dump(value,stream);stream.flush();os.fsync(stream.fileno())
        os.chmod(temp,mode);os.replace(temp,path)
    finally:
        if os.path.exists(temp):os.unlink(temp)
def checksum(path):
    h=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):h.update(block)
    return h.hexdigest()
def run(args,stdin=None,stdout=subprocess.PIPE,timeout=900):
    try:p=subprocess.run(args,stdin=stdin,stdout=stdout,stderr=subprocess.PIPE,timeout=timeout)
    except Exception:raise BackupError('backup command unavailable or timed out') from None
    if p.returncode:raise BackupError('backup command failed; credentials and raw database output suppressed')
    return p.stdout
def docker(command,*args,stdin=None,stdout=subprocess.PIPE):
    return run(['docker','exec','-i','vpn-platform-postgres','sh','-c',command,'backup',*args],stdin=stdin,stdout=stdout)
def manifest(path):
    if not ID.fullmatch(path.name) or path.is_symlink() or path.resolve().parent!=ROOT.joinpath(path.parent.name).resolve():raise BackupError('invalid backup path')
    value=json.loads((path/'manifest.json').read_text())
    if value.get('id')!=path.name or value.get('role')!=path.parent.name:raise BackupError('backup identity mismatch')
    return value
def write_status(role,values):
    STATUS.mkdir(parents=True,exist_ok=True,mode=0o755);os.chmod(STATUS,0o755)
    path=STATUS/(role+'-backup.json');previous={}
    if path.exists():
        try:previous=json.loads(path.read_text())
        except Exception:pass
    previous.update(values);previous['role']=role;previous['updated_at']=now()
    previous['free_bytes']=shutil.disk_usage(ROOT).free
    atomic(path,previous,0o644)
# All paths below are relative to the filesystem being backed up. Tests point
# FILESYSTEM_ROOT at a disposable tree. It is never a CLI or environment option.
FILESYSTEM_ROOT = Path('/')
SITE = 'etc/nginx/sites-available/pauk-platform'
SCRIPT = 'etc/nginx/pauk-seller-announcement.js'
NOTICE_DIR = 'var/lib/pauk-subscription-announcement'
NOTICE = NOTICE_DIR + '/announce.b64'
SYSTEMD = 'etc/systemd/system'
STATE_DIR = 'var/lib/vpn-platform'
SELLER_UNITS = (
    'pauk-remnawave-native@.service', 'pauk-remnawave-native.socket',
    'pauk-remnawave-quota-reset.service', 'pauk-remnawave-quota-reset.timer',
    'pauk-ingress-delete@.service', 'pauk-ingress-delete.socket',
)
SELLER_FILES = (
    'opt/pauk-remnawave-3411-release/export.py',
    'usr/local/libexec/pauk-remnawave-native.py',
    'usr/local/libexec/pauk-remnawave-quota-reset.py',
    'usr/local/libexec/pauk-ingress-delete.py',
)
PUBLIC_ASSETS = 'var/www/vpn-platform-public'
BOOTSTRAP = STATE_DIR + '/self-hosted-bootstrap.json'
UPGRADE = STATE_DIR + '/pauk-0.12.103.json'
BASE_INPUTS = (
    SITE, PUBLIC_ASSETS, 'etc/vpn-platform/web.env', 'etc/vpn-platform/control-plane.env',
    'etc/vpn-platform/postgres-runtime.env', 'etc/vpn-platform/postgres-compose.json',
    STATE_DIR + '/lifecycle-state.json', 'opt/vpn-platform/bin/control-plane',
    'opt/vpn-platform/web/standalone/server.js',
)
SELLER_INPUTS = (
    SITE, SCRIPT, NOTICE_DIR, NOTICE, *SELLER_FILES,
    *(SYSTEMD + '/' + name for name in SELLER_UNITS),
    SYSTEMD + '/vpn-platform-web.service.d/subscription-announcement.conf',
    PUBLIC_ASSETS + '/install/install-ingress-agent-v0.1.4.py',
    PUBLIC_ASSETS + '/install/pauk-node-cover-v0.1.2.py',
    PUBLIC_ASSETS + '/artifacts/node-agent/0.2.51/linux-amd64/vpn-node-agent',
    PUBLIC_ASSETS + '/artifacts/cores/amneziawg/3.1.20260828-pauk.1/linux-amd64.tar.gz',
)


def member(path):
    return path.relative_to(FILESYSTEM_ROOT).as_posix()


def protected_parent(path):
    for directory in [*reversed(path.parent.parents), path.parent]:
        if not directory.is_relative_to(FILESYSTEM_ROOT):
            continue
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise BackupError('unprotected recovery directory')


def commerce_inputs():
    # Keep private setup records, never arbitrary operator export destinations.
    state = FILESYSTEM_ROOT / STATE_DIR
    folders = [(state / 'commerce-pairing', ('setup.json',))]
    tenants = state / 'commerce-native'
    if os.path.lexists(tenants):
        protected_parent(tenants / 'entry')
        yield tenants
        for path in sorted(tenants.iterdir()):
            if re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', path.name):
                folders.append((path, ('setup.json', 'operator.json')))
    for folder, names in folders:
        if not os.path.lexists(folder):
            continue
        protected_parent(folder / 'entry')
        yield folder
        for name in names:
            path = folder / name
            if os.path.lexists(path):
                info = path.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    raise BackupError('unexpected private setup record')
                yield path


def archive_paths(role):
    root = FILESYSTEM_ROOT
    systemd = root / SYSTEMD
    paths = [root / 'etc/vpn-platform', root / 'usr/local/libexec/vpn-platform']
    paths.extend(p for p in systemd.glob('vpn-platform-*') if p.is_file() or p.is_symlink())
    if role == 'control-plane':
        paths.extend(root / name for name in (
            STATE_DIR + '/native-backup-isolation.json', STATE_DIR + '/native-backup-revision.json',
            STATE_DIR + '/lifecycle-state.json', STATE_DIR + '/releases', BOOTSTRAP, UPGRADE,
            SITE, 'etc/nginx/sites-enabled/pauk-platform', 'etc/nginx/sites-available/vpn-platform',
            'etc/nginx/sites-enabled/vpn-platform', 'etc/nginx/conf.d/vpn-platform-tenant-api-limits.conf',
            SCRIPT, 'etc/letsencrypt', PUBLIC_ASSETS, *SELLER_FILES,
        ))
        paths.extend(commerce_inputs())
        paths.extend(p for p in systemd.glob('vpn-platform-*.d') if p.is_dir() and not p.is_symlink())
        for name in SELLER_UNITS:
            paths.extend([systemd / name, systemd / (name + '.d')])
        if systemd.is_dir():
            for group in systemd.iterdir():
                if group.is_symlink() or not group.is_dir() or not group.name.endswith(('.wants', '.requires')):
                    continue
                for link in group.iterdir():
                    if (link.name.startswith('vpn-platform-') or link.name in SELLER_UNITS) and link.is_symlink():
                        paths.append(link)
        base = root / 'opt/vpn-platform'
        paths.extend(base / p for p in [
            'cmd', 'internal', 'migrations', 'scripts', 'deploy', 'go.mod', 'go.sum', 'bin',
            'web/src', 'web/standalone', 'web/public', 'web/package.json', 'web/package-lock.json',
            'web/next.config.ts', 'web/tsconfig.json', 'web/postcss.config.mjs', 'web/eslint.config.mjs',
        ])
        paths.extend(base.glob('*.md'))
    else:
        paths.extend(root / STATE_DIR / p for p in ['agent', 'secrets', 'xray', 'certificates', 'acme', 'snapshots'])
        paths.append(root / 'usr/local/bin/vpn-node-agent')
    return [p for p in dict.fromkeys(paths) if os.path.lexists(p)]


def checked_link(name, raw):
    path = Path('/') / name
    target = Path(os.path.normpath(path.parent / raw))
    if path.parent == Path('/etc/nginx/sites-enabled'):
        expected = Path('/etc/nginx/sites-available') / path.name
    elif path.parent.parent == Path('/') / SYSTEMD and path.parent.name.endswith(('.wants', '.requires')):
        expected = Path('/') / SYSTEMD / path.name
    elif path.parent == Path('/') / SYSTEMD:
        expected = Path('/dev/null')
    else:
        raise BackupError('unexpected recovery input link')
    if target != expected:
        raise BackupError('managed link has an unexpected target')
    return expected


def announcement(archive):
    # The web service atomically replaces just this file. Pin the directory
    # and published inode. Do not copy pending edits or any other siblings.
    account = pwd.getpwnam('vpnplatform-web')
    path = FILESYSTEM_ROOT / NOTICE_DIR
    protected_parent(path)
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        folder = os.fstat(directory)
        if (not account.pw_uid or (folder.st_uid, folder.st_gid) != (account.pw_uid, account.pw_gid)
                or stat.S_IMODE(folder.st_mode) not in (0o700, 0o750, 0o751, 0o755)):
            raise BackupError('unexpected announcement directory')
        fd = os.open('announce.b64', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, 'rb') as stream:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_size > 1075
                    or (meta.st_uid, meta.st_gid) != (account.pw_uid, account.pw_gid)
                    or stat.S_IMODE(meta.st_mode) != 0o644):
                raise BackupError('unexpected subscription announcement')
            data = stream.read(1076)
            if len(data) != meta.st_size or data and not re.fullmatch(rb'base64:[A-Za-z0-9+/]+={0,2}', data):
                raise BackupError('invalid subscription announcement')
            if data:
                decoded = base64.b64decode(data[7:], validate=True)
                if base64.b64encode(decoded) != data[7:] or len(decoded.decode('utf-8')) > 200:
                    raise BackupError('invalid subscription announcement text')
    finally:
        os.close(directory)
    for name, info in [(NOTICE_DIR, folder), (NOTICE, meta)]:
        header = tarfile.TarInfo(name)
        header.uid, header.gid = info.st_uid, info.st_gid
        header.uname, header.gname = account.pw_name, grp.getgrgid(info.st_gid).gr_name
        header.mode, header.mtime = stat.S_IMODE(info.st_mode), int(info.st_mtime)
        if name == NOTICE_DIR:
            header.type = tarfile.DIRTYPE
            archive.addfile(header)
        else:
            header.size = len(data)
            archive.addfile(header, io.BytesIO(data))


def observer_module():
    import importlib.util
    program = Path(__file__).with_name('observer_recovery.py')
    spec = importlib.util.spec_from_file_location('public_activity_recovery', program)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_configuration(path, role, components=None):
    paths = archive_paths(role)
    required = set()
    include_notice = False
    observer = None
    if role == 'control-plane':
        helper = observer_module()
        extra = helper.inputs(FILESYSTEM_ROOT)
        if extra:
            if components is None:
                raise BackupError('activity snapshots require a component manifest')
            observer = helper
            paths.extend(FILESYSTEM_ROOT / name for name in extra)
            required.update(observer.REQUIRED)
        required.update(member(p) for p in paths)
        required.update(required_readiness(FILESYSTEM_ROOT))
        if BOOTSTRAP in required:
            required.update(BASE_INPUTS)
        if UPGRADE in required:
            required.update(SELLER_INPUTS)
        if SCRIPT in required or os.path.lexists(FILESYSTEM_ROOT / NOTICE_DIR):
            required.update((SCRIPT, NOTICE_DIR, NOTICE))
            include_notice = True
        if 'etc/vpn-platform' in required and os.path.lexists(FILESYSTEM_ROOT / 'etc/vpn-platform/tls'):
            required.update(('etc/vpn-platform/tls/fullchain.pem', 'etc/vpn-platform/tls/privkey.pem'))
        for source in paths:
            protected_parent(source)
            if source.is_symlink():
                target = checked_link(member(source), source.readlink())
                if target != Path('/dev/null'):
                    required.add(target.relative_to('/').as_posix())
    with StreamingWriteTar.open(path, 'w:gz', dereference=False) as archive:
        for source in paths:
            name = member(source)
            # Preserve the protected parent modes but include only named files.
            shallow = (name == STATE_DIR + '/commerce-pairing' or name.startswith(STATE_DIR + '/commerce-native')
                       or (observer is not None and name == observer.CODE))
            archive.add(source, arcname=name, recursive=not shallow, filter=archive_member)
        if include_notice:
            announcement(archive)
        if observer is not None:
            components['subscription_activity'] = observer.add(archive, FILESYSTEM_ROOT)
    return sorted(required)

def archive_member(member):
    if member.name=='opt/vpn-platform/web/standalone/.next/cache' or member.name.startswith('opt/vpn-platform/web/standalone/.next/cache/'):
        return None
    return member

class StreamingWriteTar(tarfile.TarFile):
    # Keep hard-link inode tracking, but not a second in-memory copy of every
    # header. Large installed dependency trees otherwise retain hundreds of MB.
    def addfile(self,tarinfo,fileobj=None):
        super().addfile(tarinfo,fileobj)
        self.members.clear()

# The two standalone collectors enforce the same optional startup bundle.
# Require the complete set if any part is present. Older installations and
# installations with the wait explicitly removed have none of these files.
READINESS_FILES = {
    'etc/systemd/system/vpn-platform-access-reconciler.service.d/60-pauk-job-readiness.conf': (89, '897477a39f42cdffcb5c4c7847dd85295a20156da495ba3a6e6c85567de370b8'),
    'etc/systemd/system/vpn-platform-incident-monitor.service.d/60-pauk-job-readiness.conf': (89, '897477a39f42cdffcb5c4c7847dd85295a20156da495ba3a6e6c85567de370b8'),
    'etc/systemd/system/vpn-platform-job-readiness.service': (484, '45ac1882131e4225080736b27a13793715390cba0afd580485db5854dac4a00c'),
    'etc/systemd/system/vpn-platform-webhook-dispatcher.service.d/60-pauk-job-readiness.conf': (89, '897477a39f42cdffcb5c4c7847dd85295a20156da495ba3a6e6c85567de370b8'),
    'usr/local/libexec/vpn-platform/job-readiness.json': (773, '0ff49332e96c54951b993c10a816b13f657c2bc201c9b8131d55dc1fa8734a19'),
    'usr/local/libexec/vpn-platform/job-readiness.py': (2670, '566a8220c8537c28a3efe14c16943d41c2df8df7bdafe5638277cbd55a5d6013'),
}


def required_readiness(root):
    present = {name for name in READINESS_FILES if os.path.lexists(root / name)}
    if present and present != set(READINESS_FILES):
        raise BackupError('Incomplete startup bundle on disk. Repair it with the matching PAUK installer.')
    return sorted(present)


def verify_readiness_item(archive, item, found):
    size, digest = READINESS_FILES[item.name]
    if (item.name in found or item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
            or (item.uid, item.gid, item.mode, item.size) != (0, 0, 0o644, size)):
        raise BackupError('Unexpected startup bundle member')
    with archive.extractfile(item) as stream:
        if hashlib.sha256(stream.read(size + 1)).hexdigest() != digest:
            raise BackupError('Startup bundle contents differ from the installed release')
    found.add(item.name)


def verify_archive(path, required=(), activity=None, *, panel=True):
    startup = set()
    if not isinstance(required, (list, tuple)) or any(
            not isinstance(name, str) or not name or Path(name).as_posix() != name
            or name.startswith('/') or '..' in Path(name).parts for name in required):
        raise BackupError('invalid recovery input list')
    expected = set(required)
    if len(expected) != len(required):
        raise BackupError('duplicate recovery input')
    seen = set()
    with tarfile.open(path, 'r|gz') as archive:
        for item in archive:
            parts = Path(item.name).parts
            if item.name.startswith('/') or '..' in parts:
                raise BackupError('archive has an unsafe member path')
            if activity is None and item.name in ('var/lib/pauk-subscription-activity-v2/activity.sqlite3',
                                                   'usr/local/share/pauk-subscription-activity/config.json'):
                raise BackupError('activity component manifest missing')
            if item.name in expected:
                if item.name in seen:
                    raise BackupError('duplicate recovery member')
                seen.add(item.name)
                if item.issym():
                    target = checked_link(item.name, item.linkname)
                    if target != Path('/dev/null') and target.relative_to('/').as_posix() not in expected:
                        raise BackupError('missing managed link target')
                elif item.name.startswith('etc/nginx/sites-enabled/') or (
                        Path(item.name).parent.name.endswith(('.wants', '.requires'))):
                    raise BackupError('expected managed link')
                elif item.name in (PUBLIC_ASSETS, NOTICE_DIR):
                    if not item.isdir():
                        raise BackupError('expected recovery directory')
                elif (item.name in (SITE, SCRIPT, NOTICE, BOOTSTRAP, UPGRADE) or
                      item.name in SELLER_INPUTS or item.name in BASE_INPUTS or
                      item.name.endswith(('.json', '.pem', '.env', '.py', '.service', '.timer', '.socket'))):
                    if not item.isfile():
                        raise BackupError('expected recovery file')
                elif not (item.isfile() or item.isdir()):
                    raise BackupError('unexpected recovery input type')
            if panel and item.name in READINESS_FILES:
                verify_readiness_item(archive, item, startup)
            elif item.isfile():
                with archive.extractfile(item) as stream:
                    while stream.read(1024 * 1024):
                        pass
            archive.members.clear()
    if startup and startup != set(READINESS_FILES):
        raise BackupError('Archive lacks required startup bundle members')
    if seen != expected:
        raise BackupError('archive lacks required panel recovery inputs')
    if activity is not None:
        observer_module().verify_archive(path, activity, required)

NATIVE_COUNTS={'tenants':'public.tenants','nodes':'public.nodes','clients':'public.vpn_clients',
               'services':'public.vpn_services','plans':'public.vpn_access_plans',
               'certificates':'public.node_certificates','desired_states':'public.desired_states'}

def database_module():
    # Lazy import: standalone node backups do not require PostgreSQL helpers.
    import importlib.util
    name=Path(__file__).with_name('native_postgres_backup.py')
    spec=importlib.util.spec_from_file_location('native_isolated_postgres',name)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value

def database_source():
    return database_module().database_source_identity()

def verify_database(dump,expected=None,reference_policy=2):
    source=database_source();pg=database_module()
    result=pg.inspect_dump(dump,source['image_id'],source['postgres_uid'],source['postgres_gid'],expected,policy=reference_policy)
    tables=result.pop('table_reference')
    counts={key:tables[name]['count'] for key,name in NATIVE_COUNTS.items()}
    if database_source()!=source:raise BackupError('database deployment changed during isolated verification')
    return counts,result


def verify(path):
    value=manifest(path)
    if value.get('status') not in {'created','verified'}:raise BackupError('unexpected checkpoint status')
    expected={'configuration.tgz'}|({'database.dump'} if value['role']=='control-plane' else set())
    if set(value.get('files',{}))!=expected:raise BackupError('backup file manifest incomplete')
    for name,record in value['files'].items():
        file=path/name
        if file.is_symlink() or not file.is_file() or checksum(file)!=record['sha256']:raise BackupError('backup integrity check failed')
    verify_archive(path/'configuration.tgz', value.get('required_companion_members', ()),
                   value.get('components', {}).get('subscription_activity'), panel=value['role']=='control-plane')
    if value['role']=='control-plane':
        expected=value.get('tables')
        policy=value.get('table_reference_policy',2)
        value['restored_counts'],verification=verify_database(path/'database.dump',expected,policy)
        value['postgres_restore']=verification
        # Older signed/replicated manifests keep their original bytes. A new
        # verification report is local metadata, not a rewritten checkpoint.
        atomic(path/'independent-verification.json',{'verified_at':now(),'postgres_restore':verification})
    was_verified=value.get('status')=='verified'
    value['verified_at']=now();value['status']='verified'
    if not was_verified:atomic(path/'manifest.json',value)
    write_status(value['role'],{'id':value['id'],'status':'verified','last_success_at':value['created_at'],'last_verified_at':value['verified_at'],'size_bytes':value['size_bytes'],'verification':'database_restore' if value['role']=='control-plane' else 'archive_integrity','error':None})
    return value
def retain(role,keep):
    base=ROOT/role;valid=[]
    for path in base.iterdir():
        if not path.is_dir() or path.is_symlink() or not ID.fullmatch(path.name):continue
        try:value=manifest(path)
        except Exception:continue
        if value.get('status')=='verified':valid.append(path)
    for path in sorted(valid,reverse=True)[keep:]:
        if path.resolve().parent!=base.resolve() or path.is_symlink():raise BackupError('retention path escaped its root')
        shutil.rmtree(path)
def create(role,keep):
    source_before=database_source() if role=='control-plane' else None
    root=ROOT/role;root.mkdir(parents=True,exist_ok=True,mode=0o700);os.chmod(ROOT,0o700);os.chmod(root,0o700)
    if shutil.disk_usage(root).free<1024**3:raise BackupError('less than 1 GiB free; backup not started')
    name=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8]
    path=root/name;path.mkdir(mode=0o700)
    components = {}
    required = write_configuration(path/'configuration.tgz', role, components)
    # Release write-side inode/name bookkeeping before starting SQL clients.
    gc.collect()
    tables=None
    if role=='control-plane':
        source=database_source()
        if source!=source_before:raise BackupError('controller configuration changed while archiving')
        tables=database_module().database_dump('vpn-platform-postgres',path/'database.dump')
        if database_source()!=source:raise BackupError('database deployment changed during snapshot')
    files={p.name:{'sha256':checksum(p),'size_bytes':p.stat().st_size} for p in path.iterdir()}
    value={'schema_version':2 if role=='control-plane' else 1,'role':role,'id':name,'created_at':now(),'status':'created','files':files,'size_bytes':sum(v['size_bytes'] for v in files.values())}
    if role=='control-plane':value.update({'components':components,'required_companion_members':required})
    if tables is not None:value.update({'tables':tables,'table_reference_policy':2})
    atomic(path/'manifest.json',value)
    value=verify(path);retain(role,keep);return value
def report_node():
    status=json.loads((STATUS/'node-backup.json').read_text())
    local=json.loads(Path('/var/lib/vpn-platform/agent/state.json').read_text())
    config={}
    for line in Path('/etc/vpn-platform/node-agent.env').read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            key,value=line.split('=',1);parts=shlex.split(value);config[key]=parts[0] if parts else ''
    cp=config.get('VPN_CONTROL_PLANE','').rstrip('/');u=urlsplit(cp)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path:raise BackupError('node report requires canonical HTTPS Control Plane')
    safe={key:status.get(key) for key in ['id','status','last_success_at','last_verified_at','size_bytes','verification','free_bytes']}
    req=Request(cp+'/api/v1/agent/backup-status',data=json.dumps(safe).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer '+local['agent_token']},method='POST')
    try:
        with build_opener(NoRedirect).open(req,timeout=20) as response:
            if response.status!=204:raise BackupError('backup status report rejected')
    except Exception:raise BackupReportError('backup saved locally but status delivery failed') from None
def execute(args):
    if os.geteuid()!=0:raise BackupError('run as root')
    if not 1<=args.keep<=365:raise BackupError('retention must be between 1 and 365')
    require_no_pending_web_transaction()
    LOCK.parent.mkdir(parents=True,exist_ok=True)
    with LOCK.open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        require_no_pending_web_transaction()
        if args.command=='failed':
            write_status(args.role,{'status':'failed','error':'scheduled_backup_failed'})
            if args.role=='node':report_node()
            print('BACKUP_FAILURE_STATUS_RECORDED');return
        if args.command=='create':value=create(args.role,args.keep)
        elif args.command=='verify':
            if not args.id or not ID.fullmatch(args.id):raise BackupError('valid backup ID required')
            value=verify(ROOT/args.role/args.id)
        elif args.command=='report':
            if args.role!='node':raise BackupError('only node backups need remote reports')
            report_node();print('NODE_BACKUP_STATUS_REPORTED');return
        else:
            path=STATUS/(args.role+'-backup.json')
            print(path.read_text() if path.exists() else json.dumps({'role':args.role,'status':'missing'}));return
        if args.role=='node' and not args.no_report:report_node()
        print(json.dumps({k:value[k] for k in ['id','role','status','created_at','verified_at','size_bytes']}))
def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description='Create protected backups and verify them without touching production data')
    p.add_argument('role',choices=['control-plane','node']);p.add_argument('command',choices=['create','verify','status','report','failed']);p.add_argument('--id');p.add_argument('--keep',type=int,default=7);p.add_argument('--no-report',action='store_true')
    args=p.parse_args()
    try:execute(args)
    except PendingTransactionDeferred:
        print(json.dumps({'status':'deferred','reason':'pending_web_write_boundary','command':args.command}))
        return 0 if args.command=='failed' else 75
    except Exception as e:
        if args.command in ('create','verify') and not isinstance(e,BackupReportError):
            try:write_status(args.role,{'status':'failed','error':'backup_or_verification_failed'})
            except Exception:pass
        print('BACKUP_FAILED: '+str(e) if isinstance(e,BackupError) else 'BACKUP_FAILED: details suppressed',file=sys.stderr);return 1
    return 0
if __name__=='__main__':sys.exit(main())
