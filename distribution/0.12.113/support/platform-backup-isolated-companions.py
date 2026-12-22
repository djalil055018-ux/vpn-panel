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

def companion_module():
    # Nodes keep the standalone backup helper; only control-plane recovery
    # bundles need the production PAUK companion module.
    import backup_companions
    return backup_companions


BACKHAUL_PRIVATE=Path('/etc/pauk-internal-backhaul')
BACKHAUL_STATE=Path('/var/lib/pauk-internal-backhaul')
NODE_BACKUP_STATE=Path('/var/lib/vpn-platform/node-backup')
class CompanionSnapshotDeferred(BackupError):pass
def managed_companion_snapshot_fingerprint():
    # Metadata only: no private key is decoded, logged or sent to the API.
    # Never hold the helper lock through multi-gigabyte compression.
    result=[];count=0;size=0
    def defer():raise CompanionSnapshotDeferred('managed_companion_snapshot_changed')
    def visit(path):
        nonlocal count,size
        info=path.lstat();count+=1
        if count>128 or info.st_uid!=0 or info.st_mode&0o022:defer()
        result.append((str(path),info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns))
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir()):visit(child)
        elif stat.S_ISREG(info.st_mode)and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600:
            size+=info.st_size
            if size>8<<20:defer()
        else:defer()
    try:
        for root in(BACKHAUL_PRIVATE,BACKHAUL_STATE,NODE_BACKUP_STATE):
            if not root.is_absolute()or str(root)!=os.path.normpath(root):defer()
            for parent in reversed(root.parents):
                info=parent.lstat()
                if not stat.S_ISDIR(info.st_mode)or info.st_uid!=0 or info.st_mode&0o022:defer()
            try:info=root.lstat()
            except FileNotFoundError:
                result.append((str(root),'absent'));continue
            if not stat.S_ISDIR(info.st_mode)or stat.S_IMODE(info.st_mode)!=0o700:defer()
            visit(root)
        for pending in(BACKHAUL_STATE/'intent.json',NODE_BACKUP_STATE/'pending.json'):
            try:pending.lstat()
            except FileNotFoundError:pass
            else:defer()
    except CompanionSnapshotDeferred:raise
    except OSError:defer()
    return tuple(result)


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

FILESYSTEM_ROOT = Path('/')
NOTICE_DIR = 'var/lib/pauk-subscription-announcement'
NOTICE = NOTICE_DIR + '/announce.b64'
WEB_NOTICE_UNIT = 'etc/systemd/system/vpn-platform-web.service.d/subscription-announcement.conf'
EXPORTER = 'opt/pauk-remnawave-3411-release/export.py'
EXPORT_HELPER = 'usr/local/libexec/pauk-remnawave-native.py'
REVISION = 'var/lib/vpn-platform/native-backup-revision.json'


def protected_parent(path):
    for directory in [*reversed(path.parent.parents), path.parent]:
        if not directory.is_relative_to(FILESYSTEM_ROOT):
            continue
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise BackupError('unprotected recovery directory')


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


def add_panel_inputs(archive):
    required = []
    root = FILESYSTEM_ROOT
    if os.path.lexists(root / NOTICE_DIR) or os.path.lexists(root / WEB_NOTICE_UNIT):
        announcement(archive)
        required.extend([NOTICE_DIR, NOTICE])
    for name in (EXPORTER, REVISION):
        path = root / name
        if not os.path.lexists(path):
            if name == EXPORTER and os.path.lexists(root / EXPORT_HELPER):
                raise BackupError('Remnawave recovery program missing')
            continue
        protected_parent(path)
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
                or info.st_mode & 0o7022 or not 0 < info.st_size <= 8 * 1024**2
                or (name == REVISION and stat.S_IMODE(info.st_mode) != 0o600)):
            raise BackupError('unexpected panel recovery file')
        archive.add(path, arcname=name, recursive=False)
        required.append(name)
    return required


def archive_paths(role):
    paths=[Path('/etc/vpn-platform'),Path('/usr/local/libexec/vpn-platform')]
    systemd=Path('/etc/systemd/system')
    paths.extend(p for p in systemd.glob('vpn-platform-*') if p.is_file() or p.is_symlink())
    if role=='control-plane':
        paths.extend(Path(p) for p in (
            '/var/lib/vpn-platform/native-backup-isolation.json',
            '/var/lib/vpn-platform/lifecycle-state.json',
            '/var/lib/vpn-platform/releases',
        ))
        paths.extend(p for p in systemd.glob('vpn-platform-*') if p.is_dir() and not p.is_symlink())
        # These companions are installed separately from the native node agent.
        # Keep a precise allowlist; temporary lab units are not recovery inputs.
        companions=('pauk-backhaul-worker.service','pauk-backhaul-recover.service','pauk-backhaul-recover.timer',
                    'pauk-node-backup.service','pauk-node-backup.timer','pauk-node-backup-report.service','pauk-node-backup-report.timer',
                    'pauk-country-reserve.service','pauk-ingress-agent.service',
                    'pauk-finland-probe-cleanup.service','pauk-finland-probe-cleanup.timer') + companion_module().UNITS
        for name in companions:
            paths.extend((systemd/name,systemd/(name+'.d')))
        if systemd.is_dir():
            for group in systemd.iterdir():
                if group.is_symlink() or not group.is_dir() or not group.name.endswith(('.wants','.requires')):
                    continue
                for link in group.iterdir():
                    owned=(link.name.startswith('vpn-platform-') and link.name.endswith(('.service','.timer','.socket','.target','.path'))) or link.name in companions
                    if not owned or not link.is_symlink():
                        continue
                    # Inspect the link text without following a masked or absent
                    # unit. Its matching unit is archived separately.
                    raw=link.readlink()
                    target=Path(os.path.normpath(raw if raw.is_absolute() else link.parent/raw))
                    if target!=systemd/link.name:
                        raise BackupError('managed boot link has an unexpected target')
                    paths.append(link)
        paths.extend(Path(p) for p in (
            '/opt/vpn-platform',
            '/var/www/vpn-platform-public',
            '/etc/nginx',
            '/etc/letsencrypt',
            '/etc/pauk-finland-edge',
            '/etc/pauk-managed-ingress',
            '/usr/local/libexec/pauk-finland-edge-certificate',
            '/usr/local/libexec/pauk-finland-probe-cleanup',
            '/var/lib/pauk-ingress-agent',
            '/var/lib/vpn-platform/lifecycle-state.json',
            '/var/lib/vpn-platform/operations',
            '/var/lib/pauk-finland-connectivity-probe/certificate',
        ))
        paths.extend((BACKHAUL_PRIVATE,BACKHAUL_STATE,NODE_BACKUP_STATE))
        paths.extend(companion_module().inputs())
        # /run/pauk-country-reserve is ephemeral. The native assignment must
        # regenerate it after recovery, before the reserve unit can serve users.
        unique=[]
        for path in paths:
            if not (path.exists() or path.is_symlink()):continue
            if any(path==parent or parent in path.parents for parent in unique):continue
            unique=[child for child in unique if path not in child.parents]
            unique.append(path)
        return unique
    base=Path('/var/lib/vpn-platform')
    paths.extend(base/p for p in ['agent','secrets','xray','certificates','acme','snapshots'])
    paths.append(Path('/usr/local/bin/vpn-node-agent'))
    return [p for p in dict.fromkeys(paths) if p.exists() or p.is_symlink()]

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


def verify_archive(path, *, panel=True):
    startup = set()
    with tarfile.open(path,'r|gz') as archive:
        for item in archive:
            parts=Path(item.name).parts
            if item.name.startswith('/') or '..' in parts:raise BackupError('archive has an unsafe member path')
            if panel and item.name in READINESS_FILES:
                verify_readiness_item(archive, item, startup)
            elif item.isfile():
                with archive.extractfile(item) as stream:
                    while stream.read(1024*1024):pass
            # This pass only checks the stream; it never looks up earlier links.
            archive.members.clear()
    if startup and startup != set(READINESS_FILES):
        raise BackupError('Archive lacks required startup bundle members')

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
    verify_archive(path/'configuration.tgz', panel=value['role']=='control-plane')
    if value['role']=='control-plane':
        companion_module().verify(path/'configuration.tgz',value.get('components',{}).get('subscription_activity'),value.get('required_companion_members',()))
        gc.collect()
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
    reserve_before=managed_companion_snapshot_fingerprint()if role=='control-plane'else None
    root=ROOT/role;root.mkdir(parents=True,exist_ok=True,mode=0o700);os.chmod(ROOT,0o700);os.chmod(root,0o700)
    if shutil.disk_usage(root).free<1024**3:raise BackupError('less than 1 GiB free; backup not started')
    name=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8]
    path=root/name;path.mkdir(mode=0o700)
    try:
        components={};required=[]
        if role=='control-plane':
            companion=companion_module()
            inputs_before=companion.fingerprint()
            required=[str(source).lstrip('/') for source in companion.inputs()]
            required.extend(required_readiness(Path('/')))
            with companion.snapshot() as observation:
                with StreamingWriteTar.open(path/'configuration.tgz','w:gz',dereference=False) as archive:
                    for source in archive_paths(role):archive.add(source,arcname=str(source).lstrip('/'),recursive=True,filter=archive_member)
                    snapshot_report=companion.add(archive,observation)
                    required.extend(add_panel_inputs(archive))
                    if snapshot_report is not None:components['subscription_activity']=snapshot_report
            if companion.fingerprint()!=inputs_before:
                raise CompanionSnapshotDeferred('managed_companion_snapshot_changed')
        else:
            with StreamingWriteTar.open(path/'configuration.tgz','w:gz',dereference=False) as archive:
                for source in archive_paths(role):archive.add(source,arcname=str(source).lstrip('/'),recursive=True,filter=archive_member)
        if role=='control-plane'and managed_companion_snapshot_fingerprint()!=reserve_before:
            raise CompanionSnapshotDeferred('managed_companion_snapshot_changed')
    except CompanionSnapshotDeferred:
        # Delete only this invocation's incomplete archive directory.
        if path.is_symlink()or path.resolve().parent!=root.resolve()or not ID.fullmatch(path.name):
            raise BackupError('deferred backup cleanup path invalid')
        shutil.rmtree(path)
        raise
    # Release write-side inode/name bookkeeping before starting SQL clients.
    del archive
    gc.collect()
    tables=None
    if role=='control-plane':
        source=database_source()
        if source!=source_before:raise BackupError('controller configuration changed while archiving')
        tables=database_module().database_dump('vpn-platform-postgres',path/'database.dump')
        if database_source()!=source:raise BackupError('database deployment changed during snapshot')
    files={p.name:{'sha256':checksum(p),'size_bytes':p.stat().st_size} for p in path.iterdir()}
    value={'schema_version':2,'components':components,'required_companion_members':required,'role':role,'id':name,'created_at':now(),'status':'created','files':files,'size_bytes':sum(v['size_bytes'] for v in files.values())}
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
    except CompanionSnapshotDeferred:
        # This routine deferral preserves the prior verified status and does
        # not trigger the generic systemd failure handler.
        print(json.dumps({'status':'deferred','reason':'managed_companion_snapshot_changed','command':args.command}))
        return 0
    except PendingTransactionDeferred:
        # Keep the prior verified status; do not report or enter the generic
        # failure writer. Pending failure-handler calls succeed without a loop.
        print(json.dumps({'status':'deferred','reason':'pending_web_write_boundary','command':args.command}))
        return 0 if args.command=='failed' else 75
    except Exception as e:
        if args.command in ('create','verify') and not isinstance(e,BackupReportError):
            try:write_status(args.role,{'status':'failed','error':'backup_or_verification_failed'})
            except Exception:pass
        print('BACKUP_FAILED: '+str(e) if isinstance(e,BackupError) else 'BACKUP_FAILED: details suppressed',file=sys.stderr);return 1
    return 0
if __name__=='__main__':sys.exit(main())
