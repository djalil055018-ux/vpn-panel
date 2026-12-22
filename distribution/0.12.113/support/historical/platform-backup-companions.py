#!/usr/bin/env python3
"""Protected local snapshots and isolated restore verification. Never restores production."""
import argparse
import datetime as dt
import fcntl
import hashlib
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
def archive_paths(role):
    paths=[Path('/etc/vpn-platform'),Path('/usr/local/libexec/vpn-platform')]
    systemd=Path('/etc/systemd/system')
    paths.extend(p for p in systemd.glob('vpn-platform-*') if p.is_file() or p.is_symlink())
    if role=='control-plane':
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
    return [p for p in paths if p.exists() or p.is_symlink()]
def verify_archive(path):
    with tarfile.open(path,'r:gz') as archive:
        for item in archive:
            parts=Path(item.name).parts
            if item.name.startswith('/') or '..' in parts:raise BackupError('archive has an unsafe member path')
            if item.isfile():
                stream=archive.extractfile(item)
                while stream.read(1024*1024):pass
def verify_database(dump):
    name='vpn_restore_verify_'+uuid.uuid4().hex[:16]
    if not VERIFY_DB.fullmatch(name):raise BackupError('invalid verification database name')
    created=False
    try:
        docker('createdb -U "$POSTGRES_USER" "$1"',name);created=True
        with dump.open('rb') as source:docker('pg_restore -U "$POSTGRES_USER" -d "$1" --exit-on-error --no-owner --no-privileges',name,stdin=source,stdout=subprocess.DEVNULL)
        query="SELECT json_build_object('tenants',(SELECT count(*) FROM tenants),'nodes',(SELECT count(*) FROM nodes),'clients',(SELECT count(*) FROM vpn_clients),'services',(SELECT count(*) FROM vpn_services),'plans',(SELECT count(*) FROM vpn_access_plans),'certificates',(SELECT count(*) FROM node_certificates),'desired_states',(SELECT count(*) FROM desired_states));"
        raw=docker('psql -U "$POSTGRES_USER" -d "$1" -At -v ON_ERROR_STOP=1 -c "$2"',name,query)
        counts=json.loads(raw)
        if not all(isinstance(v,int) and v>=0 for v in counts.values()):raise BackupError('restored schema verification failed')
        return counts
    finally:
        # Only the exact database created by this invocation may be dropped.
        if created and VERIFY_DB.fullmatch(name):docker('dropdb -U "$POSTGRES_USER" --force "$1"',name)
def verify(path):
    value=manifest(path)
    expected={'configuration.tgz'}|({'database.dump'} if value['role']=='control-plane' else set())
    if set(value.get('files',{}))!=expected:raise BackupError('backup file manifest incomplete')
    for name,record in value['files'].items():
        file=path/name
        if file.is_symlink() or not file.is_file() or checksum(file)!=record['sha256']:raise BackupError('backup integrity check failed')
    verify_archive(path/'configuration.tgz')
    if value['role']=='control-plane':
        companion_module().verify(path/'configuration.tgz',value.get('components',{}).get('subscription_activity'),value.get('required_companion_members',()))
    if value['role']=='control-plane':value['restored_counts']=verify_database(path/'database.dump')
    value['verified_at']=now();value['status']='verified';atomic(path/'manifest.json',value)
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
            with companion.snapshot() as observation:
                with tarfile.open(path/'configuration.tgz','w:gz',dereference=False) as archive:
                    for source in archive_paths(role):archive.add(source,arcname=str(source).lstrip('/'),recursive=True)
                    snapshot_report=companion.add(archive,observation)
                    if snapshot_report is not None:components['subscription_activity']=snapshot_report
            if companion.fingerprint()!=inputs_before:
                raise CompanionSnapshotDeferred('managed_companion_snapshot_changed')
        else:
            with tarfile.open(path/'configuration.tgz','w:gz',dereference=False) as archive:
                for source in archive_paths(role):archive.add(source,arcname=str(source).lstrip('/'),recursive=True)
        if role=='control-plane'and managed_companion_snapshot_fingerprint()!=reserve_before:
            raise CompanionSnapshotDeferred('managed_companion_snapshot_changed')
    except CompanionSnapshotDeferred:
        # Delete only this invocation's incomplete archive directory.
        if path.is_symlink()or path.resolve().parent!=root.resolve()or not ID.fullmatch(path.name):
            raise BackupError('deferred backup cleanup path invalid')
        shutil.rmtree(path)
        raise
    if role=='control-plane':
        with (path/'database.dump').open('wb') as target:docker('pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc',stdout=target)
    files={p.name:{'sha256':checksum(p),'size_bytes':p.stat().st_size} for p in path.iterdir()}
    value={'schema_version':2,'components':components,'required_companion_members':required,'role':role,'id':name,'created_at':now(),'status':'created','files':files,'size_bytes':sum(v['size_bytes'] for v in files.values())}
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
