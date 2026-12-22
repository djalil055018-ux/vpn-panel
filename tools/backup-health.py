#!/usr/bin/env python3
"""Install read-only backup monitoring for a supported native or commerce host."""
import argparse
from datetime import datetime, timezone
import hashlib
import stat
import tarfile
import importlib.util
import json
import os
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


safety=module('health_setup_safety',ROOT/'tools/0113-update.py')
runtime=module('health_setup_runtime',SUPPORT/'commerce_runtime.py')
backup=module('health_setup_backup',SUPPORT/'commerce_backup_setup.py')
setup=module('health_setup_implementation',SUPPORT/'backup_health_setup.py')


def run(*args,timeout=60):
    r=subprocess.run(args,capture_output=True,timeout=timeout)
    if r.returncode:raise RuntimeError(Path(args[0]).name+' failed; inspect its existing local job')
    return r.stdout


def anchor(layout):
    if layout=='native':
        safety.read_file(Path('/var/lib/vpn-platform/lifecycle-state.json'))
        if safety.sha(Path('/opt/vpn-platform/bin/control-plane'))!=safety.CONTROLLER_SHA:
            raise RuntimeError('Finish the supported native panel update first')
        implementation=module('health_setup_native_backup',SUPPORT/'native_backup_install.py')
        installer=implementation.Install(safety,SUPPORT);installer.check()
        source=safety.source_database_identity()
        return {'controller_sha256':safety.CONTROLLER_SHA,'native_backup_revision':installer.load()['revision'],
                'database_container_id':source['container_id'],'database_image_id':source['image_id'],
                'database':source['database']}
    merchant=json.loads(safety.read_file(Path('/var/lib/pauk-commerce/installation.json')))
    installer=backup.Setup(safety,runtime,run,SUPPORT)
    expected=installer.blueprint(merchant);state=installer.private(installer.paths['state'])
    if state.get('phase')!='ready' or state.get('blueprint')!=expected:
        raise RuntimeError('Finish managed local commerce backups first')
    for name,record in expected['files'].items():installer.verify_file(Path(name),record)
    for key in ['unit','timer']:installer.loaded_unit(key)
    return {'merchant_nonce':merchant['nonce'],'runtime_plan_sha256':safety.sha(installer.paths['runtime_plan']),
            'backup_program_digest':expected['program_digest'],'backup_config_sha256':safety.sha(installer.paths['config'])}


def worker(layout):return setup.Setup(safety,runtime,run,backup.rename_new,SUPPORT,layout)


def ensure(layout):
    # Existing owner-specific monitoring needs explicit adoption, never a second
    # collector silently writing over its output or replacing guarded programs.
    legacy='panel' if layout=='native' else 'bot'
    if Path('/etc/systemd/system/pauk-backup-health-'+legacy+'.service').exists():
        raise RuntimeError('Existing backup monitoring requires its explicit migration; it was preserved')
    return worker(layout).install(anchor(layout))


def protects_update(installer,collector,role,report):
    """Match the completed transition to actual files in the recovery archive."""
    p=installer.paths
    receipt=setup.update_path(p)
    if not os.path.lexists(receipt):return True
    targets=[p['state'],p['config'],receipt,p['code']/'.pauk-owner.json',
             p['code']/'health.py',p['code']/'recover.py']
    expected={name:runtime.read(name) for name in targets}
    names={str(name).lstrip('/'):name for name in targets}
    directory=Path(collector.LOCAL_ROOTS[role])/report['id']
    runtime.parents(directory)
    source=directory/'manifest.json'
    raw=collector.read(source,2<<20)
    if hashlib.sha256(raw).hexdigest()!=report['manifest_sha256']:
        raise RuntimeError('The backup manifest changed during monitoring verification')
    doc=collector.decode(raw)
    if doc['status']!='verified' or doc['id']!=report['id'] or doc['created_at']!=report['created_at']:
        raise RuntimeError('Unexpected recovery copy identity')
    config=doc['files']['configuration.tgz']
    size=config['size_bytes' if role=='panel' else 'size']
    fd=os.open(directory/'configuration.tgz',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode&0o022
                or info.st_size!=size or not 0<size<=64<<30):
            raise RuntimeError('Unsafe recovery archive')
        digest=hashlib.sha256()
        while data:=f.read(1<<20):digest.update(data)
        if f.tell()!=size or digest.hexdigest()!=config['sha256']:
            raise RuntimeError('The recovery archive changed')
        f.seek(0)
        seen=set()
        with tarfile.open(fileobj=f,mode='r|gz') as archive:
            for member in archive:
                if member.name not in names:continue
                name=names[member.name]
                if name in seen or not member.isfile() or member.uid!=0 or member.gid!=0:
                    raise RuntimeError('Unexpected monitoring recovery member')
                data,meta=expected[name]
                if (member.mode!=meta['mode'] or member.size!=len(data)
                        or archive.extractfile(member).read(len(data)+1)!=data):return False
                seen.add(name)
        if os.fstat(f.fileno()).st_mtime_ns!=info.st_mtime_ns:
            raise RuntimeError('Recovery archive changed while reading')
    if seen!=set(targets):return False
    if raw!=collector.read(source,2<<20) or any(runtime.read(name)!=record for name,record in expected.items()):
        raise RuntimeError('Monitoring installation changed while checking the archive')
    return True


def finish(layout,result):
    """A completed install needs a recovery copy containing its own files.

    This runs after releasing the source backup lock. On interruption the next
    call first inspects the existing copy/job; it never restarts it to observe.
    The ready journal is not rewritten after copying, avoiding a circular hash.
    """
    collector=module('health_setup_collector',SUPPORT/'backup_health.py')
    installer=worker(layout);state=installer.check(anchor(layout))
    role='panel' if layout=='native' else 'bot'
    ready=datetime.fromisoformat(state['ready_at'])
    def covered():
        value=collector.local_backup(role)
        if value['state']!='verified':return None
        stamp=datetime.fromisoformat(value['created_at'].replace('Z','+00:00'))
        age=(datetime.now(timezone.utc)-stamp).total_seconds()
        if stamp<ready or not -30<=age<=36*3600:return None
        return value if protects_update(installer,collector,role,value) else None
    value=covered()
    if value is None:
        unit='vpn-platform-managed-backup.service' if layout=='native' else 'pauk-commerce-backup.service'
        run('systemctl','start',unit,timeout=1850 if layout=='native' else 950)
        value=covered()
        if value is None:raise RuntimeError('No verified recovery copy includes this health installation; inspect the same backup job')
        run('systemctl','start',installer.paths['unit'].name,timeout=55)
        installer.check_export(state)
    else:
        try:installer.check_export(state)
        except setup.StaleExport:
            # Retry a read-only export after a pause. The prior copy is already covered.
            run('systemctl','start',installer.paths['unit'].name,timeout=55)
            installer.check_export(state)
    return result|{'recovery_copy':value['id'],'local_tables':value['tables'],'independent_copy_verified':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['install','check','refresh'])
    parser.add_argument('--layout',required=True,choices=['native','commerce'])
    args=parser.parse_args()
    if os.geteuid()!=0:raise RuntimeError('Run with sudo')
    os.umask(0o077)
    with safety.lock(Path('/run/lock/pauk-backup-health-install.lock')):
        if args.layout=='native':
            source_lock=Path('/run/lock/vpn-platform-backup.lock');safety.no_pending()
        else:
            source_lock=Path('/var/lib/pauk-bot-backups/.lock')
            if os.path.lexists(runtime.PENDING):raise RuntimeError('An unfinished commerce update was preserved')
        with safety.lock(source_lock):
            if args.action=='install':result=ensure(args.layout)
            else:
                installer=worker(args.layout);state=installer.check(anchor(args.layout))
                if args.action=='refresh':
                    run('systemctl','start',installer.paths['unit'].name,timeout=55)
                    installer.check_export(state)
                result={'status':'ready','layout':args.layout,'changed':args.action=='refresh'}
        if args.action=='install':result=finish(args.layout,result)
        print(json.dumps(result))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from None
