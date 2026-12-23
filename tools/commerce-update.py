#!/usr/bin/env python3
"""Adopt a compatible existing Compose bot without replacing its database.

The complete original Compose chain remains intact. Recovery rolls back only
application/proxy files and backup ownership, never live PostgreSQL rows.
"""
from __future__ import annotations

import argparse
import contextlib
import grp
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]
SUPPORT=ROOT/'distribution/0.12.113/support'
PENDING=Path('/var/lib/pauk-commerce-maintenance/pending.json')
JOURNALS=Path('/var/lib/pauk-commerce-updates')
BACKUP_CODE=Path('/usr/local/libexec/pauk-bot-backup/host_backup.py')
BACKUP_CONFIG=Path('/etc/pauk-bot-backup.json')
OLD_BACKUP='83cb3c8b042eda9e6e4107b7270644b7bb19e8d4121ffa53371a780b8b7f1e14'
GUARDED_BACKUP='22144621ef365558092c61ec08767b03c38f61a4b7d058af8a423f24071d7be2'
REQUIRED={'public.telegram_users','public.vpn_accounts','public.orders','public.plans',
          'public.reseller_profiles','public.web_customers'}
OPERATION='pauk-commerce-update-2.1.28'
LOG_DIR=JOURNALS/'logs'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result)
    return result


safety=module('commerce_update_safety',ROOT/'tools/0113-update.py')
installer=module('commerce_installer',ROOT/'tools/commerce.py')
legacy=module('commerce_legacy',SUPPORT/'commerce_legacy.py')
volumes=module('commerce_volume',SUPPORT/'commerce_volume.py')
proxy=module('commerce_proxy',SUPPORT/'commerce_proxy.py')
postgres=module('commerce_postgres',SUPPORT/'native_postgres_backup.py')
runtime=module('commerce_adopted_runtime',SUPPORT/'commerce_runtime.py')
startup=module('commerce_adopted_boot',SUPPORT/'commerce_adopted_boot.py')
proxy_successor=module('commerce_proxy_successor',SUPPORT/'commerce_proxy_successor.py')
run=legacy.run
PRIVATE_VALUES=set()


def command_failure(executable,code,stderr):
    folder=LOG_DIR;safety.safe_parents(folder)
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    if stat.S_IMODE(folder.stat().st_mode)!=0o700:raise RuntimeError('Unsafe private diagnostic directory')
    raw=stderr[-65536:]
    for value in sorted(PRIVATE_VALUES,key=len,reverse=True):
        if len(value)>5:raw=raw.replace(value.encode(),b'[private value]')
    path=folder/'commands.log'
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'ab') as log:
        info=os.fstat(log.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1
                or stat.S_IMODE(info.st_mode)!=0o600):raise RuntimeError('Unsafe private diagnostic file')
        # Preserve earlier diagnostics; never let an error fill the filesystem.
        if info.st_size+len(raw)>8*1024*1024:return path
        log.write((executable+' failed ('+str(code)+')\n').encode()+raw+b'\n');log.flush();os.fsync(log.fileno())
    return path


def private(path):
    raw=safety.read_file(path)
    if stat.S_IMODE(path.stat().st_mode)!=0o600:raise RuntimeError('Private state must have mode0600')
    return json.loads(raw)


def no_pending():
    safety.safe_parents(PENDING.parent)
    if PENDING.parent.exists() and stat.S_IMODE(PENDING.parent.stat().st_mode)!=0o700:
        raise RuntimeError('Unsafe commerce maintenance directory')
    if os.path.lexists(PENDING):raise RuntimeError('Unresolved commerce update; inspect its journal or run recover')


def backup_context():
    if not os.path.lexists(BACKUP_CODE) and not os.path.lexists(BACKUP_CONFIG):return None
    data=private(BACKUP_CONFIG)
    if safety.sha(BACKUP_CODE) not in {OLD_BACKUP,GUARDED_BACKUP}:
        raise RuntimeError('Unknown host-backup implementation; preserve its existing safety rules')
    root=Path(data['root']);safety.safe_parents(root)
    if not root.is_absolute() or root.resolve()!=root:raise RuntimeError('Unsafe host-backup root')
    return {'root':str(root),'config':legacy.file_record(BACKUP_CONFIG,safety)}


def ensure_backup_guard(backup):
    if backup is None:return
    with safety.lock(Path(backup['root'])/'.lock'):
        no_pending()
        current=safety.sha(BACKUP_CODE)
        if current==OLD_BACKUP:
            payload=SUPPORT/'bot_host_backup_guarded.py'
            if safety.sha(payload)!=GUARDED_BACKUP:raise RuntimeError('Backup guard payload changed')
            safety.atomic_bytes(BACKUP_CODE,safety.read_file(payload),0o700)
        elif current!=GUARDED_BACKUP:raise RuntimeError('Host-backup implementation changed')
    # Processes loaded before the replacement must finish. Their old code does
    # not know this maintenance boundary, even if currently waiting on .lock.
    deadline=time.monotonic()+240
    while True:
        found=False
        for entry in Path('/proc').iterdir():
            if not entry.name.isdecimal() or int(entry.name)==os.getpid():continue
            try:args=(entry/'cmdline').read_bytes().split(b'\0')
            except (OSError,ProcessLookupError):continue
            if str(BACKUP_CODE).encode() in args:found=True;break
        if not found:return
        if time.monotonic()>deadline:raise RuntimeError('An earlier backup process is still active; no update started')
        time.sleep(.5)


def backup_lock(backup):
    return safety.lock(Path(backup['root'])/'.lock') if backup else contextlib.nullcontext()


def boot_service():return startup.Boot(safety,runtime,run,BACKUP_CONFIG)


def compatible(identifier,image,proxy_kind,proxy_path,db=None):
    before=legacy.inspect(identifier)
    if not before['State']['Running']:raise RuntimeError('The selected bot must be running')
    context,resolved=legacy.compose_context(before,safety)
    if context['service']!='bot' or not {'bot','postgres','redis'}.issubset(resolved.get('services',{})):
        raise RuntimeError('This adoption path requires the existing bot/postgres/redis service mapping')
    startup.check_conflicts(context,run,safety)
    for obj in runtime.objects(context['project'],'container'):
        for mount in obj['Mounts']:
            if mount['Type']=='bind':
                if mount['RW']:raise RuntimeError('Writable host bind mounts require a reviewed startup migration')
                safety.read_file(Path(mount['Source']))
    probe=legacy.app_probe(before)
    if probe['version']!='2.1.25' or probe['uid']!=0:
        raise RuntimeError('This adoption path supports the compatible root-owned bot2.1.25 only')
    source=installer.SOURCE
    models={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (source/'app/models').glob('*.py')}
    if not models or probe['models']!=models:raise RuntimeError('Database models differ; a reviewed schema migration is required')
    digest=installer.source_digest()
    candidate=legacy.inspect(image,'image')
    if (candidate['Config'].get('User')!='10001:10001'
            or (candidate['Config'].get('Labels') or {}).get('org.pauk.source-manifest')!=digest):
        raise RuntimeError('Candidate image provenance or application user differs from the release')
    service=resolved['services'][context['service']]
    if service.get('privileged') or service.get('cap_add') or service.get('devices') or service.get('pid')=='host':
        raise RuntimeError('Privileged host settings require an explicit migration review')
    if len(before['Mounts'])!=1:raise RuntimeError('Unexpected application mounts; no host paths were adopted')
    security=service.get('security_opt') or []
    if any('unconfined' in value for value in security):raise RuntimeError('Unconfined application settings require review')
    temporary=service.get('tmpfs') or []
    for mount in temporary:
        if mount.split(':',1)[0]=='/tmp' and (':' not in mount or not {'rw','nosuid','nodev','noexec'}.issubset(set(mount.split(':',1)[1].split(',')))):
            raise RuntimeError('Existing temporary directory needs a reviewed isolation upgrade')
    volume=legacy.volume_context(before,context,volumes)
    legacy.no_other_writers(volume,before['Id'])
    ports=before['NetworkSettings'].get('Ports') or {}
    bound=[v for values in ports.values() if values for v in values if v['HostPort']=='8088']
    if len(bound)!=1 or bound[0]['HostIp']!='127.0.0.1':
        raise RuntimeError('The commerce backend must expose port8088 only on127.0.0.1')
    env=legacy.environment(before)
    PRIVATE_VALUES.update(env.values())
    if env.get('WEB_PROXY_SECRET'):raise RuntimeError('Existing authenticated proxy must be preserved by its own update workflow')
    origin=urlsplit(probe['public_origin'])
    if (origin.scheme!='https' or not origin.hostname or origin.username or origin.password
            or not re.fullmatch(r'[A-Za-z0-9.-]+',origin.hostname)
            or origin.path not in {'','/'} or origin.query or origin.fragment):
        raise RuntimeError('A canonical HTTPS commerce origin is required')
    if not proxy_path.is_absolute() or proxy_path.resolve()!=proxy_path:raise RuntimeError('Select an ordinary protected host proxy file')
    original_proxy=safety.read_file(proxy_path)
    # Parse now, before any backup or application modification.
    proxy.patch(original_proxy.decode(),proxy_kind,'a'*43)
    proxy_unit=proxy_kind+'.service'
    run('systemctl','is-active','--quiet',proxy_unit)
    legacy.proxy_binding(proxy_kind,proxy_path)
    group=run('systemctl','show',proxy_unit,'-p','Group','--value').decode().strip()
    user=run('systemctl','show',proxy_unit,'-p','User','--value').decode().strip()
    if proxy_kind=='caddy':
        if user not in {'','root','caddy'} or group not in {'','root','caddy'}:raise RuntimeError('Unrecognized Caddy service identity')
        proxy_gid=grp.getgrnam('caddy').gr_gid if user=='caddy' else 0
    else:
        if user not in {'','root'}:raise RuntimeError('Nginx master must be able to read private proxy headers')
        proxy_gid=0
    old_image=legacy.inspect(before['Image'],'image')
    defaults=legacy.environment(old_image)
    explicit=legacy.preserved_environment(before,old_image)
    explicit.pop('WEB_PROXY_SECRET',None)  # This empty setting is intentionally replaced by a generated credential.
    base=json.loads(run(*legacy.compose_args(context),'config','--format','json'))['services'][context['service']]
    base_environment=defaults|legacy.rendered_environment(base)
    if any(base_environment.get(k)!=value for k,value in explicit.items()):
        raise RuntimeError('Original Compose settings differ from the running application; resolve them before updating')
    image_environment={k:value for k,value in explicit.items()
                       if k not in legacy.rendered_environment(base) and defaults.get(k)==value}
    database=legacy.database_context(before,context,db)
    PRIVATE_VALUES.update(legacy.environment(legacy.inspect(database['container_id'])).values())
    backup=backup_context()
    if backup:
        cfg=private(BACKUP_CONFIG)
        if (legacy.inspect(cfg['bot'])['Id']!=before['Id']
                or legacy.inspect(cfg['database'])['Id']!=database['container_id']):
            raise RuntimeError('The host-backup configuration belongs to another commerce deployment')
        allowed=Path(cfg['project_root']);safety.safe_parents(allowed)
        if (not allowed.is_absolute() or allowed.resolve()!=allowed
                or any(not Path(name).is_relative_to(allowed) for name in context['compose_files']+[str(Path(context['workdir'])/'.env')])):
            raise RuntimeError('The existing host backup cannot safely capture this Compose deployment')
        if not any(proxy_path==Path(name) or proxy_path.is_relative_to(Path(name)) for name in cfg['configuration_paths']):
            raise RuntimeError('The selected host proxy must be included in configuration backups')
    return {'operation':OPERATION,'schema':1,'context':context,'database':database,'backup':backup,
            'old_image':before['Image'],'old_container':before['Id'],'old_version':probe['version'],
            'candidate_image':candidate['Id'],'source_sha256':digest,'volume':volume,
            'explicit_environment':explicit,'public_origin':probe['public_origin'],
            'inherited_image_environment':image_environment,
            'existing_isolation':{'security_opt':security,'cap_drop':service.get('cap_drop') or [],'tmpfs':temporary},
            'proxy':{'path':str(proxy_path),'kind':proxy_kind,'gid':proxy_gid,
                     'before':legacy.file_record(proxy_path,safety)},'phase':'checked'}


def selected(journal,allow_missing=False):
    ids=run('docker','ps','-aq','--filter','label=com.docker.compose.project='+journal['context']['project'],
            '--filter','label=com.docker.compose.service='+journal['context']['service']).decode().split()
    if not ids and allow_missing:return None
    if len(ids)!=1:raise RuntimeError('Expected exactly one owned application container')
    value=legacy.inspect(ids[0]);labels=value['Config'].get('Labels') or {}
    if value['Image'] not in {journal['old_image'],journal['candidate_image']}:
        raise RuntimeError('The application was replaced outside this update; it was left untouched')
    if value['Id']!=journal['old_container'] and labels.get('org.pauk.commerce-update')!=journal['nonce']:
        raise RuntimeError('Application belongs to another update')
    return value


def save(journal,phase):
    journal['phase']=phase;safety.atomic_json(Path(journal['journal']),journal)


def own_marker(journal):
    safety.safe_parents(PENDING.parent)
    marker=private(PENDING)
    if marker!={'operation':OPERATION,'nonce':journal['nonce'],'journal':journal['journal']}:
        raise RuntimeError('Refusing a foreign maintenance boundary')


def clear_marker(journal):
    own_marker(journal);PENDING.unlink();safety.fsync_dir(PENDING.parent)


def unchanged(journal):
    legacy.check_files(journal['context']['files'],safety)
    if journal.get('backup'):
        approved=[journal['backup']['config']]
        if journal['backup'].get('after_config'):approved.append(journal['backup']['after_config'])
        successor=proxy_successor.binding(journal,safety)
        if successor:approved.append(successor['backup_config'])
        if legacy.file_record(BACKUP_CONFIG,safety) not in approved:
            raise RuntimeError('Host-backup settings changed; no settings were overwritten')
    for name in ['overlay','rollback_overlay']:
        if safety.sha(Path(journal[name]))!=journal[name+'_sha256']:raise RuntimeError('Managed overlay changed')
    db=legacy.inspect(journal['database']['container_id'])
    if (db['Id']!=journal['database']['container_id'] or db['Image']!=journal['database']['image_id']
            or not db['State']['Running']
            or legacy.env_digest(legacy.environment(db))!=journal['database']['environment_sha256']
            or (db['Config'].get('Labels') or {}).get('com.docker.compose.project')!=journal['context']['project']):
        raise RuntimeError('The database identity changed')


def compose(journal,overlay,*args,timeout=150):
    unchanged(journal)
    return run(*legacy.compose_args(journal['context']),'-f',journal[overlay],*args,timeout=timeout)


def proxy_replace(journal,new):
    config=journal['proxy'];path=Path(config['path'])
    expected={config['before']['sha256'],config['after_sha256']}
    if safety.sha(path) not in expected:raise RuntimeError('Proxy configuration changed outside this update')
    source=Path(journal['journal']).parent/('proxy-new' if new else 'proxy-original')
    raw=safety.read_file(source)
    if hashlib.sha256(raw).hexdigest()!=(config['after_sha256'] if new else config['before']['sha256']):
        raise RuntimeError('Saved proxy configuration changed')
    safety.atomic_bytes(path,raw,0o640 if new else config['before']['mode'])
    os.chown(path,0,config['gid'] if new else config['before']['gid'])
    with path.open('rb') as value:os.fsync(value.fileno())
    if config['kind']=='caddy':run('caddy','validate','--config',str(path),'--adapter','caddyfile')
    else:run('nginx','-t')
    run('systemctl','reload',config['kind']+'.service')


def ready(journal,new):
    deadline=time.monotonic()+150
    while time.monotonic()<deadline:
        try:
            info=selected(journal)
            if not info['State']['Running'] or info['Image']!=(journal['candidate_image'] if new else journal['old_image']):
                raise ValueError('Application is not running the selected image')
            env=legacy.environment(info)
            if any(env.get(key)!=value for key,value in journal['explicit_environment'].items()):
                raise RuntimeError('Original application settings were not preserved')
            if new:
                host=info['HostConfig']
                if (info['Config']['User']!='10001:10001' or not host['ReadonlyRootfs']
                        or 'ALL' not in (host.get('CapDrop') or [])
                        or not any(v.startswith('no-new-privileges') for v in host.get('SecurityOpt') or [])
                        or env.get('WEB_PROXY_SECRET')!=journal['proxy_secret']):
                    raise RuntimeError('Application isolation or proxy credential differs from the journal')
            con=http.client.HTTPConnection('127.0.0.1',8088,timeout=3)
            try:
                con.request('GET','/health');reply=con.getresponse();value=json.loads(reply.read(16384))
            finally:con.close()
            if reply.status==200 and value.get('status')=='ok' and value.get('version')==('2.1.28' if new else '2.1.25'):
                return
        except (ValueError,OSError,http.client.HTTPException):pass
        time.sleep(.5)
    raise RuntimeError('Application did not become ready; use the durable recovery workflow')


def update(journal):
    no_pending();ensure_backup_guard(journal['backup'])
    with backup_lock(journal['backup']):
        no_pending();legacy.check_files(journal['context']['files'],safety)
        nonce=secrets.token_hex(24);folder=JOURNALS/nonce
        safety.safe_parents(folder);folder.mkdir(mode=0o700,parents=True)
        managed=Path(journal['context']['workdir'])/'.pauk-managed-updates'/nonce
        safety.safe_parents(managed);managed.mkdir(mode=0o700,parents=True)
        journal.update(nonce=nonce,journal=str(folder/'journal.json'),proxy_secret=secrets.token_urlsafe(40))
        PRIVATE_VALUES.add(journal['proxy_secret'])
        proxy_path=Path(journal['proxy']['path'])
        if legacy.file_record(proxy_path,safety)!=journal['proxy']['before']:raise RuntimeError('Proxy changed after discovery')
        raw=safety.read_file(proxy_path)
        safety.atomic_bytes(folder/'proxy-original',raw)
        changed=proxy.patch(raw.decode(),journal['proxy']['kind'],journal['proxy_secret']).encode()
        safety.atomic_bytes(folder/'proxy-new',changed)
        journal['proxy']['after_sha256']=hashlib.sha256(changed).hexdigest()
        # Values moved out of a custom old image must remain private and literal.
        additions={k:value.replace('$','$$') for k,value in journal['inherited_image_environment'].items()}
        additions['WEB_PROXY_SECRET']=journal['proxy_secret']
        if not journal['explicit_environment'].get('PUBLIC_BASE_URL'):additions['PUBLIC_BASE_URL']=journal['public_origin']
        service=journal['context']['service']
        spec={'image':journal['candidate_image'],'user':'10001:10001','read_only':True,
              'environment':additions,'labels':{'org.pauk.commerce-update':nonce}}
        previous=journal['existing_isolation']
        if 'ALL' not in previous['cap_drop']:spec['cap_drop']=['ALL']
        if not any(v.split(':',1)[0]=='no-new-privileges' for v in previous['security_opt']):
            spec['security_opt']=['no-new-privileges:true']
        if not any(v.split(':',1)[0]=='/tmp' for v in previous['tmpfs']):
            spec['tmpfs']=['/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777']
        target={'services':{service:spec}}
        # JSON environment strings are literal Compose values, not .env shell
        # input. Compose interpolation is disabled for generated secret strings
        # by using only a safe URL alphabet.
        rollback={'services':{service:{'image':journal['old_image'],'labels':{'org.pauk.commerce-update':nonce}}}}
        for key,data in [('overlay',target),('rollback_overlay',rollback)]:
            path=managed/(key+'.json');safety.atomic_json(path,data)
            journal[key]=str(path);journal[key+'_sha256']=safety.sha(path)
        save(journal,'prepared')
        # Compose normalizes isolation options and may reject duplicate entries
        # across overlays. Detect merge/interpolation problems while the old
        # process is still serving requests.
        effective=json.loads(compose(journal,'overlay','config','--format','json'))['services'][service]
        # `compose config` doubles literal dollars so its output can itself be
        # loaded as Compose input. The running container receives one dollar.
        actual=legacy.rendered_environment(effective)
        if any(actual.get(k)!=v for k,v in journal['explicit_environment'].items()):
            raise RuntimeError('Original Compose chain no longer reproduces the running environment')
        if (effective['image']!=journal['candidate_image'] or str(effective.get('user'))!='10001:10001'
                or not effective.get('read_only') or 'ALL' not in (effective.get('cap_drop') or [])
                or not any(v.split(':',1)[0]=='no-new-privileges' for v in effective.get('security_opt') or [])):
            raise RuntimeError('Merged Compose settings do not enforce the requested application isolation')
        safety.atomic_json(PENDING,{'operation':OPERATION,'nonce':nonce,'journal':journal['journal']})
        print(json.dumps({'phase':'checkpointing','journal':journal['journal']}),flush=True)
        expected=postgres.database_dump(journal['database']['container_id'],folder/'database.dump',required=REQUIRED)
        check=postgres.inspect_dump(folder/'database.dump',journal['database']['image_id'],
                  journal['database']['uid'],journal['database']['gid'],expected,required=REQUIRED)
        safety.atomic_json(folder/'database-verification.json',check)
        journal['database_dump_sha256']=safety.sha(folder/'database.dump')
        save(journal,'checkpoint_verified')
        unchanged(journal);save(journal,'stop_intent')
        run('docker','stop','--time','45',selected(journal)['Id'],timeout=60)
        legacy.no_other_writers(journal['volume'])
        if selected(journal)['State']['Running']:raise RuntimeError('Original application did not stop')
        with volumes.Volume(journal['volume']['root']) as volume:
            plan=volume.plan();safety.atomic_json(folder/'volume-plan.json',plan)
            journal['volume_plan_sha256']=safety.sha(folder/'volume-plan.json')
            save(journal,'ownership_intent');volume.apply(plan)
        save(journal,'ownership_ready')
        save(journal,'proxy_intent');proxy_replace(journal,True);save(journal,'proxy_ready')
        save(journal,'start_intent')
        compose(journal,'overlay','up','-d','--no-build','--no-deps',service)
        ready(journal,True);unchanged(journal)
        boot_service().prepare(journal,SUPPORT/'commerce_runtime.py',save)
        boot_service().install(journal,SUPPORT/'commerce_runtime.py',save)
        finish_startup(journal)
        print(json.dumps({'status':'ready','version':'2.1.28','journal':journal['journal'],
                          'database_restored_over_live':False,'verified_tables':check['tables']}))


def finish_startup(journal):
    # Backups remain locked across the brief marker handoff: an enabled startup
    # unit must use its normal pending check, not a bypass flag. At this point
    # the application already runs and the complete frozen boot plan is valid.
    save(journal,'ready');clear_marker(journal)
    try:
        boot_service().activate(journal)
        ready(journal,True);unchanged(journal)
    except BaseException:
        if not os.path.lexists(PENDING):
            safety.atomic_json(PENDING,{'operation':OPERATION,'nonce':journal['nonce'],'journal':journal['journal']})
        else:own_marker(journal)  # Never overwrite or remove another operation.
        save(journal,'boot_activation_failed')
        raise


def recover():
    marker=private(PENDING)
    if (marker.get('operation')!=OPERATION or not re.fullmatch(r'[a-f0-9]{48}',marker.get('nonce',''))
            or marker.get('journal')!=str(JOURNALS/marker['nonce']/'journal.json')):
        raise RuntimeError('Foreign maintenance marker was left untouched')
    journal=private(Path(marker['journal']));own_marker(journal)
    if journal.get('proxy_successor'):
        raise RuntimeError('A later completed proxy migration is recorded; this older application rollback cannot replace it')
    PRIVATE_VALUES.update(journal['explicit_environment'].values());PRIVATE_VALUES.add(journal['proxy_secret'])
    if journal.get('operation')!=OPERATION or journal.get('schema')!=1:raise RuntimeError('Unsupported update journal')
    with backup_lock(journal['backup']):
        own_marker(journal);unchanged(journal)
        phase=journal['phase']
        if phase in {'prepared','checkpoint_verified','rolled_back'}:
            # The original process was never stopped. No files changed.
            ready(journal,False)
        else:
            boot_service().rollback(journal)
            current=selected(journal,allow_missing=True)
            if current:run('docker','stop','--time','45',current['Id'],timeout=60)
            legacy.no_other_writers(journal['volume'])
            folder=Path(journal['journal']).parent;plan_path=folder/'volume-plan.json'
            if 'volume_plan_sha256' in journal:
                if safety.sha(plan_path)!=journal['volume_plan_sha256']:raise RuntimeError('Ownership plan changed')
                with volumes.Volume(journal['volume']['root']) as volume:
                    journal['volume_recovery']=volume.rollback(private(plan_path))
            proxy_replace(journal,False)
            compose(journal,'rollback_overlay','up','-d','--no-build','--no-deps',journal['context']['service'])
            ready(journal,False)
        unchanged(journal);save(journal,'rolled_back');clear_marker(journal)
        print(json.dumps({'status':'rolled_back','version':'2.1.25','database_restored_over_live':False,
                          'new_backup_files_retained':journal.get('volume_recovery',{}).get('retained_new_files',0)}))


def already_updated(args):
    info=legacy.inspect(args.container);nonce=(info['Config'].get('Labels') or {}).get('org.pauk.commerce-update','')
    if not re.fullmatch(r'[a-f0-9]{48}',nonce):return False
    journal=private(JOURNALS/nonce/'journal.json')
    if journal.get('phase')!='ready' or journal.get('operation')!=OPERATION:return False
    image=legacy.inspect(args.image,'image')
    successor=proxy_successor.binding(journal,safety)
    active_proxy=successor['proxy'] if successor else journal['proxy']
    if (journal['candidate_image']!=image['Id'] or args.proxy_kind!=active_proxy['kind']
            or str(args.proxy_config)!=active_proxy['path']):
        raise RuntimeError('Installed update differs from the selected candidate or proxy')
    unchanged(journal);ready(journal,True)
    if safety.sha(args.proxy_config)!=active_proxy['after_sha256']:
        raise RuntimeError('The authenticated proxy configuration changed')
    if not journal.get('boot'):
        if args.command=='check':
            raise RuntimeError('Application is current but installed startup is missing; run update to configure it')
        startup.check_conflicts(journal['context'],run,safety)
        ensure_backup_guard(journal['backup'])
        with backup_lock(journal['backup']):
            no_pending();unchanged(journal)
            safety.atomic_json(PENDING,{'operation':OPERATION,'nonce':journal['nonce'],'journal':journal['journal']})
            boot_service().prepare(journal,SUPPORT/'commerce_runtime.py',save)
            boot_service().install(journal,SUPPORT/'commerce_runtime.py',save)
            finish_startup(journal)
    else:
        if args.command=='update':boot_service().activate(journal)
        else:boot_service().verify(journal)
        run('systemctl','is-active','--quiet',journal['boot']['unit'])
    print(json.dumps({'status':'ready','version':'2.1.28','already_updated':True,'restart_performed':False}))
    return True


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    for action in ['check','update']:
        part=sub.add_parser(action);part.add_argument('--container',required=True)
        part.add_argument('--image',required=True);part.add_argument('--database')
        part.add_argument('--proxy-kind',choices=['caddy','nginx'],required=True)
        part.add_argument('--proxy-config',type=Path,required=True)
    sub.add_parser('recover');args=parser.parse_args()
    if os.geteuid()!=0:parser.error('Run with sudo')
    os.umask(0o077)
    legacy.FAILURE_HANDLER=command_failure
    with safety.lock(Path('/run/lock/pauk-commerce-update.lock')):
        if args.command=='recover':recover();return
        no_pending()
        if already_updated(args):return
        record=compatible(args.container,args.image,args.proxy_kind,args.proxy_config,args.database)
        if args.command=='check':
            print(json.dumps({'status':'compatible','from':'2.1.25','to':'2.1.28',
                 'compose_files':len(record['context']['compose_files']),'models_identical':True,
                 'backup_guard_required':record['backup'] is not None,'database_writes':False}))
        else:update(record)


if __name__=='__main__':
    try:main()
    except subprocess.TimeoutExpired:
        raise SystemExit('Operation timed out. Inspect the existing job and maintenance journal before retrying.') from None
    except (ValueError,KeyError,OSError,RuntimeError) as error:
        raise SystemExit(str(error)) from None
