"""Owned, resumable installation of read-only backup evidence collectors."""
from __future__ import annotations
import ast
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile

PURPOSE='pauk-backup-health-install-v1'
DIRECTORY_PURPOSE='pauk-backup-health-directory-v1'
OUTPUT=Path('/var/lib/pauk-backup-health')


LEGACY_PROGRAM='f714aded58dcf7cca45d85957fa014641d52efd5236ce2edf160874c0995f8cf'
LEGACY_RECOVERY='a24c7efad338b64dbcc6c41bbdf5ebfd2e6d3c1ec4044d01a4327eb1464d6e68'
UPDATE_PURPOSE='pauk-backup-health-update-v1'


def content(record):
    return base64.b64decode(record['data_b64'],validate=True)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def programs(paths):
    # Publish recovery first so the new collector is never paired with old recovery.
    return tuple(str(paths['code']/name) for name in ('recover.py','health.py'))


def config_for(layout,digest):
    value={'schema':1,'purpose':'pauk-portable-backup-health-v1','layout':layout,'program_sha256':digest}
    return (json.dumps(value,sort_keys=True)+'\n').encode()


def transition(paths,current,state):
    """Match the exact archived generation. Never infer ownership from a filename."""
    base=state['blueprint']
    if base==current:return None
    files=base['files']
    old=dict(current['files'])
    target=dict(old)
    for name,digest in zip(programs(paths),(LEGACY_RECOVERY,LEGACY_PROGRAM)):
        record=files[name]
        if (set(record)!={'mode','data_b64'} or type(record['mode']) is not int
                or record['mode']!=0o700 or sha(content(record))!=digest):
            raise RuntimeError('Unrecognized backup monitoring version was preserved')
        old[name]=record
    config=str(paths['config'])
    old[config]=target[config]={'mode':0o600,'data_b64':base64.b64encode(config_for(current['layout'],LEGACY_PROGRAM)).decode()}
    if base!=dict(current,files=old):
        raise RuntimeError('Changed monitoring source, configuration or units were preserved')
    return dict(current,files=target)


def binding(paths,target,source,state):
    files=target['files']
    recovery,program=programs(paths)
    return dict(schema=1,purpose=UPDATE_PURPOSE,layout=target['layout'],nonce=state['nonce'],
                original_ready_at=state['ready_at'],source_sha256=sha(source),config_sha256=sha(content(files[str(paths['config'])])),
                program_sha256=sha(content(files[program])),recovery_sha256=sha(content(files[recovery])))


def validate_update(value,expected,*,pending=False):
    if (not isinstance(value,dict) or set(value)!=set(expected)|{'phase','published_at','ready_at'}
            or type(value['schema']) is not int or any(value[k]!=v for k,v in expected.items())
            or value['phase'] not in (('prepared','published','ready') if pending else ('ready',))):
        raise RuntimeError('Monitoring update is incomplete or belongs to another installation')
    previous=datetime.fromisoformat(expected['original_ready_at'])
    if previous.tzinfo is None:raise RuntimeError('Invalid original completion time')
    stamps=[previous]
    for field,needed in [('published_at',value['phase']!='prepared'),('ready_at',value['phase']=='ready')]:
        if not needed and value[field] is None:continue
        if not needed or not isinstance(value[field],str):raise RuntimeError('Invalid monitoring update time')
        t=datetime.fromisoformat(value[field])
        if (t.tzinfo is None or t<stamps[-1] or t<=previous or (t-datetime.now(timezone.utc)).total_seconds()>30):
            raise RuntimeError('Invalid monitoring update order')
        stamps.append(t)


def update_path(paths):
    return paths['config'].parent/'backup-health-update.json'


class StaleExport(RuntimeError):
    """The service may be paused between healthy exports."""


def checkpoint(_stage):
    """Isolated fault tests replace this no-op only."""


def defaults(layout):
    if layout not in {'native','commerce'}:raise RuntimeError('Unsupported health layout')
    env=Path('/etc/vpn-platform' if layout=='native' else '/etc/pauk-commerce')
    code=Path('/usr/local/libexec/vpn-platform' if layout=='native' else '/usr/local/libexec/pauk-commerce')/'backup-health'
    prefix='vpn-platform' if layout=='native' else 'pauk-commerce'
    return {'state':env/'backup-health-install.json','config':env/'backup-health.json','code':code,
            'output':OUTPUT if layout=='native' else Path('/var/lib/pauk-commerce-backup-health'),
            'unit':Path('/etc/systemd/system')/(prefix+'-backup-health.service'),
            'timer':Path('/etc/systemd/system')/(prefix+'-backup-health.timer')}


class Setup:
    def __init__(self,safety,runtime,run,rename_new,support,layout,*,paths=None,export_check=None):
        self.safety,self.runtime,self.run,self.rename_new=safety,runtime,run,rename_new
        self.support,self.layout,self.export_check=Path(support),layout,export_check
        self.paths=defaults(layout)
        if paths:self.paths.update({k:Path(v) for k,v in paths.items()})
        if set(self.paths)!=set(defaults(layout)):raise RuntimeError('Unknown health installation path')
        for p in self.paths.values():
            if not p.is_absolute() or p.resolve()!=p or re.search(r'[\s%\\]',str(p)):
                raise RuntimeError('Unsupported health installation path')

    def private(self,path):
        raw,meta=self.runtime.read(path)
        if meta!={'uid':0,'gid':0,'mode':0o600}:raise RuntimeError('Health installation journal must be private')
        def unique(pairs):
            value={}
            for k,v in pairs:
                if k in value:raise RuntimeError('Duplicate health installation key')
                value[k]=v
            return value
        return json.loads(raw,object_pairs_hook=unique)

    def marker(self,path,state):return {'purpose':DIRECTORY_PURPOSE,'nonce':state['nonce'],'path':str(path)}

    def owned_directory(self,path,state,mode):
        self.safety.safe_parents(path.parent)
        marker=self.marker(path,state)
        if os.path.lexists(path):
            self.runtime.parents(path)
            if stat.S_IMODE(path.stat().st_mode)!=mode or self.private(path/'.pauk-owner.json')!=marker:
                raise RuntimeError('An unowned health directory was preserved')
            return
        stage=path.parent/('.pauk-health-'+state['nonce'][:16]+'-'+path.name)
        if os.path.lexists(stage):
            self.runtime.parents(stage)
            entries=list(stage.iterdir())
            if stat.S_IMODE(stage.stat().st_mode)!=mode or (entries and (len(entries)!=1 or entries[0].name!='.pauk-owner.json' or self.private(entries[0])!=marker)):
                raise RuntimeError('Unrelated staged health files were preserved')
        else:
            stage.mkdir(mode=mode);os.chmod(stage,mode)
        if not (stage/'.pauk-owner.json').exists():self.safety.atomic_json(stage/'.pauk-owner.json',marker)
        checkpoint('directory-staged:'+path.name)
        self.rename_new(stage,path);self.safety.fsync_dir(path.parent)
        checkpoint('directory-published:'+path.name)

    def unit(self,key,*,missing=False):
        path=self.paths[key]
        if os.path.lexists(path.with_name(path.name+'.d')):
            raise RuntimeError('Existing health service overrides were preserved')
        raw=self.run('systemctl','show',path.name,'-p','LoadState','-p','FragmentPath','-p','DropInPaths')
        value=dict(line.split('=',1) for line in raw.decode().splitlines() if '=' in line)
        if missing and value.get('LoadState')=='not-found':return
        if value.get('LoadState')!='loaded' or value.get('FragmentPath')!=str(path) or value.get('DropInPaths'):
            raise RuntimeError('An unrelated loaded health service was preserved')

    def blueprint(self,anchor):
        if not isinstance(anchor,dict) or not anchor or any(not isinstance(k,str) or not isinstance(v,str) for k,v in anchor.items()):
            raise RuntimeError('Health source ownership proof is missing')
        program=self.safety.read_file(self.support/'backup_health.py');ast.parse(program)
        digest=hashlib.sha256(program).hexdigest()
        config=config_for(self.layout,digest)
        isolated='PrivateNetwork=yes\n' if self.layout=='commerce' else ''
        unit=f'''# PAUK managed read-only backup evidence v1
[Unit]
Description=PAUK read-only backup evidence
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {self.paths['code']}/health.py --config {self.paths['config']}
UMask=0077
TimeoutStartSec=45
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
{isolated}ReadWritePaths={self.paths['output']}
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
MemoryMax=128M
CPUQuota=20%
StandardOutput=journal
StandardError=null
'''.encode()
        timer=f'''# PAUK managed backup evidence timer v1
[Unit]
Description=PAUK refresh backup evidence
[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
AccuracySec=1s
Unit={self.paths['unit'].name}
[Install]
WantedBy=timers.target
'''.encode()
        files={}
        for path,raw,mode in [(self.paths['code']/'health.py',program,0o700),
                              (self.paths['code']/'recover.py',self.safety.read_file(self.support/'backup_health_recover.py'),0o700),
                              (self.paths['config'],config,0o600),
                              (self.paths['unit'],unit,0o644),(self.paths['timer'],timer,0o644)]:
            files[str(path)]={'data_b64':base64.b64encode(raw).decode(),'mode':mode}
        return {'layout':self.layout,'anchor':anchor,'files':files}

    def save(self,state,phase):
        state['phase']=phase;self.safety.atomic_json(self.paths['state'],state)

    def state(self,blueprint):
        if os.path.lexists(self.paths['state']):
            value=self.private(self.paths['state'])
            if (type(value.get('schema')) is not int or value['schema']!=1 or value.get('purpose')!=PURPOSE
                    or value.get('blueprint')!=blueprint or not re.fullmatch(r'[a-f0-9]{48}',value.get('nonce',''))
                    or value.get('phase') not in {'prepared','installing','starting','ready'}):
                raise RuntimeError('Existing health installation needs its explicit update procedure')
            return value
        for key in ['code','output','config','unit','timer']:
            if os.path.lexists(self.paths[key]):raise RuntimeError('Existing health files have no matching receipt; preserved')
        for key in ['unit','timer']:self.unit(key,missing=True)
        state={'schema':1,'purpose':PURPOSE,'nonce':secrets.token_hex(24),'phase':'prepared',
               'created_at':datetime.now(timezone.utc).isoformat(),'blueprint':blueprint}
        self.safety.atomic_json(self.paths['state'],state);checkpoint('journal-prepared')
        return state

    def verify_file(self,path,record):
        raw=base64.b64decode(record['data_b64'],validate=True)
        current,meta=self.runtime.read(path)
        if current!=raw or meta!={'uid':0,'gid':0,'mode':record['mode']}:
            raise RuntimeError('A changed health program or setting was preserved')

    def publish(self,path,record):
        if os.path.lexists(path):self.verify_file(path,record);return
        raw=base64.b64decode(record['data_b64'],validate=True)
        self.safety.safe_parents(path.parent)
        fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.pauk-health-file-')
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(raw);os.fchmod(f.fileno(),record['mode']);f.flush();os.fsync(f.fileno())
            # Atomic NOREPLACE; a destination appearing after preflight is never
            # overwritten. Unlike hard-link publication this also survives a
            # crash without temporarily making a managed file multi-link.
            checkpoint('before-publish:'+path.name)
            self.rename_new(Path(tmp),path);self.safety.fsync_dir(path.parent)
        finally:Path(tmp).unlink(missing_ok=True)

    def check_export(self,state):
        if self.export_check:return self.export_check(state)
        # The collector itself enforces a closed raw schema; also verify the
        # installed collector's role and a current timestamp without parsing
        # arbitrary command output or receiving any customer data.
        raw,meta=self.runtime.read(self.paths['output']/'raw.json')
        if meta['mode']!=0o640 or len(raw)>16384:raise RuntimeError('Unsafe health export')
        value=json.loads(raw)
        role='panel' if self.layout=='native' else 'bot'
        if value.get('schema')!=1 or value.get('role')!=role:raise RuntimeError('Health export belongs to another role')
        stamp=datetime.fromisoformat(value['generated_at'].replace('Z','+00:00'))
        age=(datetime.now(timezone.utc)-stamp).total_seconds()
        if age>300:raise StaleExport('The backup monitoring export has expired')
        if age < -30 or stamp<datetime.fromisoformat(state['created_at']):
            raise RuntimeError('No current health export from this installation')
        if self.layout=='native':
            summary,metadata=self.runtime.read(self.paths['output']/'summary.json')
            if len(summary)>16384 or metadata['mode']!=0o640:raise RuntimeError('Unsafe owner health summary')
            data=json.loads(summary)
            if data.get('schema')!=1 or data.get('generated_at')!=value['generated_at'] or {c.get('role') for c in data.get('cards',[])}!={'panel','bot'}:
                raise RuntimeError('Missing owner backup evidence')
        return value

    def original(self,current):
        if not os.path.lexists(self.paths['state']):
            if os.path.lexists(update_path(self.paths)):
                raise RuntimeError('Existing monitoring update has no original receipt')
            return current,None
        saved=self.private(self.paths['state'])
        if (saved.get('phase')=='ready') != ('ready_at' in saved):
            raise RuntimeError('Inconsistent monitoring completion receipt was preserved')
        target=transition(self.paths,current,saved)
        if target is None and os.path.lexists(update_path(self.paths)):
            raise RuntimeError('Unrelated monitoring update was preserved')
        return saved['blueprint'],target

    def inspect(self,state,plan,*,resume=False):
        if state['phase']!='ready':raise RuntimeError('Health installation is unfinished; resume install')
        if any(not os.path.lexists(self.paths[k]) for k in ['code','output']):
            raise RuntimeError('An installed health directory is missing; preserved')
        self.owned_directory(self.paths['code'],state,0o700)
        self.owned_directory(self.paths['output'],state,0o755)
        previous=state['blueprint']['files']
        changed=[]
        for name,record in plan['files'].items():
            if resume and name in programs(self.paths):
                raw,meta=self.runtime.read(Path(name))
                if meta!={'uid':0,'gid':0,'mode':0o700} or raw not in (content(previous[name]),content(record)):
                    raise RuntimeError('Changed monitoring program was preserved')
                if raw==content(record):changed.append(name)
            else:self.verify_file(Path(name),record)
        if resume and set(changed)=={programs(self.paths)[1]}:
            raise RuntimeError('Unexpected monitoring update order was preserved')
        for key in ['unit','timer']:self.unit(key)

    def update_binding(self,state,target):
        source,meta=self.runtime.read(self.paths['state'])
        if (meta!={'uid':0,'gid':0,'mode':0o600} or self.private(self.paths['state'])!=state):
            raise RuntimeError('The monitoring receipt changed during update')
        return binding(self.paths,target,source,state)

    def check(self,anchor):
        if not os.path.lexists(self.paths['state']):raise RuntimeError('Health collector is not installed')
        original,target=self.original(self.blueprint(anchor))
        state=self.state(original)
        if target is not None and os.path.lexists(update_path(self.paths)):
            update=self.private(update_path(self.paths))
            validate_update(update,self.update_binding(state,target))
            self.inspect(state,target)
            # Derive a recovery cutoff in memory only. Other components pin both original files.
            return dict(state,created_at=update['published_at'],ready_at=update['ready_at'])
        self.inspect(state,original)
        return state

    def upgrade(self,anchor,state,target):
        receipt=update_path(self.paths)
        fixed=self.update_binding(state,target)
        prior=state['blueprint']['files']
        recovery=receipt.parent/'backup-health-recovery.json'
        if os.path.lexists(recovery):
            value=self.private(recovery)
            if value!=dict(purpose='pauk-backup-health-recovery-v1',layout=self.layout,
                           source_sha256=fixed['source_sha256'],nonce=state['nonce'],phase='ready'):
                raise RuntimeError('Finish recovery before updating backup monitoring')
        def unchanged():
            if (self.private(receipt)!=update or self.update_binding(state,target)!=fixed):
                raise RuntimeError('The monitoring update changed during publication')
        def save(phase,field):
            unchanged()
            next_state=dict(update,phase=phase)
            next_state[field]=datetime.now(timezone.utc).isoformat()
            validate_update(next_state,fixed,pending=True)
            self.safety.atomic_json(receipt,next_state)
            return next_state
        if os.path.lexists(receipt):
            update=self.private(receipt)
            validate_update(update,fixed,pending=True)
        else:
            self.inspect(state,state['blueprint'])
            update=dict(fixed,phase='prepared',published_at=None,ready_at=None)
            data=(json.dumps(update,sort_keys=True,indent=2)+'\n').encode()
            self.publish(receipt,dict(mode=0o600,data_b64=base64.b64encode(data).decode()))
            checkpoint('update-prepared')
        if update['phase']=='ready':
            self.check(anchor)
            return {'status':'ready','already_installed':True,'layout':self.layout}
        if update['phase']=='prepared':
            for name in programs(self.paths):
                self.inspect(state,target,resume=True)
                path=Path(name)
                raw=content(target['files'][name])
                if self.runtime.read(path)[0]==raw:continue
                fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.pauk-health-update-')
                try:
                    with os.fdopen(fd,'wb') as f:
                        f.write(raw);os.fchmod(f.fileno(),0o700);f.flush();os.fsync(f.fileno())
                    unchanged()
                    self.verify_file(path,prior[name])
                    os.replace(tmp,path);self.safety.fsync_dir(path.parent)
                finally:Path(tmp).unlink(missing_ok=True)
                checkpoint('update-'+path.name)
            self.inspect(state,target)
            update=save('published','published_at');checkpoint('update-published')
        unchanged()
        self.inspect(state,target)
        # Leave an explicitly stopped timer stopped. Only the read-only export runs.
        self.run('systemctl','start',self.paths['unit'].name,timeout=55)
        self.check_export(dict(state,created_at=update['published_at']))
        checkpoint('update-exported')
        self.inspect(state,target)
        update=save('ready','ready_at');checkpoint('update-ready')
        self.check(anchor)
        return {'status':'ready','already_installed':False,'layout':self.layout,'upgraded':True}

    def install(self,anchor):
        original,target=self.original(self.blueprint(anchor))
        if target is not None and os.path.lexists(update_path(self.paths)) and self.private(self.paths['state'])['phase']!='ready':
            raise RuntimeError('Monitoring update conflicts with unfinished installation')
        result=self.install_original(anchor,original)
        if target is None:
            if result['already_installed']:self.check(anchor)
            return result
        return self.upgrade(anchor,self.state(original),target)

    def install_original(self,anchor,blueprint):
        state=self.state(blueprint)
        if state['phase']=='ready':
            return {'status':'ready','already_installed':True,'layout':self.layout}
        for key in ['unit','timer']:self.unit(key,missing=True)
        self.owned_directory(self.paths['code'],state,0o700)
        self.owned_directory(self.paths['output'],state,0o755)
        self.save(state,'installing')
        for name,record in blueprint['files'].items():
            self.publish(Path(name),record);checkpoint('file-installed:'+Path(name).name)
        self.run('systemd-analyze','verify',str(self.paths['unit']),str(self.paths['timer']))
        self.run('systemctl','daemon-reload')
        for key in ['unit','timer']:self.unit(key)
        self.save(state,'starting')
        self.run('systemctl','start',self.paths['unit'].name,timeout=55)
        checkpoint('collector-started');self.check_export(state)
        self.run('systemctl','enable','--now',self.paths['timer'].name)
        checkpoint('timer-enabled')
        self.run('systemctl','is-enabled','--quiet',self.paths['timer'].name)
        self.run('systemctl','is-active','--quiet',self.paths['timer'].name)
        state['ready_at']=datetime.now(timezone.utc).isoformat()
        self.save(state,'ready');checkpoint('journal-ready')
        return {'status':'ready','already_installed':False,'layout':self.layout}
