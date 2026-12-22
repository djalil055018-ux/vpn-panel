"""Resumable installation of local backups for the installed fresh commerce role.

No database writes, container recreation, application stop or secret generation.
An existing unowned backup installation requires its own migration workflow.
"""
from __future__ import annotations
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

PURPOSE='pauk-commerce-backup-install-v1'
DIRECTORY_PURPOSE='pauk-commerce-backup-directory-v1'
DEFAULTS={
    'state':'/var/lib/pauk-commerce-backup-install.json',
    'root':'/var/lib/pauk-bot-backups',
    'code':'/usr/local/libexec/pauk-commerce-backup',
    'config':'/etc/pauk-commerce/backup.json',
    'environment':'/etc/pauk-commerce',
    'package':'/opt/pauk-commerce',
    'runtime_plan':'/etc/pauk-commerce/runtime.json',
    'runtime_program':'/usr/local/libexec/pauk-commerce/runtime.py',
    'commerce_state':'/var/lib/pauk-commerce/installation.json',
    'commerce_unit':'/etc/systemd/system/pauk-commerce.service',
    'unit':'/etc/systemd/system/pauk-commerce-backup.service',
    'timer':'/etc/systemd/system/pauk-commerce-backup.timer',
}


def checkpoint(_stage):
    """Fault-injection seam for isolated tests; production performs no action."""


def digest(value):return hashlib.sha256(value).hexdigest()


def rename_new(source,target):
    # Refuse a foreign destination even if it is an empty directory.
    libc=ctypes.CDLL(None,use_errno=True)
    rename=libc.renameat2
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    rename.restype=ctypes.c_int
    if rename(-100,os.fsencode(source),-100,os.fsencode(target),1):
        error=ctypes.get_errno()
        raise OSError(error,os.strerror(error))


class Setup:
    def __init__(self,safety,runtime,run,support,*,paths=None):
        self.safety,self.runtime,self.run,self.support=safety,runtime,run,Path(support)
        self.paths={k:Path(v) for k,v in DEFAULTS.items()}
        if paths:self.paths.update({k:Path(v) for k,v in paths.items()})
        if set(self.paths)!=set(DEFAULTS):raise RuntimeError('Unknown backup installation path')

    def private(self,path):
        raw,meta=self.runtime.read(path)
        if meta['mode']!=0o600:raise RuntimeError('Backup installation metadata must be private')
        return json.loads(raw)

    def marker(self,path,nonce):
        return {'purpose':DIRECTORY_PURPOSE,'nonce':nonce,'path':str(path)}

    def owned_directory(self,path,state):
        self.safety.safe_parents(path.parent)
        marker=self.marker(path,state['merchant_nonce'])
        if os.path.lexists(path):
            self.runtime.parents(path)
            if stat.S_IMODE(path.stat().st_mode)!=0o700 or self.private(path/'.pauk-owner.json')!=marker:
                raise RuntimeError('Backup directory is owned by another installation')
            return
        stage=path.parent/('.pauk-backup-'+state['nonce'][:16]+'-'+digest(str(path).encode())[:8])
        if os.path.lexists(stage):
            self.runtime.parents(stage)
            if stat.S_IMODE(stage.stat().st_mode)!=0o700:raise RuntimeError('Unsafe backup staging directory')
            contents=list(stage.iterdir())
            if contents and (len(contents)!=1 or contents[0].name!='.pauk-owner.json' or self.private(contents[0])!=marker):
                raise RuntimeError('Unknown staged backup files were preserved')
        else:stage.mkdir(mode=0o700)
        if not (stage/'.pauk-owner.json').exists():self.safety.atomic_json(stage/'.pauk-owner.json',marker)
        checkpoint('directory-staged:'+path.name)
        rename_new(stage,path)
        fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
        checkpoint('directory-published:'+path.name)

    def unit_name(self,key):return self.paths[key].name

    def loaded_unit(self,key,*,allow_missing=False):
        path=self.paths[key]
        raw=self.run('systemctl','show',path.name,'-p','LoadState','-p','FragmentPath','-p','DropInPaths','-p','ActiveState')
        value=dict(line.split('=',1) for line in raw.decode().splitlines() if '=' in line)
        if allow_missing and value.get('LoadState')=='not-found':return
        if value.get('FragmentPath')!=str(path) or value.get('DropInPaths'):
            raise RuntimeError('An unrelated systemd service or override was preserved')

    def templates(self,program,read_only_home_inputs=()):
        def quoted(path):
            value=str(path)
            if any(ord(c)<32 for c in value):raise RuntimeError('Unsupported service input path')
            return '"'+value.replace('\\','\\\\').replace('"','\\"').replace('%','%%')+'"'
        home_inputs=''.join('BindReadOnlyPaths='+quoted(path)+'\n' for path in read_only_home_inputs)
        unit=f'''# PAUK managed commerce local backup v1
[Unit]
Description=PAUK verified local commerce backup
Requires=docker.service
After=docker.service
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 {program} create --config {self.paths['config']}
PrivateNetwork=yes
PrivateTmp=yes
ProtectHome=tmpfs
TemporaryFileSystem=/root:ro,mode=0700 /home:ro,mode=0755 /run/user:ro,mode=0755
{home_inputs}ProtectSystem=strict
ReadWritePaths={self.paths['root']} /run/lock
NoNewPrivileges=yes
MemoryMax=1G
Nice=10
CPUWeight=10
IOWeight=10
TimeoutStartSec=900
'''.encode()
        timer=f'''# PAUK managed commerce local backup timer v1
[Unit]
Description=PAUK daily commerce backup
[Timer]
OnCalendar=*-*-* 02:50:00 UTC
RandomizedDelaySec=600
Persistent=true
Unit={self.paths['unit'].name}
[Install]
WantedBy=timers.target
'''.encode()
        return unit,timer

    def blueprint(self,merchant):
        p=self.paths
        if (merchant.get('phase')!='ready' or not re.fullmatch(r'[a-f0-9]{48}',merchant.get('nonce',''))
                or merchant.get('runtime_state_sha256')!=self.safety.sha(p['runtime_plan'])
                or merchant.get('runtime_code_sha256')!=self.safety.sha(p['runtime_program'])):
            raise RuntimeError('Finish the protected commerce runtime installation first')
        plan=self.private(p['runtime_plan'])
        if plan.get('nonce')!=merchant['nonce'] or plan.get('ownership','installation')!='installation':
            raise RuntimeError('Existing adopted commerce backups need their explicit migration workflow')
        self.runtime.validate(plan)
        if any(not self.runtime.inspect(identifier)['State']['Running'] for identifier in plan['services'].values()):
            raise RuntimeError('Start the existing protected commerce services before backup setup')
        sources={'engine.py':self.support/'commerce_backup_engine.py',
                 'host_backup.py':self.support/'bot_host_backup_v2.py',
                 'postgres_reference.py':self.support/'postgres_reference.py',
                 'commerce_runtime.py':p['runtime_program']}
        programs={name:self.safety.read_file(path) for name,path in sources.items()}
        program_digest=digest(json.dumps({n:digest(raw) for n,raw in programs.items()},sort_keys=True).encode())
        code=p['code']/program_digest
        cfg={'schema':1,'purpose':'pauk-commerce-local-backup-v1','nonce':merchant['nonce'],'root':str(p['root']),'retention':7,
             'runtime_plan':str(p['runtime_plan']),'runtime_plan_record':self.runtime.file_record(p['runtime_plan']),
             'runtime_program':str(p['runtime_program']),'runtime_program_record':self.runtime.file_record(p['runtime_program']),
             'implementation_files':{str(code/n):{'uid':0,'gid':0,'mode':0o700,'sha256':digest(raw)} for n,raw in programs.items()},
             'configuration_paths':sorted(map(str,[p['environment'],p['package'],p['runtime_program'].parent,p['commerce_state'],
                                                 p['commerce_unit'],p['unit'],p['timer'],p['state'],p['code']])),
             'certificate_links':[]}
        # Preserve optional application overrides as inputs without executing them.
        overrides=p['commerce_unit'].with_name(p['commerce_unit'].name+'.d')
        if os.path.lexists(overrides):self.runtime.parents(overrides);cfg['configuration_paths'].append(str(overrides))
        mode=merchant.get('tls',{}).get('mode')
        if mode=='acme':
            links=[Path('/etc/letsencrypt/live/pauk-commerce')/name for name in ['cert.pem','chain.pem','fullchain.pem','privkey.pem']]
            cfg['certificate_links']=list(map(str,links))
            cfg['configuration_paths']+=list(map(str,links))+['/etc/letsencrypt/archive/pauk-commerce','/etc/letsencrypt/accounts',
                  '/etc/letsencrypt/renewal/pauk-commerce.conf','/etc/letsencrypt/renewal-hooks/deploy/pauk-commerce-nginx']
        elif mode!='supplied':raise RuntimeError('Commerce TLS ownership receipt is missing')
        # Every path is a canonical protected absolute path. JSON and systemd
        # use this installer's fixed paths, never request-provided shell strings.
        for path in [*p.values(),code]:
            if not path.is_absolute() or str(path)!=str(path.resolve(strict=False)) or re.search(r'[\s%\\]',str(path)):
                raise RuntimeError('Unsupported managed backup path')
        hidden_roots=[Path('/root'),Path('/home'),Path('/run/user')]
        home_inputs=sorted(path for path in plan['files'] if any(Path(path).is_relative_to(root) for root in hidden_roots))
        if len(home_inputs)>128:raise RuntimeError('Too many private service inputs')
        unit,timer=self.templates(code/'engine.py',home_inputs)
        files={str(code/name):{'data_b64':base64.b64encode(raw).decode(),'mode':0o700} for name,raw in programs.items()}
        for path,raw,filemode in [(p['config'],json.dumps(cfg,sort_keys=True,indent=2).encode(),0o600),
                                   (p['unit'],unit,0o644),(p['timer'],timer,0o644)]:
            files[str(path)]={'data_b64':base64.b64encode(raw).decode(),'mode':filemode}
        return {'merchant_nonce':merchant['nonce'],'runtime_plan_record':cfg['runtime_plan_record'],
                'program_digest':program_digest,'directories':list(map(str,[p['code'],code,p['root']])),
                'files':files,'code':str(code)}

    def state(self,blueprint):
        path=self.paths['state']
        if os.path.lexists(path):
            state=self.private(path)
            if (type(state.get('schema')) is not int or state['schema']!=1 or state.get('purpose')!=PURPOSE
                    or not re.fullmatch(r'[a-f0-9]{48}',state.get('nonce',''))
                    or state.get('blueprint')!=blueprint or state.get('phase') not in {'prepared','installing','ready'}):
                raise RuntimeError('Existing backup setup differs; no files or settings were replaced')
            return state
        for key in ['root','code','config','unit','timer']:
            if os.path.lexists(self.paths[key]):raise RuntimeError('Existing backup files have no matching ownership receipt')
        for key in ['unit','timer']:
            overrides=self.paths[key].with_name(self.paths[key].name+'.d')
            if os.path.lexists(overrides):raise RuntimeError('Existing backup service overrides were preserved')
            self.loaded_unit(key,allow_missing=True)
        state={'schema':1,'purpose':PURPOSE,'nonce':secrets.token_hex(24),'merchant_nonce':blueprint['merchant_nonce'],
               'blueprint':blueprint,'phase':'prepared'}
        self.safety.atomic_json(path,state)
        checkpoint('journal-prepared')
        return state

    def save(self,state,phase):
        state['phase']=phase;self.safety.atomic_json(self.paths['state'],state)

    def verify_file(self,path,record):
        raw=base64.b64decode(record['data_b64'],validate=True)
        current,meta=self.runtime.read(path)
        if current!=raw or meta!={'uid':0,'gid':0,'mode':record['mode']}:
            raise RuntimeError('Managed backup file was changed; no file was overwritten')

    def install(self,merchant):
        blueprint=self.blueprint(merchant)
        state=self.state(blueprint)
        ready=state['phase']=='ready'
        for key in ['unit','timer']:
            overrides=self.paths[key].with_name(self.paths[key].name+'.d')
            if os.path.lexists(overrides):raise RuntimeError('Managed backup service overrides require explicit review')
        for name in blueprint['directories']:self.owned_directory(Path(name),state)
        if not ready:self.save(state,'installing')
        for name,record in blueprint['files'].items():
            path=Path(name)
            if os.path.lexists(path):self.verify_file(path,record)
            elif ready:raise RuntimeError('An installed backup file is missing; it was not silently recreated')
            else:
                raw=base64.b64decode(record['data_b64'],validate=True)
                self.safety.atomic_bytes(path,raw,record['mode'])
            checkpoint('file-installed:'+path.name)
        self.run('systemd-analyze','verify',str(self.paths['unit']),str(self.paths['timer']))
        self.run('systemctl','daemon-reload')
        for key in ['unit','timer']:self.loaded_unit(key)
        self.run('python3',str(Path(blueprint['code'])/'engine.py'),'check','--config',str(self.paths['config']),timeout=120)
        self.save(state,'ready')
        checkpoint('journal-ready')
        self.run('systemctl','enable','--now',self.paths['timer'].name)
        checkpoint('timer-enabled')
        self.run('systemctl','is-enabled','--quiet',self.paths['timer'].name)
        self.run('systemctl','is-active','--quiet',self.paths['timer'].name)
        return {'status':'ready','already_installed':ready,'configuration':str(self.paths['config']),
                'unit':self.paths['unit'].name,'timer':self.paths['timer'].name,'storage':str(self.paths['root'])}
