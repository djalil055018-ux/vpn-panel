"""Transaction-aware installed startup for an adopted legacy Compose project."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import subprocess

CODE_ROOT=Path('/usr/local/libexec/pauk-commerce/adopted')
STATE_ROOT=Path('/etc/pauk-commerce-adopted')
UNIT_ROOT=Path('/etc/systemd/system')


def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()


def unit_name(project):return 'pauk-commerce-adopted-'+hashlib.sha256(project.encode()).hexdigest()[:16]+'.service'


def check_conflicts(context,run,safety):
    """Do not leave an older startup command that can reapply old overlays."""
    name=unit_name(context['project'])
    if os.path.lexists(UNIT_ROOT/name):raise RuntimeError('An existing adopted startup unit needs its own journal workflow')
    # The fresh installer owns a separate plan. It is not an unmanaged legacy
    # installation, even if an operator manually replaced its bot container.
    fresh=Path('/etc/pauk-commerce/runtime.json')
    if fresh.exists():
        value=json.loads(safety.read_file(fresh))
        if value.get('project')==context['project']:raise RuntimeError('This project already has a managed fresh-install startup plan')
    units=run('systemctl','list-unit-files','--type=service','--no-legend','--no-pager').decode().splitlines()
    for row in units:
        unit=row.split()[0]
        result=subprocess.run(['systemctl','cat',unit],capture_output=True,timeout=5)
        if result.returncode:continue
        data=result.stdout.decode(errors='replace')
        if 'compose' in data and (context['workdir'] in data or context['project'] in data):
            raise RuntimeError('An existing Compose startup service must be migrated explicitly: '+unit)


class Boot:
    def __init__(self,safety,runtime,run,backup_config):
        self.safety,self.runtime,self.run,self.backup_config=safety,runtime,run,backup_config

    def prepare(self,journal,source,save):
        project=journal['context']['project'];name=unit_name(project)
        payload=self.safety.read_file(source);checksum=hashlib.sha256(payload).hexdigest()
        code=CODE_ROOT/checksum/'runtime.py'
        plan=STATE_ROOT/name.removesuffix('.service')/(journal['nonce']+'.json')
        unit=UNIT_ROOT/name
        for path in [code,plan,unit]:self.safety.safe_parents(path.parent)
        if os.path.lexists(unit) or os.path.lexists(plan):raise RuntimeError('An adopted startup path already belongs to another operation')
        if os.path.lexists(code) and self.safety.sha(code)!=checksum:raise RuntimeError('Installed content-addressed runtime differs from its hash')
        dropins=unit.with_name(name+'.d')
        if os.path.lexists(dropins):
            self.safety.safe_parents(dropins)
            if any(dropins.iterdir()):raise RuntimeError('Unrelated startup overrides were left untouched')
        # All executable paths below are generated ASCII paths, never merchant
        # input. Original Compose directories can contain spaces or dollars.
        text=f'''# PAUK adopted commerce startup v1 {journal['nonce']}
[Unit]
Description=PAUK adopted commerce {project}
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=/usr/bin/python3 {code} start --config {plan}
ExecStop=/usr/bin/python3 {code} stop --config {plan}
TimeoutStartSec=420
TimeoutStopSec=90
[Install]
WantedBy=multi-user.target
'''.encode()
        folder=Path(journal['journal']).parent
        self.safety.atomic_bytes(folder/'boot-unit',text)
        if journal.get('backup'):
            raw=self.safety.read_file(self.backup_config)
            if hashlib.sha256(raw).hexdigest()!=journal['backup']['config']['sha256']:
                raise RuntimeError('Original backup configuration changed before startup preparation')
            self.safety.atomic_bytes(folder/'host-backup-original.json',raw)
            after=json.loads(raw)
            for path in [str(code),str(plan),str(unit)]:
                if path not in after['configuration_paths']:after['configuration_paths'].append(path)
            changed=encoded(after);self.safety.atomic_bytes(folder/'host-backup-new.json',changed)
            journal['backup']['after_config']=journal['backup']['config']|{'sha256':hashlib.sha256(changed).hexdigest()}
        journal['boot']={'unit':name,'unit_path':str(unit),'unit_sha256':hashlib.sha256(text).hexdigest(),
                         'code_path':str(code),'code_sha256':checksum,'plan_path':str(plan)}
        save(journal,'boot_intent')
        # No unit, runtime state or host-backup file has changed before this save.

    def install(self,journal,source,save):
        boot=journal['boot'];folder=Path(journal['journal']).parent
        raw=self.safety.read_file(source)
        if hashlib.sha256(raw).hexdigest()!=boot['code_sha256']:raise RuntimeError('Runtime source changed during update')
        code=Path(boot['code_path'])
        if code.exists() and self.safety.sha(code)!=boot['code_sha256']:raise RuntimeError('Installed runtime was changed outside this update')
        self.safety.atomic_bytes(code,raw,0o700)
        files={Path(v) for v in journal['context']['files']}|{Path(journal['overlay']),code}
        for obj in self.runtime.objects(journal['context']['project'],'container'):
            for mount in obj['Mounts']:
                if mount['Type']=='bind':
                    if mount['RW']:raise RuntimeError('Writable host bind mounts require a reviewed startup migration')
                    source_path=Path(mount['Source']);self.safety.read_file(source_path);files.add(source_path)
        plan=self.runtime.capture(journal['nonce'],journal['context']['project'],sorted(files),ownership='adopted-bot')
        payload=encoded(plan);boot['plan_sha256']=hashlib.sha256(payload).hexdigest()
        save(journal,'boot_plan_intent')
        self.safety.atomic_bytes(Path(boot['plan_path']),payload)
        if journal.get('backup'):
            changed=self.safety.read_file(folder/'host-backup-new.json')
            if hashlib.sha256(changed).hexdigest()!=journal['backup']['after_config']['sha256']:
                raise RuntimeError('Saved host-backup configuration changed')
            save(journal,'boot_backup_intent')
            self.safety.atomic_bytes(self.backup_config,changed,journal['backup']['config']['mode'])
            os.chown(self.backup_config,journal['backup']['config']['uid'],journal['backup']['config']['gid'])
        text=self.safety.read_file(folder/'boot-unit')
        if hashlib.sha256(text).hexdigest()!=boot['unit_sha256']:raise RuntimeError('Saved startup unit changed')
        save(journal,'boot_unit_intent')
        unit=Path(boot['unit_path'])
        if unit.exists() and self.safety.sha(unit)!=boot['unit_sha256']:raise RuntimeError('Startup unit was replaced outside this update')
        self.safety.atomic_bytes(unit,text,0o644)
        self.run('systemd-analyze','verify',str(unit),timeout=30)
        self.run('systemctl','daemon-reload')
        self.run('systemctl','enable',boot['unit'])
        self.verify(journal)
        save(journal,'boot_enabled')

    def verify(self,journal,enabled=True):
        boot=journal['boot']
        dropins=Path(boot['unit_path']).with_name(boot['unit']+'.d')
        if os.path.lexists(dropins):
            self.safety.safe_parents(dropins)
            if any(dropins.iterdir()):raise RuntimeError('Unrelated adopted startup overrides were left untouched')
        for name in ['code','unit','plan']:
            if self.safety.sha(Path(boot[name+'_path']))!=boot[name+'_sha256']:
                raise RuntimeError('Owned installed startup configuration changed')
        plan=json.loads(self.safety.read_file(Path(boot['plan_path'])))
        if plan.get('nonce')!=journal['nonce'] or plan.get('ownership')!='adopted-bot':
            raise RuntimeError('Installed runtime plan belongs to another update')
        self.runtime.validate(plan)
        if enabled:self.run('systemctl','is-enabled','--quiet',boot['unit'])

    def activate(self,journal):
        self.verify(journal,enabled=False)
        self.run('systemctl','enable',journal['boot']['unit'])
        self.run('systemctl','start',journal['boot']['unit'],timeout=450)
        self.verify(journal)
        self.run('systemctl','is-active','--quiet',journal['boot']['unit'])

    def rollback(self,journal):
        boot=journal.get('boot')
        if not boot:return
        unit=Path(boot['unit_path'])
        if os.path.lexists(unit):
            dropins=unit.with_name(boot['unit']+'.d')
            if os.path.lexists(dropins):
                self.safety.safe_parents(dropins)
                if any(dropins.iterdir()):raise RuntimeError('Unrelated startup overrides were left untouched')
            if self.safety.sha(unit)!=boot['unit_sha256']:raise RuntimeError('Unrelated startup unit was left untouched')
            # The helper's adopted policy stops ONLY bot; PG remains available.
            # Do not execute it if the saved plan/code were modified.
            for name in ['code','plan']:
                if name+'_sha256' in boot and self.safety.sha(Path(boot[name+'_path']))!=boot[name+'_sha256']:
                    raise RuntimeError('Modified startup inputs were left untouched')
            self.run('systemctl','disable','--now',boot['unit'],timeout=120)
            unit.unlink();self.safety.fsync_dir(unit.parent)
            self.run('systemctl','daemon-reload')
        if journal.get('backup'):
            raw=self.safety.read_file(self.backup_config)
            expected={journal['backup']['config']['sha256'],journal['backup']['after_config']['sha256']}
            if hashlib.sha256(raw).hexdigest() not in expected:raise RuntimeError('Host-backup settings changed outside this transaction')
            original=self.safety.read_file(Path(journal['journal']).parent/'host-backup-original.json')
            if hashlib.sha256(original).hexdigest()!=journal['backup']['config']['sha256']:
                raise RuntimeError('Saved original host-backup settings changed')
            meta=journal['backup']['config']
            self.safety.atomic_bytes(self.backup_config,original,meta['mode']);os.chown(self.backup_config,meta['uid'],meta['gid'])
        # Immutable helper/plan are retained for journal evidence. No running
        # service references them after the owned unit has been removed.
