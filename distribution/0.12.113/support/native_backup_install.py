"""File-only native backup upgrade. All snapshot/companion boundaries survive."""
from __future__ import annotations
import base64
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time

OPERATION='pauk-native-backup-isolation-v1'
REVISION='pauk-native-backup-revision-v1'
OBSERVER='observer_recovery.py'
LAST_THREE_FILE_RELEASE='4cb5de1354f48bb1d7a44e936ec0ee73f78132dbc3db81a88c3666cbd6440cda'
PUBLIC_BOOTSTRAP_V4='80eabd946248cb2986acaf23c4adba0fadec2c2c84f0e4f3a5124378de0b6b28'
COMPANION_BOOTSTRAP_V4='f8dfdafe68a0a4546193f0bd10df35ac948710337e5cc72ef64c1bdb5e5a0acf'
# Ordered as main program, adapter, reference policy and optional fourth helper.
PUBLIC_PREDECESSORS={
    (PUBLIC_BOOTSTRAP_V4,
     '454d43704143643ba87924048800a968332c268fbc72904f989a4364ca4b17ef',
     'f1698719a359b76acc6aa7a48a21463ceac7f32f04c1845fb798180757cc30de',
     'bcab0d09dd6875ca895c2a34ddb0b46f524183f7cd8777792013c5e431c3c441'),
    (LAST_THREE_FILE_RELEASE,
     '454d43704143643ba87924048800a968332c268fbc72904f989a4364ca4b17ef',
     'f1698719a359b76acc6aa7a48a21463ceac7f32f04c1845fb798180757cc30de'),
    ('e77ed72b8db3bbd5033f82fc563ad82976deab5124eafebfb9b075f01eb21376',
     '8cfb8f5df36a9fa4f80979bc80f647a9299acee2d7ba9ec58cc178f7bfb3a899',
     'f1698719a359b76acc6aa7a48a21463ceac7f32f04c1845fb798180757cc30de'),
    ('7b37b535e992b6c527f7b5f5703358b649f72dc67078a5f9c0fa01ad197e91de',
     '454d43704143643ba87924048800a968332c268fbc72904f989a4364ca4b17ef',
     'f1698719a359b76acc6aa7a48a21463ceac7f32f04c1845fb798180757cc30de'),
}
# Companion installations additionally pin their snapshot implementation.
COMPANION_PREDECESSORS={
    (COMPANION_BOOTSTRAP_V4,
     '454d43704143643ba87924048800a968332c268fbc72904f989a4364ca4b17ef',
     'f1698719a359b76acc6aa7a48a21463ceac7f32f04c1845fb798180757cc30de',
     '09a226e0c612150d71e51cce4a9d2704308bc0ed59290636c7365aac5eae9ac0'),
    ('92eb16913bbebfeae91d8449867502a15da5a44c5be0d800a1870da954de29af',
     '454d43704143643ba87924048800a968332c268fbc72904f989a4364ca4b17ef',
     'f1698719a359b76acc6aa7a48a21463ceac7f32f04c1845fb798180757cc30de',
     '09a226e0c612150d71e51cce4a9d2704308bc0ed59290636c7365aac5eae9ac0'),
}
PHASES={'prepared','installing','installed','committing','ready','recovering','rolled_back'}
SOURCES={'9be61ec8d599809ec2808f625857be8c7c4fa0895c8154f2b6ffb4778498f7a4':'public',
         '7ce5dac9c39d8920ddc234579842575f10d189b5c1b7d116e4a5fd9720124939':'companions'}
COMPANION_SOURCE='f8188ef9d54edade3996f267f4cb9f78f751034fa55f3bd41881d435dcc76683'
DEFAULTS={'code':Path('/usr/local/libexec/vpn-platform/platform-backup.py'),
          'state':Path('/var/lib/vpn-platform/native-backup-isolation.json'),
          'pending':Path('/var/lib/vpn-platform/web-write-boundary/pending.json'),
          'lock':Path('/run/lock/vpn-platform-backup.lock')}


def checkpoint(_stage):
    """Only isolated tests replace this no-op to simulate power loss."""


def publish_new(source,destination):
    """Atomic creation on Ubuntu. An unrelated file arriving late wins."""
    rename=ctypes.CDLL(None,use_errno=True).renameat2
    if rename(-100,os.fsencode(source),-100,os.fsencode(destination),1):  # AT_FDCWD, RENAME_NOREPLACE
        err=ctypes.get_errno()
        raise OSError(err,os.strerror(err),str(destination))


def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise RuntimeError('Duplicate native-backup metadata key')
        result[key]=value
    return result


class Install:
    def __init__(self,safety,support,*,paths=None):
        self.safety,self.support=safety,Path(support)
        self.paths=dict(DEFAULTS)
        if paths:self.paths.update({k:Path(v) for k,v in paths.items()})
        if set(self.paths)!=set(DEFAULTS):raise RuntimeError('Unknown native backup path')
        self.revision_path=self.paths['state'].with_name('native-backup-revision.json')

    def read(self,path):
        self.safety.safe_parents(path.parent)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            info=os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode&0o022 or info.st_size>4<<20:
                raise RuntimeError('Unsafe native-backup program or journal')
            raw=f.read()
        return raw,{'sha256':hashlib.sha256(raw).hexdigest(),'uid':info.st_uid,'gid':info.st_gid,'mode':stat.S_IMODE(info.st_mode)}

    def record(self,path):return self.read(path)[1]

    def private(self,path):
        raw,meta=self.read(path)
        if meta['mode']!=0o600:raise RuntimeError('Native-backup journal must be private')
        return json.loads(raw,object_pairs_hook=unique)

    def payloads(self,variant):
        manifest=json.loads((self.support/'native-backup-payloads.json').read_bytes())
        spec=manifest['variants'][variant]
        main=(self.support/spec['path']).read_bytes()
        if hashlib.sha256(main).hexdigest()!=spec['sha256']:raise RuntimeError('Native backup payload differs from its release manifest')
        result={self.paths['code']:main,**{self.paths['code'].with_name(name):(self.support/name).read_bytes()
                for name in ['native_postgres_backup.py','postgres_reference.py']}}
        if variant=='public':
            observer=spec.get('observer_recovery')
            if not isinstance(observer,dict) or observer.get('path')!=OBSERVER:
                raise RuntimeError('Missing observer recovery release record')
            raw=(self.support/OBSERVER).read_bytes()
            if hashlib.sha256(raw).hexdigest()!=observer.get('sha256'):
                raise RuntimeError('Observer recovery payload differs from its release manifest')
            result[self.paths['code'].with_name(OBSERVER)]=raw
        if variant=='companions':
            companion=spec['companion']
            if companion['path']!='backup_companions.py' or companion['source_sha256']!=COMPANION_SOURCE:
                raise RuntimeError('Unknown companion recovery upgrade')
            raw=(self.support/companion['path']).read_bytes()
            if hashlib.sha256(raw).hexdigest()!=companion['sha256']:
                raise RuntimeError('Companion recovery payload differs from its release manifest')
            result[self.paths['code'].with_name('backup_companions.py')]=raw
        for path,raw in result.items():ast.parse(raw,filename=str(path))
        return result

    def load(self):
        value=self.private(self.paths['state'])
        if (type(value.get('schema')) is not int or value['schema']!=1 or value.get('operation')!=OPERATION
                or not re.fullmatch(r'[a-f0-9]{16}',value.get('revision',''))
                or value.get('phase') not in PHASES
                or value.get('variant') not in {'public','companions'}):
            raise RuntimeError('Unknown native-backup upgrade journal')
        expected={str(p) for p in self.payloads(value['variant'])}
        actual=set(value.get('files',{}))
        observer=str(self.paths['code'].with_name(OBSERVER))
        if actual!=expected and (value['variant']!='public' or actual!=expected-{observer}):
            raise RuntimeError('Native-backup journal paths differ')
        for path,record in value['files'].items():
            for side in ['old','new']:
                r=record[side]
                if r is None:
                    if side=='new':raise RuntimeError('Missing native-backup target payload')
                    continue
                raw=base64.b64decode(r['data_b64'],validate=True)
                if (hashlib.sha256(raw).hexdigest()!=r['metadata']['sha256'] or r['metadata']['uid']!=0
                        or r['metadata']['mode']&0o022):raise RuntimeError('Invalid native-backup saved file')
            if path==observer:
                meta=record['new']['metadata']
                if record['old'] is not None or meta['gid']!=0 or meta['mode']!=0o600:
                    raise RuntimeError('Invalid observer recovery installation record')
        if actual!=expected and not self.predecessor(value):
            raise RuntimeError('Unknown three-file backup installation')
        return value

    def predecessor(self,base):
        if base['phase']!='ready' or base['variant'] not in {'public','companions'}:return False
        code=self.paths['code']
        paths=(code,code.with_name('native_postgres_backup.py'),code.with_name('postgres_reference.py'))
        accepted=PUBLIC_PREDECESSORS
        if base['variant']=='public' and str(code.with_name(OBSERVER)) in base['files']:
            paths+=(code.with_name(OBSERVER),)
        if base['variant']=='companions':
            paths+=(code.with_name('backup_companions.py'),)
            accepted=COMPANION_PREDECESSORS
        return (set(base['files'])=={str(p) for p in paths}
                and tuple(base['files'][str(p)]['new']['metadata']['sha256'] for p in paths) in accepted)

    def matches_release(self,state):
        payloads=self.payloads(state['variant'])
        return set(state['files'])=={str(p) for p in payloads} and all(
            state['files'][str(path)]['new']['metadata']['sha256']==hashlib.sha256(raw).hexdigest()
            for path,raw in payloads.items())

    def revision_plan(self,base,revision,phase,*,payloads=None):
        # Health and both vaults pin the original receipt. Keep it byte-for-byte
        # and bind the successor to it, including all rollback file metadata.
        if not self.predecessor(base) or phase not in PHASES or not re.fullmatch(r'[a-f0-9]{16}',revision):
            raise RuntimeError('Unsupported native backup revision')
        if payloads is None:payloads=self.payloads(base['variant'])
        files={}
        for path,raw in payloads.items():
            old=base['files'].get(str(path),{}).get('new')
            if old is None and (base['variant']!='public' or path!=self.paths['code'].with_name(OBSERVER)):
                raise RuntimeError('Unexpected new native backup dependency')
            meta=old['metadata'] if old else {'uid':0,'gid':0,'mode':0o600}
            metadata={**meta,'sha256':hashlib.sha256(raw).hexdigest()}
            files[str(path)]={'old':old,'new':{'data_b64':base64.b64encode(raw).decode(),'metadata':metadata}}
        result={'schema':1,'operation':REVISION,'revision':revision,'variant':base['variant'],
                'base_sha256':self.record(self.paths['state'])['sha256'],'phase':phase,'files':files}
        if base['operation']==REVISION:result['previous']=base
        return result

    def previous_release(self,base,value):
        # Rebuild each signed-off step from its stored bytes. Only forward
        # transitions are valid. The original installation receipt never moves.
        try:
            if (value.get('phase') not in ('ready','rolled_back') or value.get('variant')!=base['variant']
                    or not self.predecessor(base) or not self.predecessor({**value,'phase':'ready'})):
                raise RuntimeError('Unsupported previous backup revision')
            code=str(self.paths['code'])
            before=base['files'][code]['new']['metadata']['sha256']
            after=value['files'][code]['new']['metadata']['sha256']
            if base['variant']=='public':
                allowed=before!=PUBLIC_BOOTSTRAP_V4 and (
                    after==PUBLIC_BOOTSTRAP_V4 or
                    (after==LAST_THREE_FILE_RELEASE and before!=LAST_THREE_FILE_RELEASE))
            else:
                allowed=before!=COMPANION_BOOTSTRAP_V4 and after==COMPANION_BOOTSTRAP_V4
            if not allowed:
                raise RuntimeError('Unexpected native backup revision order')
            payloads={Path(name):base64.b64decode(record['new']['data_b64'],validate=True)
                      for name,record in value['files'].items()}
            expected=self.revision_plan(base,value['revision'],value['phase'],payloads=payloads)
        except (KeyError,AttributeError,TypeError,ValueError) as error:
            raise RuntimeError('Invalid native backup revision data') from error
        if value!=expected:
            raise RuntimeError('Previous backup revision does not match the retained installation')
        return value

    def transaction(self):
        base=self.load()
        if not os.path.lexists(self.revision_path):return base
        value=self.private(self.revision_path)
        if not isinstance(value,dict):raise RuntimeError('Invalid native backup revision')
        history=[]
        cursor=value
        while 'previous' in cursor:
            cursor=cursor['previous']
            if (not isinstance(cursor,dict) or cursor.get('phase')!='ready'
                    or len(history)>=2):
                raise RuntimeError('Unexpected native backup history')
            history.append(cursor)
        for previous in reversed(history):
            base=self.previous_release(base,previous)
        if value==self.revision_plan(base,value.get('revision',''),value.get('phase')):
            return value
        # Installed or rolled-back historical revision. Pending revisions
        # must first be recovered with the exact kit which started them.
        return self.previous_release(base,value)

    def no_foreign_pending(self,state=None):
        path=self.paths['pending']
        self.safety.safe_parents(path.parent)
        if path.parent.exists() and (path.parent.stat().st_gid!=0 or stat.S_IMODE(path.parent.stat().st_mode)!=0o700):
            raise RuntimeError('Unsafe native backup transaction boundary')
        if os.path.lexists(path):
            if state is None or self.private(path)!=self.marker(state):raise RuntimeError('Another persistent operation is pending; its marker was preserved')

    def marker(self,state):return {'operation':state['operation'],'revision':state['revision']}

    def claim(self,state):
        self.no_foreign_pending(state)
        if not os.path.lexists(self.paths['pending']):self.safety.atomic_json(self.paths['pending'],self.marker(state))

    def clear(self,state):
        self.no_foreign_pending(state)
        if not os.path.lexists(self.paths['pending']):raise RuntimeError('Native-backup transaction marker disappeared')
        self.paths['pending'].unlink();self.safety.fsync_dir(self.paths['pending'].parent)

    def save(self,state,phase):
        path=self.revision_path if state['operation']==REVISION else self.paths['state']
        state['phase']=phase;self.safety.atomic_json(path,state)

    def existing(self,path):return self.record(path) if os.path.lexists(path) else None

    def verify_side(self,state,side):
        for name,record in state['files'].items():
            expected=record[side]
            if self.existing(Path(name))!=(expected['metadata'] if expected else None):
                raise RuntimeError('Native-backup files changed; no unknown program was overwritten')

    def known(self,state):
        for name,record in state['files'].items():
            actual=self.existing(Path(name))
            allowed=[r['metadata'] if r else None for r in [record['old'],record['new']]]
            if actual not in allowed:raise RuntimeError('A manually changed native-backup file was preserved')

    def quiesce(self,seconds=30):
        deadline=time.monotonic()+seconds
        while True:
            found=False
            for entry in Path('/proc').iterdir():
                if not entry.name.isdigit() or int(entry.name)==os.getpid():continue
                try:args=(entry/'cmdline').read_bytes().split(b'\0')
                except (FileNotFoundError,ProcessLookupError):continue
                if str(self.paths['code']).encode() in args:found=True;break
            if not found:return
            if time.monotonic()>=deadline:raise RuntimeError('A previous native-backup worker is still finishing; inspect that existing job before resuming')
            time.sleep(.1)

    def prepare(self):
        self.no_foreign_pending()
        source,meta=self.read(self.paths['code'])
        if meta['sha256'] not in SOURCES:
            raise RuntimeError('Unknown native-backup implementation. Update the guarded panel first; existing safety rules were preserved')
        variant=SOURCES[meta['sha256']]
        files={}
        for path,payload in self.payloads(variant).items():
            old=None
            if os.path.lexists(path):
                if path.name==OBSERVER:
                    raise RuntimeError('An existing observer recovery file was preserved')
                raw,info=self.read(path);old={'data_b64':base64.b64encode(raw).decode(),'metadata':info}
                if path==self.paths['code'].with_name('backup_companions.py'):
                    if info['sha256']!=COMPANION_SOURCE:
                        raise RuntimeError('An unknown companion recovery implementation was preserved')
                elif path!=self.paths['code'] and raw!=payload:
                    raise RuntimeError('An unrelated backup dependency was preserved')
            elif path==self.paths['code'].with_name('backup_companions.py'):
                raise RuntimeError('The installed companion recovery helper is missing')
            metadata=old['metadata'].copy() if old else {'uid':0,'gid':0,'mode':0o600}
            metadata['sha256']=hashlib.sha256(payload).hexdigest()
            files[str(path)]={'old':old,'new':{'data_b64':base64.b64encode(payload).decode(),'metadata':metadata}}
        state={'schema':1,'operation':OPERATION,'revision':secrets.token_hex(8),'variant':variant,'phase':'prepared','files':files}
        self.safety.atomic_json(self.paths['state'],state);checkpoint('journal-prepared')
        return state

    def apply(self,state,side):
        self.known(state)
        # Dependencies precede the new main; restoring the old main precedes
        # removing newly introduced dependencies. Both versions obey the marker.
        names=sorted(state['files'],key=lambda name:(name==str(self.paths['code'])) if side=='new' else (name!=str(self.paths['code'])))
        for name in names:
            path=Path(name);record=state['files'][name][side]
            if state['operation']==REVISION or path.name==OBSERVER:
                # Leave identical helpers and already published files in place,
                # including during a resumed rollback. Verify the full set below.
                current=self.existing(path)
                if current==(record['metadata'] if record else None):continue
                other=state['files'][name]['old' if side=='new' else 'new']
                if current!=(other['metadata'] if other else None):
                    raise RuntimeError('A changed native-backup file was preserved')
            if record is None:
                if os.path.lexists(path):path.unlink();self.safety.fsync_dir(path.parent)
            else:
                raw=base64.b64decode(record['data_b64'],validate=True)
                fd,name_tmp=tempfile.mkstemp(dir=path.parent,prefix='.native-backup-'+state['revision']+'-'+path.name+'.')
                try:
                    with os.fdopen(fd,'wb') as target:
                        target.write(raw)
                        os.fchown(target.fileno(),record['metadata']['uid'],record['metadata']['gid'])
                        os.fchmod(target.fileno(),record['metadata']['mode'])
                        target.flush();os.fsync(target.fileno())
                    checkpoint('before-publish:'+path.name)
                    if path.name==OBSERVER:publish_new(name_tmp,path)
                    else:os.replace(name_tmp,path)
                    self.safety.fsync_dir(path.parent)
                finally:Path(name_tmp).unlink(missing_ok=True)
            checkpoint('file-'+side+':'+path.name)
        self.verify_side(state,side)

    def install(self):
        with self.safety.lock(self.paths['lock']):
            if os.path.lexists(self.paths['state']) or os.path.lexists(self.revision_path):
                state=self.transaction()
                if state['phase']=='ready':
                    self.no_foreign_pending();self.verify_side(state,'new')
                    if self.matches_release(state):
                        return {'status':'ready','already_installed':True,'variant':state['variant']}
                    if not self.predecessor(state):
                        raise RuntimeError('This newer release needs its own explicit backup upgrade procedure')
                    state=self.revision_plan(state,secrets.token_hex(8),'prepared')
                    self.verify_side(state,'old')
                    self.save(state,'prepared');checkpoint('revision-prepared')
                if state['phase']=='rolled_back':
                    self.no_foreign_pending();self.verify_side(state,'old')
                    journal=self.revision_path if state['operation']==REVISION else self.paths['state']
                    saved=journal.with_name(journal.name+'.rolled-back-'+state['revision'])
                    raw=self.read(journal)[0]
                    if os.path.lexists(saved):
                        if self.read(saved)[0]!=raw:raise RuntimeError('A different recovery history was preserved')
                    else:self.safety.atomic_bytes(saved,raw)
                    if state['operation']==REVISION:
                        state=self.revision_plan(state.get('previous') or self.load(),secrets.token_hex(8),'prepared')
                        self.save(state,'prepared');checkpoint('revision-prepared')
                    else:
                        journal.unlink();self.safety.fsync_dir(journal.parent)
                        state=self.prepare()
                if state['phase']=='recovering':raise RuntimeError('Finish native-backup recovery first')
                if not self.matches_release(state):
                    raise RuntimeError('Finish or recover the original backup installation before upgrading')
            else:state=self.prepare()
            if state['phase']=='committing' and not os.path.lexists(self.paths['pending']):
                self.no_foreign_pending();self.verify_side(state,'new');self.save(state,'ready')
                return {'status':'ready','already_installed':False,'variant':state['variant']}
            if state['phase']=='prepared':self.verify_side(state,'old')
            self.claim(state);checkpoint('marker-claimed')
            self.known(state);self.save(state,'installing')
            self.apply(state,'new');self.save(state,'installed');checkpoint('programs-installed')
        # Workers which loaded the old guarded script before replacement must
        # acquire the released lock, observe the durable marker and leave.
        self.quiesce()
        with self.safety.lock(self.paths['lock']):
            if state['operation']==REVISION and self.transaction()!=state:
                raise RuntimeError('Native backup revision changed before commit')
            self.verify_side(state,'new');self.no_foreign_pending(state)
            self.save(state,'committing');checkpoint('before-commit')
            self.clear(state);checkpoint('marker-cleared');self.save(state,'ready')
        return {'status':'ready','already_installed':False,'variant':state['variant']}

    def recover(self):
        with self.safety.lock(self.paths['lock']):
            state=self.transaction()
            if state['phase'] in {'ready','rolled_back'}:raise RuntimeError('There is no unfinished native-backup operation to recover')
            if state['phase']=='prepared':self.verify_side(state,'old')
            self.no_foreign_pending(state);self.claim(state);self.known(state)
            self.save(state,'recovering');checkpoint('recovery-started')
            self.apply(state,'old')
        self.quiesce()
        with self.safety.lock(self.paths['lock']):
            if state['operation']==REVISION and self.transaction()!=state:
                raise RuntimeError('Native backup revision changed during recovery')
            self.verify_side(state,'old');self.clear(state);self.save(state,'rolled_back')
        return {'status':'rolled_back','database_restored':False}

    def check(self):
        state=self.transaction()
        if state['operation']==REVISION and state['phase']=='rolled_back':
            self.verify_side(state,'old')
            state=state.get('previous') or self.load()
        if state['phase']!='ready':raise RuntimeError('Native-backup upgrade is unfinished; resume or recover its own operation')
        self.no_foreign_pending();self.verify_side(state,'new')
        if not self.matches_release(state) and not self.predecessor(state):
            raise RuntimeError('Unknown native backup dependency set')
        return {'status':'ready','variant':state['variant'],'database_writes':False}
