"""Owned file-only panel pairing transaction; no SQL or customer rollback."""
import hashlib
import json
import os
import re
import secrets

OPERATION='pauk-commerce-pairing-v1'


class Pairing:
    def __init__(self,safety,state_path,env_path,dropin,pending,run,verify,checkpoint=lambda phase:None):
        self.safety,self.state_path,self.env_path,self.dropin=safety,state_path,env_path,dropin
        self.pending,self.run,self.verify,self.checkpoint=pending,run,verify,checkpoint

    def read(self,path):
        raw=self.safety.read_file(path,limit=1024*1024)
        if path.stat().st_mode&0o777!=0o600:raise RuntimeError('Pairing journal and marker require mode0600')
        return json.loads(raw)

    def save(self,state,phase):
        state['phase']=phase;self.safety.atomic_json(self.state_path,state);self.checkpoint(phase)

    def marker(self,state):
        return {'operation':OPERATION,'revision':state['nonce']}

    def check_marker(self,state,required=False):
        if os.path.lexists(self.pending):
            if self.read(self.pending)!=self.marker(state):
                raise RuntimeError('Another pending panel operation was preserved')
            return True
        if required:raise RuntimeError('Pairing transaction marker is missing')
        return False

    def clear_marker(self,state):
        if self.check_marker(state):
            self.pending.unlink();self.safety.fsync_dir(self.pending.parent)

    def check_files(self,state,*,complete=False):
        for path,key in [(self.env_path,'env'),(self.dropin,'dropin')]:
            if not os.path.lexists(path):
                if complete:raise RuntimeError('An installed pairing file is missing')
                continue
            expected=hashlib.sha256(state[key].encode()).hexdigest()
            if self.safety.sha(path)!=expected:
                raise RuntimeError('An external pairing file change was preserved')
            wanted=0o600 if key=='env' else 0o644
            if path.stat().st_mode&0o777!=wanted:raise RuntimeError('Pairing file permissions changed')

    def state(self):
        state=self.read(self.state_path)
        if (state.get('schema')!=1 or state.get('operation')!=OPERATION
                or not re.fullmatch(r'[a-f0-9]{48}',state.get('nonce',''))
                or state.get('env_path')!=str(self.env_path) or state.get('dropin_path')!=str(self.dropin)
                or state.get('phase') not in {'planned','marked','environment','dropin','reloaded','restarted','ready','recovered'}):
            raise RuntimeError('Invalid pairing ownership journal')
        return state

    def check(self,values):
        self.safety.no_pending()
        digest=hashlib.sha256(json.dumps(values,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        if self.state_path.exists():
            state=self.state()
            if state['input_sha256']!=digest:raise RuntimeError('Existing panel pairing differs; it was preserved')
            self.check_files(state,complete=state['phase']=='ready')
        else:
            for path in [self.env_path,self.dropin]:
                if os.path.lexists(path):raise RuntimeError('An unowned pairing configuration was preserved')

    def apply(self,values):
        payload=json.dumps(values,sort_keys=True,separators=(',',':')).encode()
        digest=hashlib.sha256(payload).hexdigest()
        if self.state_path.exists():
            state=self.state()
            if state['input_sha256']!=digest:raise RuntimeError('Existing panel pairing differs; it was preserved')
            self.check_marker(state);self.check_files(state)
            if state['phase']=='ready':
                self.check_files(state,complete=True);self.verify(values)
                self.clear_marker(state)
                return {'status':'ready','changed':False}
            if state['phase']=='recovered':
                self.safety.no_pending()
                if any(os.path.lexists(p) for p in [self.env_path,self.dropin]):
                    raise RuntimeError('Recovered pairing paths are no longer empty')
                self.save(state,'planned')
        else:
            self.safety.no_pending()
            for path in [self.env_path,self.dropin]:
                if os.path.lexists(path):raise RuntimeError('An unowned pairing configuration was preserved')
            env=''.join(k+'='+v+'\n' for k,v in sorted(values.items()))
            state={'schema':1,'operation':OPERATION,'nonce':secrets.token_hex(24),'input_sha256':digest,
                'env_path':str(self.env_path),'dropin_path':str(self.dropin),'env':env,
                'dropin':'# PAUK managed commerce pairing v1\n[Service]\nEnvironmentFile='+str(self.env_path)+'\n'}
            self.save(state,'planned')
        if not self.check_marker(state):
            self.safety.safe_parents(self.pending.parent)
            self.pending.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            fd=os.open(self.pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as f:
                f.write((json.dumps(self.marker(state))+'\n').encode());f.flush();os.fsync(f.fileno())
            self.safety.fsync_dir(self.pending.parent)
        self.save(state,'marked')
        self.safety.atomic_bytes(self.env_path,state['env'].encode(),0o600);self.save(state,'environment')
        self.safety.atomic_bytes(self.dropin,state['dropin'].encode(),0o644);self.save(state,'dropin')
        self.run('systemctl','daemon-reload');self.save(state,'reloaded')
        self.run('systemctl','restart','vpn-platform-web.service');self.save(state,'restarted')
        self.verify(values);self.check_files(state,complete=True)
        self.save(state,'ready');self.clear_marker(state)
        return {'status':'ready','changed':True}

    def recover(self):
        if not os.path.lexists(self.pending):return {'status':'no_pending_pairing','changed':False}
        state=self.state();self.check_marker(state,required=True);self.check_files(state)
        # Only files created by this exact transaction are removable. No source
        # environment files, database snapshots or customer rows are restored.
        for path in [self.dropin,self.env_path]:
            if os.path.lexists(path):path.unlink();self.safety.fsync_dir(path.parent)
        self.run('systemctl','daemon-reload')
        self.run('systemctl','restart','vpn-platform-web.service')
        self.verify(None)
        state['recoveries']=state.get('recoveries',0)+1
        self.save(state,'recovered');self.clear_marker(state)
        return {'status':'recovered','changed':True,'database_restore':False}
