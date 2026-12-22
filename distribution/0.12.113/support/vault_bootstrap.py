"""Resumable local key preparation. No SSH account or listener activation yet."""
from __future__ import annotations
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess
from datetime import datetime, timezone

PURPOSE='pauk-vault-prepare-v1'
NAMESPACE='pauk-vault-peer-v1'
FILES={'sender.key':0o600,'sender.key.pub':0o644,'recipient.asc':0o644,'recovery-secret.asc':0o600}


def checkpoint(_stage):pass


def encoded(value):return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()


def digest(raw):return hashlib.sha256(raw).hexdigest()


def host(value):
    if not isinstance(value,str):raise ValueError('Invalid vault host')
    try:
        address=ipaddress.ip_address(value)
        if address.version!=4 or str(address)!=value:raise ValueError('Use a canonical IPv4 host or DNS name')
        return value
    except ValueError:
        if (len(value)>253 or value!=value.lower() or len(value.split('.'))<2
                or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',p) for p in value.split('.'))
                or re.fullmatch(r'[0-9.]+',value)):
            raise ValueError('Use a canonical IPv4 host or DNS name') from None
        return value


def ssh_public(raw):
    if len(raw)>4096:raise ValueError('Oversized SSH public key')
    parts=raw.decode('utf-8').strip().split()
    if len(parts)<2 or parts[0]!='ssh-ed25519':raise ValueError('An Ed25519 public key is required')
    wire=base64.b64decode(parts[1],validate=True)
    if wire!=struct.pack('>I',11)+b'ssh-ed25519'+struct.pack('>I',32)+wire[-32:] or len(wire)!=51:
        raise ValueError('Invalid Ed25519 key encoding')
    return {'public_key':' '.join(parts[:2]),'fingerprint':'SHA256:'+base64.b64encode(hashlib.sha256(wire).digest()).decode().rstrip('=')}


def run(args,*,stdin=None,timeout=120):
    result=subprocess.run(args,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,
        env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
    if result.returncode:raise RuntimeError(Path(args[0]).name+' failed during private key preparation')
    return result.stdout


def default_paths(layout):
    if layout not in {'native','commerce'}:raise ValueError('Unknown vault host layout')
    parent=Path('/etc/vpn-platform' if layout=='native' else '/etc/pauk-commerce')
    return {'state':parent/'vault-setup.json','root':parent/'vault-bootstrap'}


class Prepare:
    def __init__(self,safety,runtime,rename_new,layout,*,paths=None,command=run,generator=None):
        self.safety,self.runtime,self.rename_new,self.layout,self.command=safety,runtime,rename_new,layout,command
        self.paths=default_paths(layout)
        if paths:self.paths.update({k:Path(v) for k,v in paths.items()})
        if set(self.paths)!=set(default_paths(layout)):raise RuntimeError('Unknown vault preparation path')
        self.generator=generator or self.generate
        for p in self.paths.values():
            if not p.is_absolute() or p.resolve()!=p:raise RuntimeError('Noncanonical vault preparation path')

    def private(self,path):
        raw,meta=self.runtime.read(path)
        if meta!={'uid':0,'gid':0,'mode':0o600}:raise RuntimeError('Vault preparation metadata must be private')
        def unique(pairs):
            result={}
            for k,v in pairs:
                if k in result:raise RuntimeError('Duplicate preparation metadata key')
                result[k]=v
            return result
        return json.loads(raw,object_pairs_hook=unique)

    def request(self,anchor,address,port,host_key):
        host(address)
        if type(port) is not int or not 1<=port<=65535:raise ValueError('Invalid SSH port')
        if not isinstance(anchor,dict) or not anchor or any(not isinstance(k,str) or not isinstance(v,str) for k,v in anchor.items()):
            raise RuntimeError('Missing supported installation identity')
        return {'layout':self.layout,'host':address,'ssh_port':port,'host_key':ssh_public(host_key),'anchor':anchor}

    def save(self,state,phase):
        state['phase']=phase;self.safety.atomic_json(self.paths['state'],state)

    def state(self,request):
        if os.path.lexists(self.paths['state']):
            state=self.private(self.paths['state'])
            if (type(state.get('schema')) is not int or state['schema']!=1 or state.get('purpose')!=PURPOSE
                    or not re.fullmatch(r'[a-f0-9]{48}',state.get('nonce','')) or state.get('request')!=request
                    or state.get('phase') not in {'prepared','keys_ready','bundle_ready'}):
                raise RuntimeError('A different vault preparation was preserved; use its explicit transition')
            return state
        if os.path.lexists(self.paths['root']):raise RuntimeError('Existing vault material has no ownership receipt; preserved')
        state={'schema':1,'purpose':PURPOSE,'nonce':secrets.token_hex(24),'request':request,'phase':'prepared'}
        self.safety.atomic_json(self.paths['state'],state);checkpoint('journal-prepared')
        return state

    def directory(self,state):
        path=self.paths['root'];marker={'purpose':PURPOSE,'nonce':state['nonce'],'path':str(path)}
        self.safety.safe_parents(path.parent)
        if os.path.lexists(path):
            self.runtime.parents(path)
            if stat.S_IMODE(path.stat().st_mode)!=0o700 or self.private(path/'.pauk-owner.json')!=marker:
                raise RuntimeError('An unowned key directory was preserved')
            return
        stage=path.parent/('.pauk-vault-'+state['nonce'])
        if not stage.exists():stage.mkdir(mode=0o700)
        self.runtime.parents(stage)
        if stat.S_IMODE(stage.stat().st_mode)!=0o700:raise RuntimeError('Unsafe key directory staging')
        entries=list(stage.iterdir())
        if entries and (len(entries)!=1 or entries[0].name!='.pauk-owner.json' or self.private(entries[0])!=marker):
            raise RuntimeError('Unknown staged key material was preserved')
        if not entries:self.safety.atomic_json(stage/'.pauk-owner.json',marker)
        checkpoint('directory-staged');self.rename_new(stage,path);self.safety.fsync_dir(path.parent)
        checkpoint('directory-published')

    def generate(self,work,target,state):
        key=target/'sender.key'
        comment='pauk-vault-'+self.layout+'-'+state['nonce'][:12]
        self.command(['ssh-keygen','-q','-t','ed25519','-N','','-C',comment,'-f',str(key)])
        for name in ['sender.key','sender.key.pub']:os.chmod(target/name,FILES[name])
        public=ssh_public((target/'sender.key.pub').read_bytes())
        if ssh_public(self.command(['ssh-keygen','-y','-f',str(key)]))!=public:raise RuntimeError('Generated SSH key pair differs')
        # Keep live GPG sockets/keyrings out of the configuration archive and
        # below Unix socket path limits. Only the checked exports are published.
        home=self.crypto_home(work,state);home.mkdir(mode=0o700)
        self.safety.atomic_json(home/'.pauk-owner.json',{'purpose':PURPOSE,'nonce':state['nonce'],'generation':work.name})
        gpg=['gpg','--no-options','--homedir',str(home),'--batch','--no-tty','--pinentry-mode','loopback','--passphrase','']
        try:
            self.command(gpg+['--quick-generate-key','PAUK '+self.layout+' recovery '+state['nonce'],'rsa3072','encr','0'])
            listed=self.command(gpg+['--with-colons','--list-keys']).decode()
            rows=[line.split(':') for line in listed.splitlines()]
            primaries=[r for r in rows if r[0]=='pub'];fingerprints=[r[9] for r in rows if r[0]=='fpr']
            if (len(primaries)!=1 or primaries[0][2:4]!=['3072','1'] or 'e' not in primaries[0][11].lower()
                    or len(fingerprints)!=1 or not re.fullmatch(r'[A-F0-9]{40}',fingerprints[0])):
                raise RuntimeError('Unexpected generated recovery key')
            fingerprint=fingerprints[0]
            for name,operation in [('recipient.asc','--export'),('recovery-secret.asc','--export-secret-keys')]:
                raw=self.command(gpg+['--armor',operation,fingerprint])
                self.safety.atomic_bytes(target/name,raw,FILES[name])
        finally:
            # A partial generation stays private and unpublished. Never leave
            # a disposable agent running after an ordinary command failure.
            self.command(['gpgconf','--homedir',str(home),'--kill','gpg-agent'])
        return {'sender_key':public,'recipient_fingerprint':fingerprint}

    def crypto_home(self,work,state):
        return Path('/run')/('pauk-vault-keygen-'+state['nonce'][:12]+'-'+work.name[-12:])

    def key_records(self,path):
        if {p.name for p in path.iterdir()}!=set(FILES)|{'receipt.json'}:raise RuntimeError('Unexpected published key entries preserved')
        result={}
        for name,mode in FILES.items():
            raw,meta=self.runtime.read(path/name)
            if meta!={'uid':0,'gid':0,'mode':mode}:raise RuntimeError('A changed key permission was preserved')
            result[name]=meta|{'sha256':digest(raw),'size':len(raw)}
        return result

    def keys(self,state):
        final=self.paths['root']/'keys'
        if os.path.lexists(final):
            self.runtime.parents(final)
            if stat.S_IMODE(final.stat().st_mode)!=0o700:raise RuntimeError('Unsafe existing keys directory')
            receipt=self.private(final/'receipt.json')
            if receipt.get('nonce')!=state['nonce'] or receipt.get('purpose')!=PURPOSE or receipt.get('files')!=self.key_records(final):
                raise RuntimeError('Changed or unknown vault keys were preserved')
            if (set(receipt)!={'purpose','nonce','sender_key','recipient_fingerprint','files'}
                    or ssh_public(self.runtime.read(final/'sender.key.pub')[0])!=receipt['sender_key']
                    or not re.fullmatch(r'[A-F0-9]{40}',receipt.get('recipient_fingerprint',''))):
                raise RuntimeError('Invalid published public key identity')
            public=self.runtime.read(final/'recipient.asc')[0]
            private=self.runtime.read(final/'recovery-secret.asc')[0]
            if (not public.startswith(b'-----BEGIN PGP PUBLIC KEY BLOCK-----\n') or len(public)>65536
                    or b'PRIVATE KEY' in public or not private.startswith(b'-----BEGIN PGP PRIVATE KEY BLOCK-----\n')):
                raise RuntimeError('Private key material cannot enter a peer export')
            return receipt
        if state['phase']!='prepared':raise RuntimeError('Published vault keys disappeared; they were not regenerated')
        # A hard exit during an unpublished generation may leave its own GPG
        # agent. Reap only nonce-bound private generations; never touch another
        # role's live keyring or remove any partial/unknown key material.
        for old in self.paths['root'].iterdir():
            if not re.fullmatch(r'\.generation-[a-f0-9]{24}',old.name):continue
            self.runtime.parents(old)
            if (stat.S_IMODE(old.stat().st_mode)!=0o700
                    or self.private(old/'intent.json')!={'purpose':PURPOSE,'nonce':state['nonce']}):
                raise RuntimeError('Unknown partial key generation was preserved')
            home=self.crypto_home(old,state)
            if home.exists():
                self.runtime.parents(home)
                if (stat.S_IMODE(home.stat().st_mode)!=0o700 or self.private(home/'.pauk-owner.json')!=
                        {'purpose':PURPOSE,'nonce':state['nonce'],'generation':old.name}):
                    raise RuntimeError('Unsafe partial keyring preserved')
                self.command(['gpgconf','--homedir',str(home),'--kill','gpg-agent'])
        work=self.paths['root']/('.generation-'+secrets.token_hex(12));work.mkdir(mode=0o700)
        self.safety.atomic_json(work/'intent.json',{'purpose':PURPOSE,'nonce':state['nonce']})
        target=work/'keys';target.mkdir(mode=0o700)
        generated=self.generator(work,target,state)
        receipt={'purpose':PURPOSE,'nonce':state['nonce'],**generated,'files':{}}
        for name,mode in FILES.items():
            raw,metadata=self.runtime.read(target/name)
            if metadata!={'uid':0,'gid':0,'mode':mode}:raise RuntimeError('Unsafe generated key material')
            receipt['files'][name]=metadata|{'sha256':digest(raw),'size':len(raw)}
        self.safety.atomic_json(target/'receipt.json',receipt)
        checkpoint('keys-staged');self.rename_new(target,final);self.safety.fsync_dir(final.parent)
        checkpoint('keys-published')
        return self.keys(state)

    def bundle(self,state,receipt):
        root=self.paths['root'];target=root/'peer.json'
        payload={'schema':1,'purpose':'pauk-vault-peer-v1','layout':self.layout,'nonce':state['nonce'],
                 'host':state['request']['host'],'ssh_port':state['request']['ssh_port'],'host_key':state['request']['host_key'],
                 'source_anchor_sha256':digest(encoded(state['request']['anchor'])),'sender_key':receipt['sender_key'],
                 'recipient':{'fingerprint':receipt['recipient_fingerprint'],'public_key':self.runtime.read(root/'keys/recipient.asc')[0].decode('ascii')}}
        if os.path.lexists(target):
            bundle=self.private(target)
            if bundle.get('payload')!=payload or set(bundle)!={'payload','signature_b64'}:
                raise RuntimeError('An existing public peer bundle was preserved')
            return bundle
        if state['phase']=='bundle_ready':raise RuntimeError('The published peer bundle disappeared; preserved')
        signature=self.command(['ssh-keygen','-Y','sign','-f',str(root/'keys/sender.key'),'-n',NAMESPACE],stdin=encoded(payload))
        if not signature.startswith(b'-----BEGIN SSH SIGNATURE-----\n') or len(signature)>4096:
            raise RuntimeError('Invalid peer signature result')
        bundle={'payload':payload,'signature_b64':base64.b64encode(signature).decode()}
        self.safety.atomic_json(target,bundle);checkpoint('bundle-published')
        return bundle

    def prepare(self,anchor,address,port,host_key):
        state=self.state(self.request(anchor,address,port,host_key));ready=state['phase']=='bundle_ready'
        if state['phase']!='prepared' and not self.paths['root'].exists():raise RuntimeError('Prepared key storage is missing; preserved')
        self.directory(state);receipt=self.keys(state)
        receipt_sha=self.runtime.file_record(self.paths['root']/'keys/receipt.json')['sha256']
        if state.get('key_receipt_sha256') not in {None,receipt_sha}:raise RuntimeError('A different key receipt was preserved')
        if not ready:
            state['key_receipt_sha256']=receipt_sha;self.save(state,'keys_ready');checkpoint('keys-ready')
        bundle=self.bundle(state,receipt)
        if state.get('bundle_sha256') not in {None,digest(encoded(bundle))}:raise RuntimeError('A changed peer bundle was preserved')
        if not ready:
            state['bundle_sha256']=digest(encoded(bundle));state['ready_at']=datetime.now(timezone.utc).isoformat()
            self.save(state,'bundle_ready');checkpoint('journal-ready')
        return {'status':'prepared','layout':self.layout,'already_prepared':ready,'peer_bundle':str(self.paths['root']/'peer.json'),
                'peer_bundle_sha256':digest(self.runtime.read(self.paths['root']/'peer.json')[0]),
                'host_fingerprint':state['request']['host_key']['fingerprint'],'sender_fingerprint':receipt['sender_key']['fingerprint'],
                'recipient_fingerprint':receipt['recipient_fingerprint'],'services_activated':False}

    def check(self,anchor,host_key):
        if not self.paths['state'].exists():raise RuntimeError('Vault keys have not been prepared')
        state=self.private(self.paths['state'])
        if state.get('phase')!='bundle_ready':raise RuntimeError('Vault key preparation is unfinished; resume prepare')
        request=state['request']
        return self.prepare(anchor,request['host'],request['ssh_port'],host_key)
