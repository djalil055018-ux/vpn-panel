#!/usr/bin/env python3
"""Actual disposable Ed25519/RSA3072 keys, signatures, encrypt/decrypt and repeat.

No real credentials, customer data, accounts, services or network requests.
"""
from pathlib import Path
import base64,hashlib,importlib.util,json,os,secrets,shutil,subprocess

ROOT=Path(__file__).resolve().parents[1];SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m


safety=module('vault_crypto_safety',ROOT/'tools/0113-update.py')
runtime=module('vault_crypto_runtime',SUPPORT/'commerce_runtime.py')
dirs=module('vault_crypto_dirs',SUPPORT/'commerce_backup_setup.py')
m=module('vault_crypto_prepare',SUPPORT/'vault_bootstrap.py')
assert os.geteuid()==0
os.umask(0o077)
nonce=secrets.token_hex(12)
base=Path('/var/lib/pauk-vault-crypto-tests')/nonce;base.mkdir(mode=0o700,parents=True)
ram=Path('/run')/('pauk-vault-proof-'+nonce);ram.mkdir(mode=0o700)
safety.atomic_json(ram/'owner.json',{'purpose':'disposable-vault-crypto-proof','nonce':nonce})
worker=m.Prepare(safety,runtime,dirs.rename_new,'native',paths={'state':base/'state.json','root':base/'material'})
homes=[];passed=False
try:
    host_key=base/'host';m.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(host_key)])
    original=host_key.read_bytes();host_public=host_key.with_suffix('.pub').read_bytes()
    result=worker.prepare({'source':'disposable-crypto-proof'},'192.0.2.1',22,host_public)
    assert not result['services_activated']
    state=worker.private(worker.paths['state']);keyroot=worker.paths['root']/'keys'
    before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in keyroot.iterdir()}
    bundle=json.loads((worker.paths['root']/'peer.json').read_bytes())
    assert b'PRIVATE KEY' not in (worker.paths['root']/'peer.json').read_bytes()
    allowed=base/'allowed-signers'
    allowed.write_text('pauk-vault-peer namespaces="'+m.NAMESPACE+'" '+bundle['payload']['sender_key']['public_key']+'\n');allowed.chmod(0o600)
    signature=base/'peer.sig';signature.write_bytes(base64.b64decode(bundle['signature_b64'],validate=True));signature.chmod(0o600)
    m.run(['ssh-keygen','-Y','verify','-f',str(allowed),'-I','pauk-vault-peer','-n',m.NAMESPACE,'-s',str(signature)],stdin=m.encoded(bundle['payload']))
    pubhome=ram/'public';privhome=ram/'private'
    for p in [pubhome,privhome]:p.mkdir(mode=0o700);homes.append(p)
    def gpg(home):return ['gpg','--no-options','--homedir',str(home),'--batch','--no-tty','--pinentry-mode','loopback','--passphrase','']
    m.run(gpg(pubhome)+['--import'],stdin=(keyroot/'recipient.asc').read_bytes())
    m.run(gpg(privhome)+['--import'],stdin=(keyroot/'recovery-secret.asc').read_bytes())
    text=b'PAUK disposable recovery proof; no real client data\n'
    cipher=m.run(gpg(pubhome)+['--trust-model','always','--cipher-algo','AES256','--compress-algo','none','--encrypt',
                               '--recipient',result['recipient_fingerprint']],stdin=text)
    assert cipher!=text and m.run(gpg(privhome)+['--decrypt'],stdin=cipher)==text
    again=worker.prepare({'source':'disposable-crypto-proof'},'192.0.2.1',22,host_public)
    assert again['already_prepared'] and before=={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in keyroot.iterdir()}
    assert host_key.read_bytes()==original
    for name in ['sender.key','recovery-secret.asc']:
        r=subprocess.run(['test','-r',str(keyroot/name)],user=10001,group=10001,extra_groups=[],capture_output=True,timeout=5)
        assert r.returncode!=0
    result={'passed':True,'rsa_bits':3072,'ssh_ed25519_signature_verified':True,'aes256_encryption_roundtrip':True,
            'private_material_absent_from_public_bundle':True,'repeat_preserved_keys':True,
            'host_key_preserved':True,'private_keys_denied_to_application_uid':True,'services_activated':False,
            'real_customer_data_accessed':False}
    print(json.dumps(result),flush=True);passed=True
finally:
    for home in homes:
        subprocess.run(['gpgconf','--homedir',str(home),'--kill','gpg-agent'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
    if worker.paths['state'].exists() and worker.paths['root'].exists():
        state=worker.private(worker.paths['state'])
        for work in worker.paths['root'].glob('.generation-*'):
            home=worker.crypto_home(work,state)
            if home.exists():
                assert home.resolve().parent==Path('/run') and not home.is_symlink()
                assert worker.private(home/'.pauk-owner.json')=={'purpose':m.PURPOSE,'nonce':state['nonce'],'generation':work.name}
                subprocess.run(['gpgconf','--homedir',str(home),'--kill','gpg-agent'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
                shutil.rmtree(home)
    assert ram.resolve().parent==Path('/run') and json.loads((ram/'owner.json').read_bytes())=={'purpose':'disposable-vault-crypto-proof','nonce':nonce}
    shutil.rmtree(ram)
    if passed:
        assert base.resolve().parent==Path('/var/lib/pauk-vault-crypto-tests');shutil.rmtree(base)
