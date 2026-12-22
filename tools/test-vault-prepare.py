#!/usr/bin/env python3
"""Root-only file publication and hard-exit cases; fake keys test no crypto."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1];SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m


safety=module('vault_fixture_safety',ROOT/'tools/0113-update.py')
runtime=module('vault_fixture_runtime',SUPPORT/'commerce_runtime.py')
directories=module('vault_fixture_dirs',SUPPORT/'commerce_backup_setup.py')
m=module('vault_fixture_prepare',SUPPORT/'vault_bootstrap.py')
WIRE=struct.pack('>I',11)+b'ssh-ed25519'+struct.pack('>I',32)+b'a'*32
PUBLIC=b'ssh-ed25519 '+base64.b64encode(WIRE)+b' synthetic public fixture\n'
ANCHOR={'source':'no-customer-data-accessed'}


def fixture(root,layout):
    calls=[]
    def command(args,**kwargs):
        calls.append(args)
        if args[:3]==['ssh-keygen','-Y','sign']:
            return b'-----BEGIN SSH SIGNATURE-----\nZml4dHVyZQ==\n-----END SSH SIGNATURE-----\n'
        if args[0]=='gpgconf':return b''
        raise AssertionError('No real key or service command in filesystem fixture')
    def generate(work,target,state):
        calls.append(['synthetic-generate'])
        for name,raw in [('sender.key',b'-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE-FILESYSTEM-ONLY\n'),
                         ('sender.key.pub',PUBLIC),('recipient.asc',b'-----BEGIN PGP PUBLIC KEY BLOCK-----\nFAKE\n'),
                         ('recovery-secret.asc',b'-----BEGIN PGP PRIVATE KEY BLOCK-----\nFAKE\n')]:
            safety.atomic_bytes(target/name,raw,m.FILES[name])
        return {'sender_key':m.ssh_public(PUBLIC),'recipient_fingerprint':'A'*40}
    worker=m.Prepare(safety,runtime,directories.rename_new,layout,
        paths={'state':root/'state.json','root':root/'material'},command=command,generator=generate)
    return worker,calls


class FormatTests(unittest.TestCase):
    def test_host_and_ssh_key_validation_are_closed(self):
        for value in ['10.0.0.1','panel.example.com']:self.assertEqual(m.host(value),value)
        for value in ['-oProxyCommand=evil','example.com;id','https://example.com','example.com/../x','UPPER.example.com','127.000.0.1','256.1.2.3','::1']:
            with self.assertRaises(ValueError):m.host(value)
        self.assertEqual(m.ssh_public(PUBLIC)['public_key'],' '.join(PUBLIC.decode().split()[:2]))
        for raw in [b'ssh-rsa AAAA',b'ssh-ed25519 AAAA',b'x'*5000]:
            with self.assertRaises(ValueError):m.ssh_public(raw)


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux Root')
class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.root=Path('/var/lib/pauk-vault-prepare-tests')/secrets.token_hex(12);self.root.mkdir(mode=0o700,parents=True)
        self.worker,self.calls=fixture(self.root,'native')

    def tearDown(self):
        m.checkpoint=lambda _:None
        assert self.root.resolve().parent==Path('/var/lib/pauk-vault-prepare-tests');shutil.rmtree(self.root)

    def prepare(self):return self.worker.prepare(ANCHOR,'panel.example.com',22,PUBLIC)

    def test_repeat_preserves_key_bytes_and_runs_no_command(self):
        self.assertFalse(self.prepare()['already_prepared'])
        before={p.name:p.read_bytes() for p in (self.worker.paths['root']/'keys').iterdir()}
        self.calls.clear();self.assertTrue(self.prepare()['already_prepared']);self.assertEqual(self.calls,[])
        self.assertEqual(before,{p.name:p.read_bytes() for p in (self.worker.paths['root']/'keys').iterdir()})
        self.assertNotIn(b'PRIVATE KEY', (self.worker.paths['root']/'peer.json').read_bytes())

    def test_existing_unowned_directory_refused_before_journal(self):
        self.worker.paths['root'].mkdir(mode=0o700)
        with self.assertRaises(RuntimeError):self.prepare()
        self.assertFalse(self.worker.paths['state'].exists())

    def test_changed_key_source_host_or_port_is_never_overwritten(self):
        self.prepare();p=self.worker.paths['root']/'keys/recovery-secret.asc';p.write_bytes(b'owner replacement')
        with self.assertRaises(RuntimeError):self.prepare()
        self.assertEqual(p.read_bytes(),b'owner replacement')
        for anchor,address,port in [({'source':'another'},'panel.example.com',22),(ANCHOR,'another.example.com',22),(ANCHOR,'panel.example.com',2222)]:
            with self.assertRaises(RuntimeError):self.worker.prepare(anchor,address,port,PUBLIC)
        self.assertEqual(p.read_bytes(),b'owner replacement')

    def test_missing_published_keys_are_not_regenerated(self):
        self.prepare();path=self.worker.paths['root']/'keys';assert path.resolve().parent==self.worker.paths['root'];shutil.rmtree(path)
        self.calls.clear()
        with self.assertRaises(RuntimeError):self.prepare()
        self.assertEqual(self.calls,[]);self.assertFalse(path.exists())

    def test_incomplete_unpublished_generation_can_retry_without_overwrite(self):
        original=self.worker.generator
        def fail(work,target,state):
            safety.atomic_bytes(target/'sender.key',b'partial unpublished fixture key')
            raise RuntimeError('Synthetic generation interrupted')
        self.worker.generator=fail
        with self.assertRaises(RuntimeError):self.prepare()
        parts=list(self.worker.paths['root'].glob('.generation-*'));self.assertEqual(len(parts),1)
        self.worker.generator=original;self.prepare()
        self.assertEqual((parts[0]/'keys/sender.key').read_bytes(),b'partial unpublished fixture key')

    def test_real_process_exit_resumes_each_publication_boundary(self):
        stages=['journal-prepared','directory-staged','directory-published','keys-staged','keys-published','keys-ready','bundle-published','journal-ready']
        for layout in ['native','commerce']:
            for i,stage in enumerate(stages):
                with self.subTest(layout=layout,stage=stage):
                    root=self.root/(layout+str(i));root.mkdir(mode=0o700);worker,_=fixture(root,layout)
                    config=root/'fault.json';safety.atomic_json(config,{'layout':layout,'stage':stage})
                    r=subprocess.run(['python3',str(Path(__file__)),'--fault',str(config)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
                    self.assertEqual(r.returncode,91);nonce=worker.private(worker.paths['state'])['nonce']
                    self.assertEqual(worker.prepare(ANCHOR,'panel.example.com',22,PUBLIC)['status'],'prepared')
                    self.assertEqual(worker.private(worker.paths['state'])['nonce'],nonce)
                    self.assertFalse(worker.check(ANCHOR,PUBLIC)['services_activated'])


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--fault':
        p=Path(sys.argv[2]);value=json.loads(p.read_bytes())
        def crash(stage):
            if stage==value['stage']:os._exit(91)
        m.checkpoint=crash;worker,_=fixture(p.parent,value['layout']);worker.prepare(ANCHOR,'panel.example.com',22,PUBLIC)
        raise SystemExit('Expected interruption not reached')
    unittest.main(verbosity=2)
