#!/usr/bin/env python3
"""Root filesystem/crash fixtures; no real services or databases are changed."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


safety=module('backup_fixture_safety',ROOT/'tools/0113-update.py')
runtime=module('backup_fixture_runtime',SUPPORT/'commerce_runtime.py')
m=module('backup_setup_tested',SUPPORT/'commerce_backup_setup.py')


def fixture(paths,merchant):
    runtime.validate=lambda _:None
    runtime.inspect=lambda _: {'State':{'Running':True}}
    def run(*args,**kwargs):
        if args[:2]==('systemctl','show'):
            key='unit' if args[2]==Path(paths['unit']).name else 'timer'
            path=Path(paths[key])
            return (('LoadState=loaded\nFragmentPath='+str(path)+'\nDropInPaths=\nActiveState=inactive\n')
                    if path.exists() else 'LoadState=not-found\nFragmentPath=\nDropInPaths=\nActiveState=inactive\n').encode()
        if args[:2] in [('systemctl','daemon-reload'),('systemctl','enable'),('systemctl','is-enabled'),('systemctl','is-active')]:return b''
        if args[0]=='systemd-analyze' or args[0]=='python3':return b'{}'
        raise AssertionError('Unexpected command in filesystem-only test')
    return m.Setup(safety,runtime,run,SUPPORT,paths=paths)


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux root')
class SetupTests(unittest.TestCase):
    def setUp(self):
        self.root=Path('/var/lib/pauk-commerce-backup-tests')/secrets.token_hex(12)
        self.root.mkdir(mode=0o700,parents=True)
        self.paths={key:str(self.root/key) for key in m.DEFAULTS}
        self.paths.update({'config':str(self.root/'environment/backup.json'),
                           'runtime_plan':str(self.root/'environment/runtime.json'),
                           'runtime_program':str(self.root/'runtime/runtime.py'),
                           'unit':str(self.root/'units/pauk-commerce-backup.service'),
                           'timer':str(self.root/'units/pauk-commerce-backup.timer'),
                           'commerce_unit':str(self.root/'units/pauk-commerce.service')})
        for key in ['environment','package']:
            Path(self.paths[key]).mkdir(mode=0o700)
        for key in ['state','runtime_program','unit']:
            Path(self.paths[key]).parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.secret=Path(self.paths['environment'])/'commerce.env'
        safety.atomic_bytes(self.secret,b'FIXTURE_SECRET=preserve-dollar-$-and-hash-#\n')
        safety.atomic_bytes(Path(self.paths['runtime_program']),(SUPPORT/'commerce_runtime.py').read_bytes(),0o700)
        safety.atomic_bytes(Path(self.paths['commerce_unit']),b'# synthetic application service\n',0o644)
        safety.atomic_bytes(Path(self.paths['package'])/'compose.json',b'{}')
        self.plan={'nonce':'a'*48,'ownership':'installation','services':{'bot':'fixture-bot','postgres':'fixture-pg','redis':'fixture-redis'},
                   'files':{str(self.secret):runtime.file_record(self.secret)}}
        safety.atomic_json(Path(self.paths['runtime_plan']),self.plan)
        self.merchant={'nonce':'a'*48,'phase':'ready','runtime_state_sha256':safety.sha(Path(self.paths['runtime_plan'])),
                       'runtime_code_sha256':safety.sha(Path(self.paths['runtime_program'])),'tls':{'mode':'supplied'}}
        safety.atomic_json(Path(self.paths['commerce_state']),self.merchant)
        self.setup=fixture(self.paths,self.merchant)

    def tearDown(self):
        m.checkpoint=lambda _:None
        assert self.root.resolve().parent==Path('/var/lib/pauk-commerce-backup-tests')
        shutil.rmtree(self.root)

    def test_install_repeat_preserves_private_inputs_and_all_payloads(self):
        first=self.setup.install(self.merchant)
        state=self.setup.private(Path(self.paths['state']))
        hashes={p:safety.sha(Path(p)) for p in state['blueprint']['files']}
        second=self.setup.install(self.merchant)
        self.assertFalse(first['already_installed']);self.assertTrue(second['already_installed'])
        self.assertEqual(hashes,{p:safety.sha(Path(p)) for p in hashes})
        self.assertEqual(self.secret.read_bytes(),b'FIXTURE_SECRET=preserve-dollar-$-and-hash-#\n')

    def test_paths_match_the_actual_commerce_installer(self):
        merchant=module('actual_merchant_installer',ROOT/'tools/commerce.py')
        for backup_key,merchant_key in [('commerce_state','STATE'),('environment','ENV'),('package','PKG'),
                                         ('runtime_plan','RUNTIME_STATE'),('runtime_program','RUNTIME_CODE'),('commerce_unit','RUNTIME_UNIT')]:
            self.assertEqual(Path(m.DEFAULTS[backup_key]),getattr(merchant,merchant_key))

    def test_unowned_storage_is_preserved(self):
        root=Path(self.paths['root']);root.mkdir(mode=0o700)
        saved=root/'existing-client-archive';saved.write_bytes(b'keep existing data')
        with self.assertRaises(RuntimeError):self.setup.install(self.merchant)
        self.assertEqual(saved.read_bytes(),b'keep existing data')
        self.assertFalse(Path(self.paths['state']).exists())

    def test_foreign_file_after_durable_journal_is_not_overwritten(self):
        def crash(stage):
            if stage=='journal-prepared':raise SystemExit(91)
        m.checkpoint=crash
        with self.assertRaises(SystemExit):self.setup.install(self.merchant)
        m.checkpoint=lambda _:None
        foreign=Path(self.paths['unit']);safety.atomic_bytes(foreign,b'foreign service',0o644)
        with self.assertRaises(RuntimeError):self.setup.install(self.merchant)
        self.assertEqual(foreign.read_bytes(),b'foreign service')

    def test_changed_ready_file_is_preserved(self):
        self.setup.install(self.merchant)
        path=Path(self.paths['config']);safety.atomic_bytes(path,b'{"owner_edit":true}')
        with self.assertRaises(RuntimeError):self.setup.install(self.merchant)
        self.assertEqual(path.read_bytes(),b'{"owner_edit":true}')

    def test_missing_ready_program_is_not_silently_recreated(self):
        self.setup.install(self.merchant)
        state=self.setup.private(Path(self.paths['state']))
        path=Path(state['blueprint']['code'])/'engine.py';path.unlink()
        with self.assertRaises(RuntimeError):self.setup.install(self.merchant)
        self.assertFalse(path.exists())

    def test_runtime_plan_change_blocks_before_changes(self):
        self.setup.install(self.merchant)
        before=Path(self.paths['state']).read_bytes()
        safety.atomic_json(Path(self.paths['runtime_plan']),self.plan|{'owner_change':True})
        with self.assertRaises(RuntimeError):self.setup.install(self.merchant)
        self.assertEqual(Path(self.paths['state']).read_bytes(),before)

    def test_unknown_service_dropin_is_preserved(self):
        self.setup.install(self.merchant)
        root=Path(self.paths['unit']+'.d');root.mkdir(mode=0o700)
        path=root/'owner.conf';path.write_text('[Service]\nTimeoutStartSec=100\n')
        with self.assertRaises(RuntimeError):self.setup.install(self.merchant)
        self.assertTrue(path.exists())

    def test_directory_symlink_is_refused(self):
        Path(self.paths['root']).symlink_to(self.root/'environment',target_is_directory=True)
        with self.assertRaises(RuntimeError):self.setup.install(self.merchant)
        self.assertTrue(self.secret.exists())

    def test_exact_private_inputs_are_bound_without_exposing_home(self):
        unit,_=self.setup.templates(Path('/opt/fixed/engine.py'),['/root/vendor cert%name.pem'])
        self.assertIn(b'ProtectHome=tmpfs',unit)
        self.assertIn(b'TemporaryFileSystem=/root:ro,mode=0700',unit)
        self.assertIn(b'BindReadOnlyPaths="/root/vendor cert%%name.pem"',unit)
        self.assertNotIn(b'BindReadOnlyPaths=/root\n',unit)
        with self.assertRaises(RuntimeError):self.setup.templates(Path('/opt/fixed/engine.py'),['/root/bad\nExecStart=/bin/false'])

    def test_hard_exit_after_durable_steps_resumes_owned_files(self):
        stages=['journal-prepared','directory-staged:code','directory-published:code',
                'directory-staged:root','directory-published:root','file-installed:engine.py',
                'file-installed:backup.json','file-installed:pauk-commerce-backup.service','journal-ready','timer-enabled']
        original=self.root
        for index,stage in enumerate(stages):
            # A distinct fresh root per interruption. Only its synthetic files
            # are removed; neither a real service nor a database is invoked.
            with self.subTest(stage=stage):
                if index:
                    self.tearDown();self.setUp()
                inputs=self.root/'fault-input.json'
                safety.atomic_json(inputs,{'paths':self.paths,'merchant':self.merchant})
                completed=subprocess.run(['python3',str(Path(__file__)), '--fault-worker',str(inputs),stage],
                                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
                self.assertEqual(completed.returncode,91)
                self.assertEqual(self.setup.install(self.merchant)['status'],'ready')
                self.assertEqual(self.secret.read_bytes(),b'FIXTURE_SECRET=preserve-dollar-$-and-hash-#\n')


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--fault-worker':
        value=json.loads(Path(sys.argv[2]).read_text());stage=sys.argv[3]
        def crash(here):
            if here==stage:os._exit(91)
        m.checkpoint=crash
        fixture(value['paths'],value['merchant']).install(value['merchant'])
        raise SystemExit('Expected interruption stage was not reached')
    unittest.main(verbosity=2)
