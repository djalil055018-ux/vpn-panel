#!/usr/bin/env python3
"""Synthetic Root filesystem and true process-loss monitoring fixtures."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1];SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


safety=module('health_fixture_safety',ROOT/'tools/0113-update.py')
runtime=module('health_fixture_runtime',SUPPORT/'commerce_runtime.py')
backup=module('health_fixture_directories',SUPPORT/'commerce_backup_setup.py')
m=module('health_fixture_setup',SUPPORT/'backup_health_setup.py')
recovery=module('health_fixture_recovery',SUPPORT/'backup_health_recover.py')
ANCHOR={'source':'unchanged-synthetic-controller-and-customer-data'}


def fixture(root,layout):
    config={'state':root/'state.json','config':root/'env/config.json','code':root/'code',
            'output':root/'output','unit':root/'units/fixture.service','timer':root/'units/fixture.timer'}
    for name in ['env','units']:(root/name).mkdir(mode=0o700,exist_ok=True)
    calls=root/'commands.json'
    if not calls.exists():safety.atomic_json(calls,[])
    def run(*args,**kwargs):
        history=json.loads(calls.read_bytes());history.append(args);safety.atomic_json(calls,history)
        if args[0]=='systemctl' and args[1]=='show':
            path=config['timer'] if args[2].endswith('.timer') else config['unit']
            return ('LoadState=loaded\nFragmentPath='+str(path)+'\nDropInPaths=\n').encode() if path.exists() else b'LoadState=not-found\n'
        return b''
    return m.Setup(safety,runtime,run,backup.rename_new,SUPPORT,layout,paths=config,export_check=lambda state:None),calls


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux Root')
class SetupTests(unittest.TestCase):
    def setUp(self):
        self.root=Path('/var/lib/pauk-health-setup-tests')/secrets.token_hex(12);self.root.mkdir(mode=0o700,parents=True)
        self.customer=self.root/'existing-clients';self.customer.write_bytes(b'preserve subscriptions and paid device limits')
        self.w,self.calls=fixture(self.root,'native')

    def tearDown(self):
        m.checkpoint=lambda _:None
        assert self.root.resolve().parent==Path('/var/lib/pauk-health-setup-tests');shutil.rmtree(self.root)

    def test_install_then_repeat_is_read_only_and_preserves_existing_clients(self):
        self.assertFalse(self.w.install(ANCHOR)['already_installed'])
        before=self.calls.read_bytes();self.assertTrue(self.w.install(ANCHOR)['already_installed'])
        new=json.loads(self.calls.read_bytes())[len(json.loads(before)):]
        self.assertTrue(all(c[:2]==['systemctl','show'] for c in new))
        self.assertEqual(self.customer.read_bytes(),b'preserve subscriptions and paid device limits')
        self.assertFalse(any(x[:3]==['systemctl','restart','vpn-platform-web.service'] for x in json.loads(self.calls.read_bytes())))

    def test_check_before_install_creates_no_receipt_or_component(self):
        with self.assertRaises(RuntimeError):self.w.check(ANCHOR)
        self.assertFalse(self.w.paths['state'].exists());self.assertFalse(self.w.paths['code'].exists())

    def test_foreign_output_and_unit_override_are_preserved(self):
        p=self.w.paths['output'];p.mkdir(mode=0o755)
        with self.assertRaises(RuntimeError):self.w.install(ANCHOR)
        self.assertFalse(self.w.paths['state'].exists());p.rmdir()
        p=self.w.paths['unit'].with_name('fixture.service.d');p.mkdir(mode=0o700)
        with self.assertRaises(RuntimeError):self.w.install(ANCHOR)
        self.assertTrue(p.is_dir());self.assertFalse(self.w.paths['state'].exists())

    def test_unknown_owner_edit_or_source_change_is_never_overwritten(self):
        self.w.install(ANCHOR);p=self.w.paths['config'];p.write_bytes(b'owner modified settings')
        with self.assertRaises(RuntimeError):self.w.install(ANCHOR)
        self.assertEqual(p.read_bytes(),b'owner modified settings')
        with self.assertRaises(RuntimeError):self.w.install({'source':'another installation'})
        self.assertEqual(p.read_bytes(),b'owner modified settings')

    def test_missing_ready_directory_is_not_recreated(self):
        self.w.install(ANCHOR);p=self.w.paths['code'];assert p.resolve().parent==self.root
        shutil.rmtree(p)
        with self.assertRaises(RuntimeError):self.w.install(ANCHOR)
        self.assertFalse(p.exists())

    def test_noreplace_refuses_a_destination_created_after_preflight(self):
        state=self.w.state(self.w.blueprint(ANCHOR));self.w.owned_directory(self.w.paths['code'],state,0o700)
        p=self.w.paths['code']/'health.py';record=state['blueprint']['files'][str(p)]
        def collision(stage):
            if stage=='before-publish:health.py':p.write_bytes(b'owner code arriving concurrently');p.chmod(0o700)
        m.checkpoint=collision
        with self.assertRaises(FileExistsError):self.w.publish(p,record)
        self.assertEqual(p.read_bytes(),b'owner code arriving concurrently')

    def test_actual_hard_exit_resumes_same_journal_and_retains_data(self):
        stages=['journal-prepared','directory-staged:code','directory-published:output',
                'before-publish:health.py','file-installed:config.json','collector-started','timer-enabled','journal-ready']
        for layout in ['native','commerce']:
            for index,stage in enumerate(stages):
                with self.subTest(layout=layout,stage=stage):
                    root=self.root/(layout+str(index));root.mkdir(mode=0o700)
                    w,_=fixture(root,layout);config=root/'fault.json'
                    safety.atomic_json(config,{'layout':layout,'stage':stage})
                    r=subprocess.run(['python3',str(Path(__file__)),'--fault',str(config)],
                                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=35)
                    self.assertEqual(r.returncode,91)
                    nonce=w.private(w.paths['state'])['nonce']
                    self.assertEqual(w.install(ANCHOR)['status'],'ready')
                    self.assertEqual(w.check(ANCHOR)['nonce'],nonce)
                    self.assertEqual(self.customer.read_bytes(),b'preserve subscriptions and paid device limits')


def recovered_fixture(root,layout,prepare=False):
    original=m.defaults(layout)
    paths={key:root/str(value).lstrip('/') for key,value in original.items()}
    for path in paths.values():path.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
    calls=[]
    def run(*args,**kwargs):
        calls.append(args)
        if args[:2]==('systemctl','show'):
            path=paths['timer'] if args[2].endswith('.timer') else paths['unit']
            return ('LoadState=loaded\nFragmentPath='+str(path)+'\nDropInPaths=\n').encode() if path.exists() else b'LoadState=not-found\n'
        return b''
    if prepare:
        w=m.Setup(safety,runtime,run,backup.rename_new,SUPPORT,layout,paths=paths,export_check=lambda _:None)
        w.install(ANCHOR)
        for key in ['unit','timer']:paths[key].unlink()
        assert paths['output'].resolve().is_relative_to(root.resolve());shutil.rmtree(paths['output'])
    return paths,run,calls


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux Root')
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.root=Path('/var/lib/pauk-health-recovery-tests')/secrets.token_hex(12)
        self.root.mkdir(mode=0o700,parents=True)
        self.original=recovery.FILESYSTEM_ROOT;recovery.FILESYSTEM_ROOT=self.root

    def tearDown(self):
        recovery.FILESYSTEM_ROOT=self.original;recovery.checkpoint=lambda _:None
        assert self.root.resolve().parent==Path('/var/lib/pauk-health-recovery-tests');shutil.rmtree(self.root)

    def test_restores_units_from_archived_bytes_then_repeat_preserves_manual_pause(self):
        paths,run,calls=recovered_fixture(self.root,'commerce',True)
        self.assertFalse(recovery.restore('commerce',run)['already_restored'])
        state=json.loads(paths['state'].read_bytes())
        for key in ['unit','timer']:
            rec=state['blueprint']['files'][str(paths[key])]
            self.assertEqual(paths[key].read_bytes(),recovery.base64.b64decode(rec['data_b64']))
        calls.clear();self.assertTrue(recovery.restore('commerce',run)['already_restored'])
        self.assertFalse(any(c[:2] in [('systemctl','start'),('systemctl','enable')] for c in calls))

    def test_unknown_unit_or_output_directory_is_never_replaced(self):
        paths,run,_=recovered_fixture(self.root,'native',True)
        paths['unit'].write_bytes(b'owner replacement')
        with self.assertRaises(RuntimeError):recovery.restore('native',run)
        self.assertEqual(paths['unit'].read_bytes(),b'owner replacement')
        paths['unit'].unlink();paths['output'].mkdir(mode=0o755)
        with self.assertRaises((RuntimeError,FileNotFoundError)):recovery.restore('native',run)
        self.assertEqual(list(paths['output'].iterdir()),[])

    def test_true_interruption_after_publication_does_not_skip_activation(self):
        for stage in ['recovery-prepared','before-publish:vpn-platform-backup-health.service','recovery-published','recovery-ready']:
            with self.subTest(stage=stage):
                root=self.root/secrets.token_hex(4);root.mkdir(mode=0o700)
                recovery.FILESYSTEM_ROOT=root;paths,run,calls=recovered_fixture(root,'native',True)
                fault=root/'fault.json';safety.atomic_json(fault,{'layout':'native','stage':stage})
                r=subprocess.run(['python3',str(Path(__file__)),'--recover-fault',str(fault)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=35)
                self.assertEqual(r.returncode,91)
                recovery.restore('native',run)
                saved=json.loads((paths['config'].parent/'backup-health-recovery.json').read_bytes())
                self.assertEqual(saved['phase'],'ready')
                if stage!='recovery-ready':self.assertIn(('systemctl','start',paths['unit'].name),calls)


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux Root')
class UpgradeTests(unittest.TestCase):
    """Exercise the two-program replacement with real files and a simulated service manager."""
    STAGES = ('update-prepared', 'update-recover.py', 'update-health.py',
              'update-published', 'update-exported', 'update-ready')
    LAYOUTS = ('native', 'commerce')
    OLD = {'health.py': b'VERSION = "synthetic-old-collector"\n',
           'recover.py': b'VERSION = "synthetic-old-recovery"\n'}
    SOURCES = {'health.py': 'backup_health.py', 'recover.py': 'backup_health_recover.py'}

    class Interrupted(BaseException):
        pass

    def setUp(self):
        from unittest import mock
        self.mock = mock
        self.root = Path('/var/lib/pauk-health-upgrade-tests') / secrets.token_hex(12)
        safety.safe_parents(self.root.parent)
        self.root.mkdir(mode=0o700, parents=True)
        self.addCleanup(self.cleanup_trial)
        self.old = self.root / 'old'
        self.old.mkdir(mode=0o700)
        for name, constant in [('health.py', 'LEGACY_PROGRAM'), ('recover.py', 'LEGACY_RECOVERY')]:
            source = self.old / self.SOURCES[name]
            source.write_bytes(self.OLD[name])
            source.chmod(0o600)
            patch = mock.patch.object(m, constant, m.hashlib.sha256(self.OLD[name]).hexdigest())
            patch.start()
            self.addCleanup(patch.stop)
        self.new = {name: (SUPPORT / file).read_bytes() for name, file in self.SOURCES.items()}

    def cleanup_trial(self):
        self.assertEqual(self.root.resolve().parent, Path('/var/lib/pauk-health-upgrade-tests'))
        shutil.rmtree(self.root)

    def fresh(self, layout):
        self.case = self.root / (layout + '-' + secrets.token_hex(6))
        self.case.mkdir(mode=0o700)
        self.w, self.calls = fixture(self.case, layout)
        self.w.support = self.old
        self.assertEqual(self.w.install(ANCHOR)['status'], 'ready')
        self.w.support = SUPPORT
        self.paths = self.w.paths
        self.receipt = self.paths['config'].parent / 'backup-health-update.json'
        self.assertFalse(os.path.lexists(self.receipt))
        self.nonce = self.w.private(self.paths['state'])['nonce']
        self.customer = self.case / 'fixture-customers'
        self.customer.write_bytes(b'unchanged synthetic account, subscription and device limit')
        self.programs = {name: self.paths['code'] / name for name in self.OLD}
        for name, path in self.programs.items():
            self.assertEqual(path.read_bytes(), self.OLD[name])
        self.original = self.snapshot()
        # The operator paused the timer after the first installation. No
        # enabling, starting or restarting it is allowed from this point.
        safety.atomic_json(self.calls, [])
        self.exports = []
        self.w.export_check = self.export

    def export(self, state):
        self.assertEqual(self.w.private(self.receipt)['phase'], 'published')
        self.assertEqual(state['nonce'], self.nonce)
        for name, path in self.programs.items():
            self.assertEqual(path.read_bytes(), self.new[name])
        self.exports.append(self.w.layout)

    def snapshot(self):
        import stat
        result = {}
        for p in self.case.rglob('*'):
            if p == self.calls:
                continue
            info = p.lstat()
            identity = (info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink)
            if stat.S_ISREG(info.st_mode):
                identity += (info.st_ctime_ns, m.hashlib.sha256(p.read_bytes()).digest())
            elif stat.S_ISLNK(info.st_mode):
                identity += (os.readlink(p),)
            result[p] = identity
        return result

    def mutations(self):
        return [c for c in json.loads(self.calls.read_bytes()) if c[:2] != ['systemctl', 'show']]

    def assert_original(self):
        now = self.snapshot()
        for p, identity in self.original.items():
            if p not in self.programs.values():
                self.assertEqual(now.get(p), identity, str(p))
        self.assertEqual(set(now) - set(self.original), {self.receipt})

    def verified(self):
        self.assert_original()
        self.assertEqual(self.w.private(self.receipt)['phase'], 'ready')
        self.assertEqual(runtime.read(self.receipt)[1], {'uid': 0, 'gid': 0, 'mode': 0o600})
        for name, path in self.programs.items():
            self.assertEqual(runtime.read(path), (self.new[name], {'uid': 0, 'gid': 0, 'mode': 0o700}))
        self.assertGreaterEqual(len(self.exports), 1)
        start = ['systemctl', 'start', self.paths['unit'].name]
        self.assertEqual(self.mutations(), [start] * len(self.exports))
        # A second setup object cannot rely on the installer's in-memory plan.
        again, _ = fixture(self.case, self.w.layout)
        again.export_check = lambda _: self.fail('unexpected second export')
        before, calls = self.snapshot(), self.mutations()
        self.assertEqual(again.check(ANCHOR)['nonce'], self.nonce)
        self.assertTrue(again.install(ANCHOR)['already_installed'])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.mutations(), calls)

    def refused(self, anchor=ANCHOR):
        before, calls, exports = self.snapshot(), self.mutations(), list(self.exports)
        with self.assertRaises(RuntimeError):
            self.w.install(anchor)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.mutations(), calls)
        self.assertEqual(self.exports, exports)

    def interrupt(self, stage):
        def stop(name):
            if name == stage:
                raise self.Interrupted
        with self.mock.patch.object(m, 'checkpoint', stop), self.assertRaises(self.Interrupted):
            self.w.install(ANCHOR)

    def test_exact_upgrade_preserves_bindings_and_paused_timer(self):
        for layout in self.LAYOUTS:
            with self.subTest(layout=layout):
                self.fresh(layout)
                trace = []
                with self.mock.patch.object(m, 'checkpoint', trace.append):
                    self.assertEqual(self.w.install(ANCHOR)['status'], 'ready')
                self.assertEqual(tuple(k for k in trace if k.startswith('update-')), self.STAGES)
                self.assertEqual(self.exports, [layout])
                self.verified()

    def test_only_exact_legacy_program_and_recovery_are_eligible(self):
        for layout in self.LAYOUTS:
            self.fresh(layout)
            for name in ('LEGACY_PROGRAM', 'LEGACY_RECOVERY'):
                with self.subTest(layout=layout, pin=name), self.mock.patch.object(m, name, '0' * 64):
                    # Bytes and original receipt match one another, but not the approved release.
                    self.refused()
            with self.subTest(layout=layout, case='other anchor'):
                self.refused({'source': 'other-synthetic-installation'})
            with self.subTest(layout=layout, case='unfinished original'):
                state = self.w.private(self.paths['state'])
                safety.atomic_json(self.paths['state'], dict(state, phase='starting'))
                self.refused()
            self.assertFalse(self.receipt.exists())

    def test_owner_edits_and_foreign_update_are_preserved(self):
        for layout in self.LAYOUTS:
            for completed in (False, True):
                self.fresh(layout)
                if completed:
                    self.w.install(ANCHOR)
                for p in [*self.programs.values(), self.paths['config'], self.paths['unit'], self.paths['timer']]:
                    with self.subTest(layout=layout, completed=completed, edit=p.name):
                        saved = p.read_bytes()
                        p.write_bytes(saved + b' ')
                        self.refused()
                        p.write_bytes(saved)
                with self.subTest(layout=layout, completed=completed, edit='ownership'):
                    state = self.w.private(self.paths['state'])
                    safety.atomic_json(self.paths['state'], dict(state, nonce='0' * 48))
                    self.refused()
                    safety.atomic_json(self.paths['state'], state)
                with self.subTest(layout=layout, completed=completed, edit='foreign receipt'):
                    safety.atomic_json(self.receipt, {'purpose': 'operator-data', 'phase': 'prepared'})
                    self.refused()

    def test_resume_every_update_checkpoint_from_disk(self):
        for layout in self.LAYOUTS:
            for index, stage in enumerate(self.STAGES):
                with self.subTest(layout=layout, stage=stage):
                    self.fresh(layout)
                    self.interrupt(stage)
                    phase = ('prepared', 'prepared', 'prepared', 'published', 'published', 'ready')[index]
                    self.assertEqual(self.w.private(self.receipt)['phase'], phase)
                    self.assert_original()
                    for name, path in self.programs.items():
                        published = index >= self.STAGES.index('update-' + name)
                        self.assertEqual(path.read_bytes(), (self.new if published else self.OLD)[name])
                    self.assertEqual(len(self.exports), int(index >= 4))
                    self.w, _ = fixture(self.case, layout)
                    self.w.export_check = self.export
                    self.assertEqual(self.w.install(ANCHOR)['status'], 'ready')
                    self.assertIn(len(self.exports), (1, 2) if stage == 'update-exported' else (1,))
                    self.verified()

    def test_interrupted_transaction_rejects_replaced_program_and_insecure_receipt(self):
        for layout in self.LAYOUTS:
            with self.subTest(layout=layout, edit='collector ahead of recovery'):
                self.fresh(layout)
                self.interrupt('update-prepared')
                self.programs['health.py'].write_bytes(self.new['health.py'])
                self.refused()
            for name in self.OLD:
                with self.subTest(layout=layout, edit=name):
                    self.fresh(layout)
                    self.interrupt('update-recover.py')
                    self.programs[name].write_bytes(b'# unrelated owner code\n')
                    self.refused()
            with self.subTest(layout=layout, edit='receipt mode'):
                self.fresh(layout)
                self.interrupt('update-published')
                self.receipt.chmod(0o644)
                self.refused()

    def test_failed_export_cannot_commit_and_is_retried(self):
        for layout in self.LAYOUTS:
            with self.subTest(layout=layout):
                self.fresh(layout)
                def unhealthy(state):
                    self.export(state)
                    raise RuntimeError('synthetic export rejected')
                self.w.export_check = unhealthy
                with self.assertRaisesRegex(RuntimeError, 'synthetic export rejected'):
                    self.w.install(ANCHOR)
                self.assertEqual(self.w.private(self.receipt)['phase'], 'published')
                self.assert_original()
                self.w, _ = fixture(self.case, layout)
                self.w.export_check = self.export
                self.w.install(ANCHOR)
                self.assertEqual(self.exports, [layout, layout])
                self.verified()


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--recover-fault':
        config=Path(sys.argv[2]);value=json.loads(config.read_bytes());recovery.FILESYSTEM_ROOT=config.parent
        def crash(stage):
            if stage==value['stage']:os._exit(91)
        recovery.checkpoint=crash;_,run,_=recovered_fixture(config.parent,value['layout'])
        recovery.restore(value['layout'],run);raise SystemExit('Expected recovery interruption was not reached')
    if len(sys.argv)>1 and sys.argv[1]=='--fault':
        config=Path(sys.argv[2]);value=json.loads(config.read_bytes())
        def crash(stage):
            if stage==value['stage']:os._exit(91)
        m.checkpoint=crash;w,_=fixture(config.parent,value['layout']);w.install(ANCHOR)
        raise SystemExit('Expected interruption was not reached')
    unittest.main(verbosity=2)
