#!/usr/bin/env python3
"""Exercise the vault CLI under a private fixture root, with no network or services."""
import base64
from contextlib import ExitStack, redirect_stdout
from datetime import datetime, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


cli = module('vault')
fixtures = module('test-vault-revision-proof')
M29 = base64.b64encode(module('vault_revision_fixtures').historical()).decode('ascii')
PUBLISHED_COMPANION = 'published-pauk-panel-vault-native_companions.py'
prepare = module('test-vault-prepare')
pair, vault = fixtures.pair, fixtures.vault
revision = cli.module('revision_for_fault', pair.SUPPORT / 'vault_revision.py')
SCRATCH = Path('/var/lib/pauk-observer-tests')


class Command(unittest.TestCase):
    def fixture(self, layout, *, m29=False):
        root = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.addCleanup(root.cleanup)
        base = Path(root.name)
        anchor = pair.fixture(base / 'model', layout)[2]['anchor']
        fs = base / 'service/fs'
        w = vault.Pair(layout, root=fs)
        self.prepared, self.calls = prepare.fixture(fs, layout)
        self.prepared.paths = {key: w.path(value) for key, value in prepare.m.default_paths(layout).items()}
        prepare.safety.atomic_bytes(w.path('/etc/ssh/ssh_host_ed25519_key.pub'), prepare.PUBLIC)
        self.prepared.prepare(anchor, 'fixture.example.com', 22, prepare.PUBLIC)
        self.calls.clear()
        w = pair.fixture(base / 'service', layout)[0]
        self.w = w
        own = vault.private(w.path(w.paths['prepared'] / 'peer.json'))['payload']
        remote = fixtures.observer.peer('native' if layout == 'commerce' else 'commerce', {}, 'b')
        system = fixtures.System(w.root)
        system.anchor, system.own, system.remote = anchor, own, remote
        w.execute, w.account = system.execute, system.account
        public = fixtures.observer.bundle(remote)
        trusted = {'schema': 1, 'purpose': 'pauk-vault-trusted-peer-v1', 'payload': remote,
                   'bundle_sha256': vault.digest(public), 'allow_from': remote['host'] + '/32'}
        plan = w.blueprint(own, trusted, anchor, pair.ROOT)
        files = plan['files']
        self.final_companion = files[pair.PANEL_MODULE].copy()
        self.assertNotEqual(self.final_companion['data_b64'], M29)
        if m29:
            files[pair.PANEL_MODULE]['data_b64'] = M29
        else:
            del files[pair.VERIFIER]
            for name, old in [(pair.PANEL_MODULE, 'native_companions.py'), (str(w.paths['recover']), 'vault-646b.py')]:
                files[name]['data_b64'] = fixtures.archived(old)
        w.install(plan)
        self.origin = w.check()
        step = revision.Revision(w, pair.ROOT)
        self.pending, self.companion_audit = step.pending, step.companion_audit
        self.backup = w.path('/var/lib/pauk-bot-backups' if layout == 'commerce'
                             else '/var/backups/vpn-platform/managed/control-plane')
        self.backup.mkdir(mode=0o700, parents=True)
        if layout == 'commerce':
            vault.atomic(self.backup / '.lock', b'protected commerce lock')
        w.path('/run/lock').mkdir(mode=0o700, parents=True)
        self.starts, self.offline = 0, False
        self.evidence = {'state': 'verified', 'id': 'earlier', 'created_at': self.origin['ready_at']}
        self.identifier = '20260304T120000Z-' + ('a' * (12 if layout == 'commerce' else 8))
        self.raw_source = w.source()
        self.archive_failure = None

    def committed(self):
        state = self.w.check()
        self.assertEqual(len(state['blueprint']['files']), 35)
        self.assertEqual(state['blueprint']['files'][pair.PANEL_MODULE], self.final_companion)
        audit = vault.private(self.companion_audit)
        self.assertEqual(audit['purpose'], revision.COMPANION_PURPOSE)
        self.assertEqual(audit['receipt_sha256'], vault.digest(vault.encoded(state)))
        self.assertEqual(audit['previous']['blueprint']['files'][pair.PANEL_MODULE]['data_b64'], M29)
        self.assertIsNone(audit['program_audit_sha256'])
        if pair.VERIFIER in self.origin['blueprint']['files']:
            self.assertIsNone(audit['observer_audit_sha256'])
            self.assertEqual(audit['previous'], self.origin)
        else:
            saved = self.companion_audit.with_name('observer-revision.json')
            self.assertEqual(audit['observer_audit_sha256'], vault.digest(saved.read_bytes()))
        return state

    def job(self, *args, timeout):
        expected = 'vpn-platform-managed-backup' if self.w.layout == 'native' else 'pauk-commerce-backup'
        self.assertEqual(args, ('systemctl', 'start', expected + '.service'))
        self.assertFalse(self.pending.exists())
        # A local recovery job must never begin between the two publications.
        self.committed()
        self.starts += 1
        # A real backup needs the same exclusive source lock, previously held
        # for the transaction. Acquire it again to exercise the handoff.
        fd = vault.backup_lock(self.w.layout, self.w.root)
        try:
            self.archive(self.archive_failure)
            self.evidence = {'state': 'verified', 'id': self.identifier,
                             'created_at': datetime.now(timezone.utc).isoformat()}
        finally:
            os.close(fd)

    def archive(self, failure=None):
        target = self.backup / self.identifier
        target.mkdir(mode=0o700, exist_ok=True)
        w = self.w
        env = w.path(w.paths['environment'])
        with tarfile.open(target / 'configuration.tgz', 'w:gz') as archive:
            for path in sorted(env.rglob('*')):
                if not path.is_file():
                    continue
                if failure == 'missing' and path.name == '.pauk-owner.json':
                    continue
                name = str(path.relative_to(w.root))
                info = archive.gettarinfo(str(path), arcname=name)
                raw = path.read_bytes()
                if path.name == 'vault-pair.json':
                    if failure == 'prior':
                        raw = vault.encoded(self.origin)
                        info.size = len(raw)
                    if failure == 'wrong_bytes':
                        raw = b'x' + raw[1:]
                    if failure == 'duplicate':
                        archive.addfile(info, io.BytesIO(raw))
                if failure == 'permissions' and path.name == 'sender.key':
                    info.mode = 0o644
                archive.addfile(info, io.BytesIO(raw))

    def command(self, action):
        w = self.w
        original_loader, lock = cli.module, cli.safety.lock

        def load(name, path):
            if name == 'vault_prepare_evidence':
                return SimpleNamespace(local_backup=lambda role: self.evidence)
            return original_loader(name, path)

        def anchor(layout):
            self.assertEqual(layout, w.layout)
            self.assertFalse(os.path.lexists(self.pending), 'unconditional startup check during resume')
            if self.offline:
                raise RuntimeError('Test commerce containers still stopped after boot')
            return self.origin['blueprint']['anchor']

        def check(value):
            self.assertEqual(value, self.origin['blueprint']['anchor'])

        with ExitStack() as stack:
            stack.enter_context(patch.object(sys, 'argv', ['vault.py', action, '--layout', w.layout]))
            stack.enter_context(patch.object(cli, 'module', side_effect=load))
            stack.enter_context(patch.object(cli.safety, 'lock', side_effect=lambda path: lock(w.path(path))))
            stack.enter_context(patch.object(cli.pairs, 'Pair', return_value=w))
            stack.enter_context(patch.object(cli.bootstrap, 'Prepare', return_value=self.prepared))
            stack.enter_context(patch.object(cli.health, 'anchor', side_effect=anchor))
            stack.enter_context(patch.object(cli.health, 'worker', return_value=SimpleNamespace(check=check)))
            stack.enter_context(patch.object(cli.health, 'run', side_effect=self.job))
            output = stack.enter_context(redirect_stdout(io.StringIO()))
            cli.main()
            self.assertNotIn('FAKE', output.getvalue())
            return json.loads(output.getvalue())

    def test_prepare_locks_archive_and_retry_via_cli(self):
        for layout in ['native', 'commerce']:
            with self.subTest(layout=layout):
                self.fixture(layout)
                fd = vault.backup_lock(layout, self.w.root)
                try:
                    with self.assertRaises(BlockingIOError):
                        self.command('upgrade')
                finally:
                    os.close(fd)
                self.assertEqual(self.w.check(), self.origin)
                self.assertEqual(self.command('check-upgrade')['status'], 'compatible')
                self.assertFalse(self.pending.parent.exists())
                self.assertEqual(self.starts, 0)
                result = self.command('upgrade')
                self.assertTrue(result['changed'])
                self.assertEqual(result['status'], 'configured')
                self.assertFalse(result['independent_copy_verified'])
                self.assertEqual(result['local_recovery_copy'], self.identifier)
                self.assertEqual(result['recovery_archive_inputs'], 12 if layout == 'native' else 14)
                self.assertEqual(self.command('upgrade'), {**result, 'changed': False})
                self.assertEqual(self.starts, 1)
                self.assertFalse(self.calls)
                self.assertEqual(self.w.source(), self.raw_source)
                for case in ['prior', 'wrong_bytes', 'permissions', 'duplicate', 'missing']:
                    with self.subTest(case=case):
                        self.archive(case)
                        with self.assertRaisesRegex(RuntimeError, 'Inspect the existing local backup'):
                            self.command('upgrade')
                        self.assertFalse(self.pending.exists())
                self.archive()
                self.assertEqual(self.command('upgrade'), {**result, 'changed': False})
                self.assertEqual(self.starts, 1)

    def test_interrupted_commerce_can_finish_files_before_service_start(self):
        for m29, checkpoint in ((False, 'published-vault-recovery.py'),
                                (False, PUBLISHED_COMPANION), (True, PUBLISHED_COMPANION)):
            with self.subTest(m29=m29, checkpoint=checkpoint):
                self.fixture('commerce', m29=m29)

                def interrupt(name):
                    if name == checkpoint:
                        raise InterruptedError

                with self.assertRaises(InterruptedError):
                    revision.Revision(self.w, pair.ROOT, interrupt).run(apply=True)
                self.assertTrue(self.pending.exists())
                if checkpoint == PUBLISHED_COMPANION:
                    self.assertEqual(vault.private(self.pending)['operation'], revision.COMPANION_PURPOSE)
                    self.w.verify_file(pair.PANEL_MODULE, self.final_companion)
                    self.assertEqual(self.w.load()['blueprint']['files'][pair.PANEL_MODULE]['data_b64'], M29)
                self.offline = True
                self.assertEqual(self.command('check-upgrade')['status'], 'incomplete')
                with self.assertRaisesRegex(RuntimeError, 'maintenance marker is clear'):
                    self.command('upgrade')
                self.assertFalse(self.pending.exists())
                self.assertEqual(self.starts, 0)
                receipt = self.committed()
                self.offline = False
                self.assertFalse(self.command('upgrade')['changed'])
                self.assertEqual(self.starts, 1)
                self.assertEqual(self.committed(), receipt)
                self.assertFalse(self.calls)
                self.assertEqual(self.w.source(), self.raw_source)

    def test_foreign_operation_and_absent_persistent_lock(self):
        self.fixture('commerce')
        self.pending.parent.mkdir(mode=0o700)
        raw = vault.encoded({'operation': 'unrelated'})
        vault.atomic(self.pending, raw)
        with self.assertRaises(RuntimeError):
            self.command('upgrade')
        self.assertEqual(self.pending.read_bytes(), raw)
        self.assertEqual(self.w.check(), self.origin)
        lock = self.backup / '.lock'
        lock.unlink()
        with self.assertRaises(FileNotFoundError):
            self.command('upgrade')
        self.assertFalse(lock.exists())
        self.assertFalse(self.calls)
        self.assertEqual(self.starts, 0)


if __name__ == '__main__':
    if not sys.platform.startswith('linux') or os.geteuid() != 0:
        raise SystemExit('Requires an isolated Linux root test environment')
    SCRATCH.mkdir(mode=0o700, exist_ok=True)
    vault.parents(SCRATCH)
    unittest.main(verbosity=2)
