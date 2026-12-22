#!/usr/bin/env python3
"""Verify an offline two-host upgrade and the change of receiver proof.

The old Python files are pinned fixture bytes. Only current release code runs.
"""
import base64
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


if not sys.platform.startswith('linux') or os.geteuid() != 0:
    raise SystemExit('Requires an isolated Linux root test environment')


def fixture_module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pair = fixture_module('test-vault-pair')
observer = fixture_module('test-observer-prerequisites')
guard, vault = observer.guard, pair.m
sys.path.insert(0, str(pair.SUPPORT))
fixtures = fixture_module('vault_revision_fixtures')
HISTORY = fixtures.fixtures()
from vault_revision import Revision


class System(pair.System):
    """Keep simulated database and keyring identities consistent across peers."""

    def execute(self, args, **kwargs):
        if args[0] == 'docker' and args[-1] == 'vpn-platform-postgres':
            return (self.anchor['database_container_id'] + ' ' + self.anchor['database_image_id'] + '\n').encode()
        if args[:2] == ['systemctl', 'show'] and '--value' in args:
            return {'MainPID': b'0\n', 'ActiveState': b'inactive\n'}[args[args.index('-p') + 1]]
        if args[0] == 'gpg' and '--import' in args:
            home = args[args.index('--homedir') + 1]
            state = self.load()
            peer = self.remote if home.endswith('public-keys') else self.own
            state['keys'][home] = peer['recipient']['fingerprint']
            self.save(state)
            return b''
        return super().execute(args, **kwargs)


def archived(name):
    return base64.b64encode(HISTORY[name]).decode('ascii')


def previous(worker, anchor, own, remote, recovery, companion):
    system = System(worker.root)
    system.anchor, system.own, system.remote = anchor, own, remote
    worker.execute, worker.account = system.execute, system.account
    directory = ('/var/lib/vpn-platform/web-write-boundary' if worker.layout == 'native'
                 else '/var/lib/pauk-commerce-maintenance')
    worker.path(directory).mkdir(mode=0o700, parents=True, exist_ok=True)
    observer.put(worker.path(worker.paths['prepared'] / 'peer.json'), observer.bundle(own))
    trusted = {'schema': 1, 'purpose': 'pauk-vault-trusted-peer-v1', 'payload': remote,
               'bundle_sha256': vault.digest(observer.bundle(remote)), 'allow_from': remote['host'] + '/32'}
    plan = worker.blueprint(own, trusted, anchor, pair.ROOT)
    files = plan['files']
    if recovery is not None:
        del files[pair.VERIFIER]
        files[str(worker.paths['recover'])]['data_b64'] = recovery
    files[pair.PANEL_MODULE]['data_b64'] = companion
    worker.install(plan)


class RevisionProof(unittest.TestCase):
    @mock.patch('subprocess.run', side_effect=AssertionError('unexpected service command'))
    def test_old_verifier_proof_cannot_authorize_the_updated_pair(self, _blocked):
        self.addCleanup(os.umask, os.umask(0o077))
        scratch = Path('/var/lib/pauk-observer-tests')
        scratch.mkdir(mode=0o700, exist_ok=True)
        vault.parents(scratch)
        prior = base64.b64encode(fixtures.historical()).decode('ascii')
        with tempfile.TemporaryDirectory(dir=scratch) as root:
            bot = pair.fixture(Path(root) / 'bot', 'commerce')[0]
            panel = pair.fixture(Path(root) / 'panel', 'native')[0]
            anchor = observer.local(panel.root)
            shop = {'merchant_nonce': 'b' * 48, 'runtime_plan_sha256': 'c' * 64}
            own, other = observer.peer('native', anchor, 'a'), observer.peer('commerce', shop, 'b')
            previous(bot, shop, other, own, None, prior)
            previous(panel, anchor, own, other, None, prior)

            # Simulate the prior release's exact expected files while retaining
            # the real proof builder, disk checks and independent peer bundles.
            build = guard.vault.Pair.blueprint

            def historical_blueprint(worker, *args, **kwargs):
                plan = build(worker, *args, **kwargs)
                plan['files'][pair.PANEL_MODULE]['data_b64'] = prior
                return plan

            with mock.patch.object(guard.vault.Pair, 'blueprint', historical_blueprint):
                stale = guard.receiver_proof(bot.root)
                original = guard.check(panel.root, stale)
                self.assertEqual(original['receiver_sha256'], stale)
            with self.assertRaisesRegex(guard.PrerequisiteError, 'program or source'):
                guard.receiver_proof(bot.root)
            self.assertTrue(Revision(bot, pair.ROOT).run(apply=True)['changed'])
            current = guard.receiver_proof(bot.root)
            self.assertNotEqual(stale, current)
            with self.assertRaisesRegex(guard.PrerequisiteError, 'program or source'):
                guard.check(panel.root, current)
            self.assertTrue(Revision(panel, pair.ROOT).run(apply=True)['changed'])
            before = observer.tree(Path(root))
            with self.assertRaisesRegex(guard.PrerequisiteError, 'receiver SHA256'):
                guard.check(panel.root, stale)
            updated = guard.check(panel.root, current)
            self.assertEqual(updated['receiver_sha256'], current)
            for name in ('native_sha256', 'health_sha256'):
                self.assertEqual(updated[name], original[name])
            self.assertNotEqual(updated['vault_sha256'], original['vault_sha256'])
            for worker in (bot, panel):
                self.assertFalse(Revision(worker, pair.ROOT).run(apply=True)['changed'])
            self.assertEqual(guard.receiver_proof(bot.root), current)
            self.assertEqual(guard.check(panel.root, current), updated)
            self.assertEqual(observer.tree(Path(root)), before)

    @mock.patch('subprocess.run', side_effect=AssertionError('unexpected service command'))
    def test_commerce_then_native_preserves_matching_proof_on_repeat(self, _blocked):
        self.addCleanup(os.umask, os.umask(0o077))
        scratch = Path('/var/lib/pauk-observer-tests')
        scratch.mkdir(mode=0o700, exist_ok=True)
        vault.parents(scratch)
        e906 = archived('vault-e906.py')
        cold = archived('vault-646b.py')
        module = archived('native_companions.py')
        for first, second in [(e906, cold), (cold, e906)]:
            with self.subTest(commerce='e906' if first == e906 else '646b'), tempfile.TemporaryDirectory(dir=scratch) as root:
                bot = pair.fixture(Path(root) / 'bot', 'commerce')[0]
                panel = pair.fixture(Path(root) / 'panel', 'native')[0]
                anchor = observer.local(panel.root)
                shop = {'merchant_nonce': 'b' * 48, 'runtime_plan_sha256': 'c' * 64}
                own, other = observer.peer('native', anchor, 'a'), observer.peer('commerce', shop, 'b')
                previous(bot, shop, other, own, first, module)
                previous(panel, anchor, own, other, second, module)
                for worker in (bot, panel):
                    self.assertEqual(len(worker.check()['blueprint']['files']), 34)
                with self.assertRaisesRegex(guard.PrerequisiteError, 'older vault'):
                    guard.receiver_proof(bot.root)

                self.assertTrue(Revision(bot, pair.ROOT).run(apply=True)['changed'])
                proof = guard.receiver_proof(bot.root)
                self.assertRegex(proof, r'^[0-9a-f]{64}$')
                self.assertEqual(len(bot.check()['blueprint']['files']), 35)
                with self.assertRaisesRegex(guard.PrerequisiteError, 'older vault'):
                    guard.check(panel.root, proof)
                self.assertTrue(Revision(panel, pair.ROOT).run(apply=True)['changed'])
                self.assertEqual(len(panel.check()['blueprint']['files']), 35)
                expected = guard.check(panel.root, proof)
                self.assertEqual(expected['receiver_sha256'], proof)
                with self.assertRaisesRegex(guard.PrerequisiteError, 'receiver SHA256'):
                    guard.check(panel.root, '0' * 64)
                for worker, source in [(bot, shop), (panel, anchor)]:
                    # Original 34-file fixtures already have current sealers.
                    # The verifier update follows the observer with no program audit.
                    tx = Revision(worker, pair.ROOT)
                    audit = vault.private(tx.companion_audit)
                    self.assertFalse(tx.program_audit.exists())
                    self.assertIsNone(audit['program_audit_sha256'])
                    self.assertEqual(audit['observer_audit_sha256'], vault.digest(tx.audit.read_bytes()))
                    files = audit['previous']['blueprint']['files']
                    self.assertEqual(base64.b64decode(files[pair.PANEL_MODULE]['data_b64'], validate=True),
                                     fixtures.historical())
                    digest = vault.digest(worker.path(worker.paths['journal']).read_bytes())
                    self.assertEqual(guard._pair(worker, source), (digest, proof))
                    self.assertFalse(tx.run(apply=True)['changed'])
                    self.assertEqual(guard._pair(worker, source), (digest, proof))
                self.assertEqual(guard.receiver_proof(bot.root), proof)
                self.assertEqual(guard.check(panel.root, proof), expected)


if __name__ == '__main__':
    unittest.main(verbosity=2)
