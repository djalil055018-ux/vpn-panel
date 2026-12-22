#!/usr/bin/env python3
"""Offline Linux tests using independent native and commerce fixture roots.

Only the test fixtures are written. No services, network, real credentials or
pre-existing deployment are needed. Both sides use the release vault builder.
"""
from __future__ import annotations

import base64
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

RELEASE = Path(__file__).resolve().parents[1]
SUPPORT = RELEASE / 'distribution/0.12.113/support'
spec = importlib.util.spec_from_file_location('observer_guard_tested', SUPPORT / 'observer_prerequisites.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
native, health, vault = guard.native, guard.health, guard.vault
STAMP = '2026-01-02T03:04:05+00:00'
ENTRY = '/usr/local/share/pauk-panel-vault/observer_recovery.py'


def at(root, path):
    return root / Path(path).relative_to('/')


def put(path, raw, mode=0o600):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    path.write_bytes(raw)
    path.chmod(mode)


def materialize(root, records):
    for name, record in records.items():
        put(at(root, name), base64.b64decode(record['data_b64'], validate=True), record['mode'])


def file_record(raw, mode):
    return {'data_b64': base64.b64encode(raw).decode('ascii'),
            'metadata': {'uid': 0, 'gid': 0, 'mode': mode, 'sha256': vault.digest(raw)}}


def local(root):
    code = native.DEFAULTS['code']
    state = {'schema': 1, 'operation': native.OPERATION, 'revision': 'ab' * 8, 'phase': 'ready',
             'variant': 'public', 'files': {}}
    worker = native.Install(None, SUPPORT)
    for path, raw in worker.payloads('public').items():
        mode = 0o700 if path == code else 0o600
        old = file_record((SUPPORT / 'platform-backup-boundary.py').read_bytes(), mode) if path == code else None
        state['files'][str(path)] = {'old': old, 'new': file_record(raw, mode)}
        put(at(root, path), raw, mode)
    put(at(root, native.DEFAULTS['state']), vault.encoded(state))
    controller = b'fixture controller only'
    put(at(root, '/opt/vpn-platform/bin/control-plane'), controller, 0o700)
    anchor = {'controller_sha256': vault.digest(controller), 'native_backup_revision': state['revision'],
              'database_container_id': 'a' * 64, 'database_image_id': 'sha256:' + 'b' * 64,
              'database': 'test_panel'}
    setup = health.Setup(SimpleNamespace(read_file=Path.read_bytes), None, None, None, SUPPORT, 'native')
    receipt = {'schema': 1, 'purpose': health.PURPOSE, 'nonce': 'c' * 48, 'phase': 'ready',
               'created_at': STAMP, 'ready_at': STAMP, 'blueprint': setup.blueprint(anchor)}
    for key, mode in [('code', 0o700), ('output', 0o755)]:
        path = at(root, setup.paths[key])
        put(path / '.pauk-owner.json', vault.encoded(setup.marker(setup.paths[key], receipt)))
        path.chmod(mode)
    materialize(root, receipt['blueprint']['files'])
    put(at(root, setup.paths['state']), vault.encoded(receipt))
    return anchor


def peer(layout, anchor, code):
    return {'schema': 1, 'purpose': 'pauk-vault-peer-v1', 'layout': layout, 'nonce': code * 48,
            'source_anchor_sha256': vault.digest(vault.encoded(anchor)),
            'host': '192.0.2.' + ('1' if layout == 'native' else '2'), 'ssh_port': 22,
            'host_key': {'public_key': 'ssh-ed25519 TEST-host-' + code},
            'sender_key': {'public_key': 'ssh-ed25519 TEST-sender-' + code},
            'recipient': {'fingerprint': code.upper() * 40, 'public_key': 'TEST-recipient-' + code}}


def bundle(payload):
    return vault.encoded({'payload': payload, 'signature_b64': 'VEVTVA=='})


def make_pair(root, anchor, own, remote):
    layout = own['layout']
    worker = vault.Pair(layout, root=root)
    for name in vault.source_paths(layout):
        path = worker.path(name)
        if not path.exists():
            put(path, b'fixture source')
    put(worker.path(worker.paths['prepared'] / 'peer.json'), bundle(own))
    trusted = {'schema': 1, 'purpose': 'pauk-vault-trusted-peer-v1', 'payload': remote,
               'bundle_sha256': vault.digest(bundle(remote)), 'allow_from': remote['host'] + '/32'}
    blueprint = worker.blueprint(own, trusted, anchor, RELEASE)
    state = {'schema': 1, 'purpose': vault.PURPOSE, 'nonce': 'd' * 48, 'phase': 'ready',
             'created_at': STAMP, 'ready_at': STAMP, 'blueprint': blueprint}
    for path, (mode, user, group) in blueprint['directories'].items():
        if (user, group) == ('root', 'root'):
            target = worker.path(path)
            put(target / '.pauk-owner.json', vault.encoded(worker.marker(path, state)))
            target.chmod(mode)
    materialize(root, blueprint['files'])
    put(worker.path(worker.paths['journal']), vault.encoded(state))
    return worker


def tree(root):
    records = {}
    for path in root.rglob('*'):
        info = path.lstat()
        records[path] = (info.st_ino, info.st_ctime_ns, info.st_mode, info.st_uid, info.st_gid,
                         vault.digest(path.read_bytes()) if stat.S_ISREG(info.st_mode) else None)
    return records


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux root')
class ObserverPrerequisites(unittest.TestCase):
    def setUp(self):
        parent = Path('/var/lib/pauk-observer-tests')
        parent.mkdir(mode=0o755, exist_ok=True)
        vault.parents(parent)
        temp = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.panel, self.bot = self.base / 'panel', self.base / 'bot'
        self.anchor = local(self.panel)
        self.journal = at(self.panel, native.DEFAULTS['state'])
        self.checkup = at(self.panel, health.defaults('native')['state'])
        block = mock.patch.object(subprocess, 'run', side_effect=AssertionError('unexpected service command'))
        block.start()
        self.addCleanup(block.stop)

    def paired(self, bot=None, code='b'):
        shop = {'merchant_nonce': 'b' * 48, 'runtime_plan_sha256': 'c' * 64}
        own = peer('native', self.anchor, 'a')
        other = peer('commerce', shop, code)
        if bot is None:
            self.panel_pair = make_pair(self.panel, self.anchor, own, other)
            bot = self.bot
        return make_pair(bot, shop, other, own)

    def test_native_ready_and_resume_with_own_marker_do_not_write(self):
        initial = guard.check(self.panel)
        self.assertIsNone(initial['vault_sha256'])
        self.assertIsNone(initial['receiver_sha256'])
        put(at(self.panel, native.DEFAULTS['pending']), b'caller-owned pending operation')
        before = tree(self.base)
        self.assertEqual(guard.check(self.panel), initial)
        self.assertEqual(before, tree(self.base))
        with self.assertRaises(guard.PrerequisiteError):
            guard.check(self.panel, 'c' * 64)

    def test_exact_native_revision_preserves_initial_anchor(self):
        original = guard.check(self.panel)
        worker = guard._Native(self.panel)
        base = worker.load()
        del base['files'][str(native.DEFAULTS['code'].with_name(native.OBSERVER))]
        code = str(native.DEFAULTS['code'])
        base['files'][code]['new'] = file_record(b'previous test release', 0o700)
        prior = tuple(base['files'][str(native.DEFAULTS['code'].with_name(name))]['new']['metadata']['sha256']
                      for name in ('platform-backup.py', 'native_postgres_backup.py', 'postgres_reference.py'))
        put(self.journal, vault.encoded(base))
        with mock.patch.object(native, 'PUBLIC_PREDECESSORS', native.PUBLIC_PREDECESSORS | {prior}):
            with self.assertRaisesRegex(guard.PrerequisiteError, 'four-file'):
                guard.check(self.panel)
            plan = worker.revision_plan(base, 'e' * 16, 'ready')
            put(worker.revision_path, vault.encoded(plan))
            after = guard.check(self.panel)
            self.assertEqual(after['native_sha256'], vault.digest(self.journal.read_bytes()))
            self.assertEqual(after['health_sha256'], original['health_sha256'])
            plan['base_sha256'] = 'f' * 64
            put(worker.revision_path, vault.encoded(plan))
            with self.assertRaises(guard.PrerequisiteError):
                guard.check(self.panel)

    def test_changed_private_helper_or_missing_recovery_cannot_pass(self):
        path = at(self.panel, native.DEFAULTS['code'].with_name(native.OBSERVER))
        for mode in ('modified', 'public', 'missing', 'symlink'):
            with self.subTest(mode=mode):
                path.unlink(missing_ok=True)
                if mode == 'modified':
                    put(path, b'unknown')
                elif mode == 'public':
                    put(path, (SUPPORT / native.OBSERVER).read_bytes(), 0o644)
                elif mode == 'symlink':
                    path.symlink_to(SUPPORT / native.OBSERVER)
                with self.assertRaises(guard.PrerequisiteError):
                    guard.check(self.panel)

    def test_unfinished_and_companion_receipts_are_rejected(self):
        for path, key, value in [(self.checkup, 'phase', 'starting'), (self.journal, 'phase', 'committing'),
                                 (self.journal, 'variant', 'companions')]:
            with self.subTest(key=key, value=value):
                original = path.read_bytes()
                data = vault.private(path)
                data[key] = value
                put(path, vault.encoded(data))
                with self.assertRaises(guard.PrerequisiteError):
                    guard.check(self.panel)
                put(path, original)

    def test_monitoring_uses_original_controller_and_backup(self):
        data = vault.private(self.checkup)
        data['blueprint']['anchor']['native_backup_revision'] = 'cd' * 8
        put(self.checkup, vault.encoded(data))
        with self.assertRaises(guard.PrerequisiteError):
            guard.check(self.panel)
        data['blueprint']['anchor']['native_backup_revision'] = self.anchor['native_backup_revision']
        put(self.checkup, vault.encoded(data))
        put(at(self.panel, '/opt/vpn-platform/bin/control-plane'), b'changed')
        with self.assertRaises(guard.PrerequisiteError):
            guard.check(self.panel)

    def test_monitoring_requires_managed_files_and_ownership(self):
        paths = health.defaults('native')
        for path in [paths['code'] / 'health.py', paths['config'], paths['output'] / '.pauk-owner.json']:
            target = at(self.panel, path)
            previous, mode = target.read_bytes(), stat.S_IMODE(target.stat().st_mode)
            put(target, b'changed fixture input', mode)
            with self.assertRaises(guard.PrerequisiteError):
                guard.check(self.panel)
            put(target, previous, mode)

    def test_unowned_vault_must_not_look_unpaired(self):
        put(at(self.panel, '/etc/pauk-panel-vault/sender.json'), b'unowned')
        with self.assertRaisesRegex(guard.PrerequisiteError, 'pairing receipt'):
            guard.check(self.panel)
        self.bot.mkdir(mode=0o700)
        with self.assertRaises(guard.PrerequisiteError):
            guard.receiver_proof(self.bot)

    def test_both_verifiers_and_receiver_proof_required_and_immutable(self):
        local_only = guard.check(self.panel)
        self.paired()
        before = tree(self.base)
        proof = guard.receiver_proof(self.bot)
        self.assertRegex(proof, r'^[0-9a-f]{64}$')
        for invalid in [None, '0' * 64]:
            with self.assertRaisesRegex(guard.PrerequisiteError, 'receiver SHA256'):
                guard.check(self.panel, invalid)
        result = guard.check(self.panel, proof)
        self.assertEqual(set(result), {'native_sha256', 'health_sha256', 'receiver_sha256', 'vault_sha256'})
        self.assertEqual(result['receiver_sha256'], proof)
        self.assertRegex(result['vault_sha256'], r'^[0-9a-f]{64}$')
        for key in ('native_sha256', 'health_sha256'):
            self.assertEqual(result[key], local_only[key])
        self.assertEqual(tree(self.base), before)

    def test_receiver_from_another_pair_cannot_confirm_this_panel(self):
        self.paired()
        different = self.base / 'second-commerce'
        self.paired(different, 'c')
        with self.assertRaisesRegex(guard.PrerequisiteError, 'receiver SHA256'):
            guard.check(self.panel, guard.receiver_proof(different))

    def test_old_or_missing_verifier_requires_upgrade(self):
        bot = self.paired()
        journal = bot.path(bot.paths['journal'])
        state = bot.load()
        del state['blueprint']['files'][ENTRY]
        put(journal, vault.encoded(state))
        bot.path(ENTRY).unlink()
        with self.assertRaises(guard.PrerequisiteError):
            guard.receiver_proof(self.bot)
        # Simulate the legacy ownership reader accepting a valid 34-file pair.
        with mock.patch.object(vault, 'supported_files', return_value=True):
            with self.assertRaisesRegex(guard.PrerequisiteError, 'older vault'):
                guard.receiver_proof(self.bot)

    def test_matching_local_receipt_is_insufficient_if_files_changed(self):
        bot = self.paired()
        proof = guard.receiver_proof(self.bot)
        bot.path(ENTRY).unlink()
        with self.assertRaises(guard.PrerequisiteError):
            guard.receiver_proof(self.bot)
        self.panel_pair.path(ENTRY).chmod(0o600)
        with self.assertRaises(guard.PrerequisiteError):
            guard.check(self.panel, proof)

    def test_rewritten_receipt_cannot_authorize_unknown_receiver_code(self):
        bot = self.paired()
        journal = bot.path(bot.paths['journal'])
        state = bot.load()
        record = state['blueprint']['files'][ENTRY]
        record['data_b64'] = base64.b64encode(b'other implementation').decode()
        put(bot.path(ENTRY), b'other implementation', record['mode'])
        put(journal, vault.encoded(state))
        with self.assertRaisesRegex(guard.PrerequisiteError, 'explicit update'):
            guard.receiver_proof(self.bot)


if __name__ == '__main__':
    unittest.main()
