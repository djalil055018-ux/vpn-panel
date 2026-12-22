#!/usr/bin/env python3
"""Owned file publication/recovery and real hard exits with a fake OS adapter.

Account, systemd and GPG commands are simulated in this filesystem suite. It is
not the separate real two-host SSH/encryption/restore integration proof.

Use --historical-dir with the earlier native_companions.py and vault_pair.py
to also recover both layouts from the previous 34-file installation.
"""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import sys
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT / 'distribution/0.12.113/support'
HISTORICAL = None
PANEL_MODULE = '/usr/local/share/pauk-panel-vault/native_companions.py'
VERIFIER = '/usr/local/share/pauk-panel-vault/observer_recovery.py'
spec = importlib.util.spec_from_file_location('portable_vault_pair_tested', SUPPORT / 'vault_pair.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class System:
    def __init__(self, root):
        self.root = root
        self.journal = root.parent / 'fake-os.json'
        if not self.journal.exists():
            m.atomic(self.journal, m.encoded({'accounts': {}, 'keys': {}, 'mutations': 0, 'units': {}, 'busy': False}))

    def load(self):
        return m.private(self.journal)

    def save(self, value):
        m.atomic(self.journal, m.encoded(value), replace=True)

    def account(self, name):
        return SimpleNamespace(**self.load()['accounts'][name])

    def execute(self, args, *, stdin=None, user=None, **kwargs):
        state = self.load()
        if args[0] == 'docker':
            return (('d' * 64 + ' sha256:' + 'e' * 64 + '\n') if args[-1] == 'vpn-platform-postgres'
                    else args[-1] + '\n').encode()
        if args[:2] == ['systemctl', 'show']:
            if '--value' in args:
                return b'123\n' if state['busy'] else b'0\n'
            name = args[2]
            exists = (self.root / 'etc/systemd/system' / name).exists()
            return (('LoadState=loaded\nFragmentPath=/etc/systemd/system/' + name + '\nDropInPaths=\n')
                    if exists else 'LoadState=not-found\nFragmentPath=\nDropInPaths=\n').encode()
        if args[0] == 'systemd-sysusers':
            for line in Path(args[1]).read_text().splitlines():
                if not line.startswith('u '):
                    continue
                row = shlex.split(line)
                if row[1] not in state['accounts']:
                    number = 30001 + len(state['accounts'])
                    state['accounts'][row[1]] = {'pw_name': row[1], 'pw_uid': number, 'pw_gid': number,
                                                 'pw_dir': row[4], 'pw_shell': row[5]}
            state['mutations'] += 1
        elif args[0] == 'systemctl':
            if args[1] == 'enable':
                state['units'][args[-1]] = True
            state['mutations'] += 1
        elif args[0] == 'gpgconf':
            return b''
        elif args[0] == 'gpg':
            home = args[args.index('--homedir') + 1]
            if '--import' in args:
                assert stdin and b'FAKE' in stdin
                state['keys'][home] = 'B' * 40 if home.endswith('public-keys') else 'A' * 40
                state['mutations'] += 1
            else:
                fingerprint = state['keys'].get(home)
                return ('fpr:::::::::' + fingerprint + ':\n').encode() if fingerprint else b''
        elif args[:3] == ['/usr/bin/python3', '-I', '-c']:
            return b'present\n' if args[-2] in state['keys'] else b'missing\n'
        else:
            raise AssertionError('Unexpected OS operation: ' + repr(args))
        self.save(state)
        return b''


def fixture(base, layout):
    fs = base / 'fs'
    fs.mkdir(mode=0o700, parents=True, exist_ok=True)
    for directory in ['etc/systemd/system', 'etc/sysusers.d', 'usr/local/share', 'var/backups', 'var/lib']:
        (fs / directory).mkdir(mode=0o700, parents=True, exist_ok=True)
    worker = m.Pair(layout, root=fs)
    for name in m.source_paths(layout):
        path = worker.path(name)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.exists():
            raw = b'FAKE source fixture\n'
            if name == '/etc/pauk-commerce/runtime.json':
                raw = m.encoded({'services': {'bot': 'a' * 64, 'postgres': 'b' * 64, 'redis': 'c' * 64}})
            m.atomic(path, raw)
    system = System(fs)
    worker.execute, worker.account = system.execute, system.account
    own = {'layout': layout, 'recipient': {'fingerprint': 'A' * 40}}
    other = 'commerce' if layout == 'native' else 'native'
    trusted = {'schema': 1, 'purpose': 'pauk-vault-trusted-peer-v1', 'bundle_sha256': 'f' * 64,
               'allow_from': '192.0.2.2/32', 'payload': {'layout': other, 'host': '192.0.2.2', 'ssh_port': 2222,
               'host_key': {'public_key': 'ssh-ed25519 FAKE-host'},
               'sender_key': {'public_key': 'ssh-ed25519 FAKE-sender'},
               'recipient': {'fingerprint': 'B' * 40, 'public_key': 'FAKE-public\n'}}}
    anchor = {'database_container_id': 'd' * 64, 'database_image_id': 'sha256:' + 'e' * 64} if layout == 'native' else {'source': 'synthetic-commerce'}
    blueprint = worker.blueprint(own, trusted, anchor, ROOT)
    return worker, system, blueprint


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux Root')
class PairTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.base = Path('/var/lib/pauk-vault-pair-tests') / secrets.token_hex(12)
        self.base.mkdir(mode=0o700, parents=True)

    def tearDown(self):
        m.checkpoint = lambda _: None
        assert self.base.resolve().parent == Path('/var/lib/pauk-vault-pair-tests')
        shutil.rmtree(self.base)

    def test_both_layouts_repeat_preserves_keys_files_and_deliberately_paused_schedules(self):
        for layout in ['native', 'commerce']:
            worker, system, blueprint = fixture(self.base / layout, layout)
            value = worker.install(blueprint)
            self.assertFalse(value['already_configured'])
            state = worker.load()
            before = worker.source()
            nonce = state['nonce']
            saved = system.load()
            saved['units'] = {name: False for name in saved['units']}
            system.save(saved)
            self.assertTrue(worker.install(blueprint)['already_configured'])
            self.assertEqual(system.load(), saved)
            self.assertEqual(worker.source(), before)
            self.assertEqual(worker.load()['nonce'], nonce)
            self.assertFalse(worker.recover()['recovered'])
            self.assertEqual(system.load(), saved)

    def test_all_installed_bytes_exist_in_archived_receipt_and_no_external_private_key_is_required(self):
        worker, system, blueprint = fixture(self.base, 'native')
        worker.install(blueprint)
        for name, record in worker.load()['blueprint']['files'].items():
            self.assertEqual(base64.b64decode(record['data_b64']), worker.path(name).read_bytes())
        self.assertEqual(set(blueprint['files']), m.allowed_files('native'))
        # The original private key exports are under /etc/vpn-platform and
        # bound by hashes; no operational GPG directory is mistaken for a backup.
        self.assertIn('/etc/vpn-platform/vault-bootstrap/keys/recovery-secret.asc', blueprint['source_files'])

    def test_portable_verifier_requires_ownership_and_recovers_only_from_complete_receipt(self):
        for layout in ['native', 'commerce']:
            with self.subTest(layout=layout):
                worker, system, blueprint = fixture(self.base / layout, layout)
                self.assertEqual(len(blueprint['files']), 35)
                worker.install(blueprint)
                path = worker.path(VERIFIER)
                expected = (SUPPORT.parent / 'backup/vault-panel/observer_recovery.py').read_bytes()
                self.assertEqual(path.read_bytes(), expected)
                journal = worker.path(worker.paths['journal'])
                original = journal.read_bytes()
                truncated = worker.check()
                del truncated['blueprint']['files'][VERIFIER]
                damaged = m.encoded(truncated)
                m.atomic(journal, damaged, replace=True)
                saved = system.load()
                path.unlink()
                for action in (worker.check, worker.recover):
                    with self.assertRaises(ValueError):
                        action()
                    self.assertFalse(path.exists())
                    self.assertEqual(journal.read_bytes(), damaged)
                    self.assertEqual(system.load(), saved)
                m.atomic(journal, original, replace=True)
                self.assertTrue(worker.recover()['recovered'])
                self.assertEqual(path.read_bytes(), expected)
                self.assertEqual(journal.read_bytes(), original)
                self.assertFalse(worker.recover()['recovered'])

    def test_pair_keeps_earlier_installation_scope(self):
        # A non-ready or unrecognised 34-file record must never pass as an
        # installed predecessor, including without external fixture files.
        for layout in ['native', 'commerce']:
            with self.subTest(layout=layout):
                worker, system, current = fixture(self.base / layout, layout)
                previous = json.loads(json.dumps(current))
                files = previous['files']
                del files[VERIFIER]
                self.assertEqual(len(files), 34)
                self.assertFalse(m.supported_files(layout, files, 'ready'))
                self.assertFalse(m.supported_files(layout, files, 'prepared'))
                if HISTORICAL is None:
                    continue
                # The two changed programs are opaque receipt bytes. Do not
                # execute historical code supplied by the test operator.
                recovery = str(worker.paths['recover'])
                for name, filename in [(PANEL_MODULE, 'native_companions.py'), (recovery, 'vault_pair.py')]:
                    raw = m.read(HISTORICAL / filename, 1 << 20)[0]
                    files[name]['data_b64'] = base64.b64encode(raw).decode('ascii')
                self.assertTrue(m.supported_files(layout, files, 'ready'))
                self.assertFalse(m.supported_files(layout, files, 'prepared'))
                for name in (PANEL_MODULE, recovery):
                    mixed = {**files, name: current['files'][name]}
                    self.assertFalse(m.supported_files(layout, mixed, 'ready'))
                self.assertFalse(worker.install(previous)['already_configured'])
                state = worker.check()
                self.assertEqual(state['blueprint'], previous)
                self.assertEqual(state['phase'], 'ready')
                journal = worker.path(worker.paths['journal'])
                original, before, saved = journal.read_bytes(), worker.source(), system.load()
                self.assertTrue(worker.install(previous)['already_configured'])
                with self.assertRaises(RuntimeError):
                    worker.install(current)
                self.assertEqual(system.load(), saved)
                self.assertEqual(journal.read_bytes(), original)
                for name in (PANEL_MODULE, recovery):
                    worker.path(name).unlink()
                self.assertTrue(worker.recover()['recovered'])
                self.assertEqual(worker.check(), state)
                self.assertFalse(worker.recover()['recovered'])
                self.assertEqual(journal.read_bytes(), original)
                self.assertEqual(worker.source(), before)
                self.assertEqual(system.load()['keys'], saved['keys'])
                self.assertFalse(worker.path(VERIFIER).exists())
                for name, record in files.items():
                    self.assertEqual(worker.path(name).read_bytes(), base64.b64decode(record['data_b64']))

    def test_minimal_ubuntu_without_optional_sysusers_directory_is_supported(self):
        for layout in ['native','commerce']:
            worker,system,blueprint=fixture(self.base/layout,layout)
            path=worker.path('/etc/sysusers.d');path.rmdir()
            worker.install(blueprint)
            self.assertEqual(path.stat().st_uid,0)
            self.assertEqual(path.stat().st_mode&0o777,0o755)
            self.assertEqual(worker.check()['phase'],'ready')

    def test_only_explicit_unpublished_prepared_recovery_refresh_keeps_audit_and_nonce(self):
        worker,system,blueprint=fixture(self.base,'native')
        state=worker.state(blueprint);nonce=state['nonce']
        changed=json.loads(json.dumps(blueprint));name=str(worker.paths['recover'])
        raw=base64.b64decode(changed['files'][name]['data_b64'])+b'\n# audited prepared recovery correction\n'
        changed['files'][name]['data_b64']=base64.b64encode(raw).decode()
        with self.assertRaises(RuntimeError):worker.install(changed)
        self.assertEqual(worker.load()['blueprint'],blueprint)
        worker.install(changed,refresh_unfinished=True)
        self.assertEqual(worker.load()['nonce'],nonce)
        audits=list(worker.path(worker.paths['environment']).glob('vault-pair-before-refresh-*.json'))
        self.assertEqual(len(audits),1)
        self.assertEqual(m.private(audits[0])['blueprint'],blueprint)
        other=json.loads(json.dumps(changed));other['anchor']['foreign']='preserve'
        with self.assertRaises(RuntimeError):worker.install(other,refresh_unfinished=True)
        self.assertEqual(worker.load()['blueprint'],changed)

    def test_missing_owned_files_and_operational_keys_recover_without_rotating_prepared_keys(self):
        for layout in ['native', 'commerce']:
            worker, system, blueprint = fixture(self.base / layout, layout)
            worker.install(blueprint)
            before, journal = worker.source(), worker.path(worker.paths['journal']).read_bytes()
            for name in blueprint['files']:
                if name.startswith('/etc/systemd/system/') or name.endswith('/send.py'):
                    worker.path(name).unlink()
            saved = system.load()
            saved['keys'] = {}
            system.save(saved)
            self.assertTrue(worker.recover()['recovered'])
            self.assertEqual(worker.source(), before)
            self.assertEqual(worker.path(worker.paths['journal']).read_bytes(), journal)
            self.assertEqual(worker.check()['phase'], 'ready')
            self.assertFalse(worker.recover()['recovered'])

    def test_unknown_edit_unowned_directory_account_override_and_source_changes_preserved(self):
        cases = ['directory', 'account', 'override', 'source', 'file']
        for case in cases:
            worker, system, blueprint = fixture(self.base / case, 'native')
            if case == 'directory':
                path = worker.path('/etc/pauk-panel-vault')
                path.mkdir()
            elif case == 'account':
                state = system.load()
                state['accounts']['pauk-vault-check'] = {'pw_name': 'pauk-vault-check', 'pw_uid': 33333,
                                                         'pw_gid': 33333, 'pw_dir': '/home/owner', 'pw_shell': '/bin/sh'}
                system.save(state)
            elif case == 'override':
                worker.path('/etc/systemd/system/pauk-panel-vault-sync.service.d').mkdir()
            elif case == 'source':
                path = worker.path('/etc/vpn-platform/vault-setup.json')
                path.write_bytes(b'owner modified preparation')
            else:
                worker.install(blueprint)
                path = worker.path('/etc/pauk-panel-vault/sender.json')
                path.write_bytes(b'owner modified setting')
            with self.subTest(case=case), self.assertRaises((RuntimeError, ValueError)):
                worker.install(blueprint)
            if case != 'file':
                self.assertFalse(worker.path(worker.paths['journal']).exists())
            else:
                self.assertEqual(path.read_bytes(), b'owner modified setting')

    def test_shared_or_root_accounts_and_running_restore_job_are_refused(self):
        worker, system, blueprint = fixture(self.base, 'commerce')
        worker.install(blueprint)
        saved = system.load()
        name = 'pauk-vault-check'
        original = dict(saved['accounts'][name])
        for uid in [0, saved['accounts']['pauk-vault-unseal']['pw_uid']]:
            changed = system.load()
            changed['accounts'][name]['pw_uid'] = uid
            system.save(changed)
            with self.assertRaises(RuntimeError):
                worker.check()
        changed = system.load()
        changed['accounts'][name] = original
        changed['busy'] = True
        system.save(changed)
        worker.path('/etc/systemd/system/pauk-bot-vault-sync.timer').unlink()
        with self.assertRaises(RuntimeError):
            worker.recover()
        self.assertFalse(worker.path('/etc/systemd/system/pauk-bot-vault-sync.timer').exists())

    def test_closed_recovery_receipt_refuses_arbitrary_write_or_user_paths(self):
        worker, system, blueprint = fixture(self.base, 'native')
        worker.install(blueprint)
        original = worker.path(worker.paths['journal']).read_bytes()
        for scope in ['files', 'directories', 'accounts']:
            state = m.private(worker.path(worker.paths['journal']))
            state['blueprint'][scope]['/root/foreign-target'] = next(iter(state['blueprint'][scope].values()))
            m.atomic(worker.path(worker.paths['journal']), m.encoded(state), replace=True)
            with self.assertRaises(ValueError):
                worker.recover()
            self.assertFalse(worker.path('/root/foreign-target').exists())
            m.atomic(worker.path(worker.paths['journal']), original, replace=True)

    def test_actual_process_hard_exit_resumes_every_observed_publication_boundary(self):
        total = 0
        for layout in ['native', 'commerce']:
            worker, system, blueprint = fixture(self.base / (layout + '-trace'), layout)
            trace = []
            m.checkpoint = trace.append
            worker.install(blueprint)
            m.checkpoint = lambda _: None
            for index, boundary in enumerate(dict.fromkeys(trace)):
                target = self.base / (layout + '-exit-' + str(index))
                child, fake, request = fixture(target, layout)
                config = target / 'fault.json'
                m.atomic(config, m.encoded({'layout': layout, 'boundary': boundary}))
                result = subprocess.run(['python3', str(Path(__file__)), '--fault', str(config)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
                self.assertEqual(result.returncode, 91, 'Expected hard exit at ' + boundary)
                nonce = child.load()['nonce']
                self.assertEqual(child.install(request)['status'], 'configured')
                self.assertEqual(child.check()['nonce'], nonce)
                self.assertTrue(fake.load()['accounts'])
                total += 1
        print('Validated actual pair hard exits: ' + str(total), flush=True)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--fault':
        path = Path(sys.argv[2])
        value = m.private(path)
        worker, fake, request = fixture(path.parent, value['layout'])
        def fail(boundary):
            if boundary == value['boundary']:
                os._exit(91)
        m.checkpoint = fail
        worker.install(request)
        raise SystemExit('Expected hard exit was not reached')
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--historical-dir', type=Path)
    args, remaining = parser.parse_known_args()
    if args.historical_dir is not None:
        HISTORICAL = args.historical_dir.resolve(strict=True)
    unittest.main(argv=[__file__, *remaining], verbosity=2)
