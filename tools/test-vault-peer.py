#!/usr/bin/env python3
"""Real disposable peer signatures and adversarial closed-bundle validation."""
import base64
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT / 'distribution/0.12.113/support'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


b = module('peer_crypto_bootstrap', SUPPORT / 'vault_bootstrap.py')
m = module('peer_closed_validation', SUPPORT / 'vault_peer.py')
safety = module('peer_crypto_safety', ROOT / 'tools/0113-update.py')
runtime = module('peer_crypto_runtime', SUPPORT / 'commerce_runtime.py')
dirs = module('peer_crypto_directories', SUPPORT / 'commerce_backup_setup.py')


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux Root')
class PeerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.umask(0o077)
        cls.base = Path('/var/lib/pauk-vault-peer-tests') / secrets.token_hex(12)
        cls.base.mkdir(mode=0o700, parents=True)
        cls.workers, cls.raw, cls.payload = {}, {}, {}
        for i, layout in enumerate(['native', 'commerce']):
            parent = cls.base / layout
            parent.mkdir(mode=0o700)
            hostkey = parent / 'host'
            b.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(hostkey)])
            worker = b.Prepare(safety, runtime, dirs.rename_new, layout,
                               paths={'state': parent / 'state.json', 'root': parent / 'prepared'})
            result = worker.prepare({'source': 'isolated-peer-' + layout}, '192.0.2.' + str(i + 1),
                                    2200 + i, hostkey.with_suffix('.pub').read_bytes())
            cls.workers[layout] = worker
            cls.raw[layout] = (worker.paths['root'] / 'peer.json').read_bytes()
            cls.payload[layout] = json.loads(cls.raw[layout])['payload']
            assert hashlib.sha256(cls.raw[layout]).hexdigest() == result['peer_bundle_sha256']
        cls.before = cls.snapshot()

    @classmethod
    def snapshot(cls):
        return {p.relative_to(cls.base).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in cls.base.rglob('*') if p.is_file()}

    @classmethod
    def tearDownClass(cls):
        for worker in cls.workers.values():
            state = worker.private(worker.paths['state'])
            for work in worker.paths['root'].glob('.generation-*'):
                home = worker.crypto_home(work, state)
                if home.exists():
                    assert home.resolve().parent == Path('/run') and not home.is_symlink()
                    assert worker.private(home / '.pauk-owner.json') == {
                        'purpose': b.PURPOSE, 'nonce': state['nonce'], 'generation': work.name}
                    subprocess.run(['gpgconf', '--homedir', str(home), '--kill', 'gpg-agent'],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
                    shutil.rmtree(home)
        assert cls.base.resolve().parent == Path('/var/lib/pauk-vault-peer-tests')
        shutil.rmtree(cls.base)

    def invoke(self, raw=None, own='native', sha=None, fingerprint=None):
        other = 'commerce' if own == 'native' else 'native'
        raw = self.raw[other] if raw is None else raw
        return m.Peer(b).validate(raw, self.payload[own], sha or hashlib.sha256(raw).hexdigest(),
                                  fingerprint or self.payload[other]['host_key']['fingerprint'])

    def test_actual_both_peer_signatures_validate_without_any_persistent_change(self):
        for own in ['native', 'commerce']:
            trusted = self.invoke(own=own)
            self.assertNotEqual(trusted['payload']['layout'], own)
        self.assertEqual(self.before, self.snapshot())

    def test_bundle_hash_and_host_pin_are_separate_required_trust_checks(self):
        for kwargs in [{'sha': 'a' * 64}, {'sha': 'SHA256:invalid'},
                       {'fingerprint': 'SHA256:' + 'A' * 43}, {'fingerprint': 'not-a-pin'}]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.invoke(**kwargs)
        stolen = copy.deepcopy(self.payload['commerce'])
        stolen['recipient'] = self.payload['native']['recipient']
        # Merely knowing a real server's public host key cannot authorize an
        # attacker-supplied bundle: the trusted packet hash must still match.
        raw = b.encoded({'payload': stolen, 'signature_b64': json.loads(self.raw['commerce'])['signature_b64']})
        with self.assertRaises(ValueError):
            self.invoke(raw, sha=hashlib.sha256(self.raw['commerce']).hexdigest())

    def test_closed_metadata_rejected_before_any_subprocess_or_key_import(self):
        changes = [
            lambda x: x.update(secret='must not be forwarded'),
            lambda x: x.update(schema=True), lambda x: x.update(layout=[]),
            lambda x: x.update(nonce='../../outside'), lambda x: x.update(ssh_port=True),
            lambda x: x.update(ssh_port=0), lambda x: x.update(ssh_port=65536),
            lambda x: x.update(host='-oProxyCommand=touch'), lambda x: x.update(host='host.example;id'),
            lambda x: x.update(host='UPPER.example.com'), lambda x: x.update(host='::1'),
            lambda x: x['host_key'].update(fingerprint='SHA256:' + 'A' * 43),
            lambda x: x['sender_key'].update(public_key=x['sender_key']['public_key'] + ' injected-options'),
            lambda x: x['recipient'].update(fingerprint='A' * 40),
            lambda x: x['recipient'].update(public_key='-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret\n'),
            lambda x: x['recipient'].update(private_key='never import'),
            lambda x: x.update(source_anchor_sha256='not-a-digest'),
        ]
        for change in changes:
            value = json.loads(self.raw['commerce'])
            change(value['payload'])
            with self.subTest(change=changes.index(change)), patch.object(m.subprocess, 'run',
                    side_effect=AssertionError('Invalid metadata reached an executable')):
                with self.assertRaises(ValueError):
                    self.invoke(b.encoded(value))

    def test_same_role_and_shared_host_or_key_are_never_independent(self):
        local = self.payload['native']
        for field in ['layout', 'host', 'host_key', 'sender_key', 'nonce', 'recipient']:
            value = json.loads(self.raw['commerce'])
            value['payload'][field] = copy.deepcopy(local[field])
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.invoke(b.encoded(value))

    def test_malformed_json_signatures_and_signature_namespace_rejected(self):
        for raw in [b'{}', b'{"payload":1,"payload":2}', b'{"x":NaN}', b'[' * 2000 + b']' * 2000,
                    b'\xff', b'x' * (m.LIMIT + 1)]:
            with self.subTest(raw_size=len(raw)), self.assertRaises(ValueError):
                self.invoke(raw)
        changed = json.loads(self.raw['commerce'])
        changed['payload']['ssh_port'] = 2222
        with self.assertRaises(ValueError):
            self.invoke(b.encoded(changed))
        for sign_layout, namespace in [('native', b.NAMESPACE), ('commerce', 'wrong-namespace')]:
            value = json.loads(self.raw['commerce'])
            worker = self.workers[sign_layout]
            signature = b.run(['ssh-keygen', '-Y', 'sign', '-f', str(worker.paths['root'] / 'keys/sender.key'),
                               '-n', namespace], stdin=b.encoded(value['payload']))
            value['signature_b64'] = base64.b64encode(signature).decode()
            with self.assertRaises(ValueError):
                self.invoke(b.encoded(value))

    def test_pgp_public_only_fingerprint_crc_and_bounded_packets(self):
        original = self.payload['commerce']
        m.recipient(original['recipient'], original['layout'], original['nonce'])
        for raw in [b'\xc5\x01x', b'\xc6\xe0x', b'\x99\xff\xffx', b'\x00', b'\xff' * 20]:
            armored = ('-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n' + base64.b64encode(raw).decode()
                       + '\n=' + base64.b64encode(m.crc24(raw)).decode()
                       + '\n-----END PGP PUBLIC KEY BLOCK-----\n')
            value = {'fingerprint': original['recipient']['fingerprint'], 'public_key': armored}
            with self.subTest(raw_size=len(raw)), self.assertRaises(ValueError):
                m.recipient(value, original['layout'], original['nonce'])
        value = copy.deepcopy(original['recipient'])
        value['public_key'] = value['public_key'].replace('\n=', '\n=AAAA\n=', 1)
        with self.assertRaises(ValueError):
            m.recipient(value, original['layout'], original['nonce'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
