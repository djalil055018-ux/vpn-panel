#!/usr/bin/env python3
"""Read synthetic installer receipts with no network or production state."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'distribution/0.12.113/support/observer_binding.py'
spec = importlib.util.spec_from_file_location('observer_binding_fixture', SOURCE)
binding = importlib.util.module_from_spec(spec)
spec.loader.exec_module(binding)

TENANT = '00000000-0000-4000-8000-000000000001'
PLAN = '00000000-0000-4000-8000-000000000002'
CREDENTIAL = '00000000-0000-4000-8000-000000000003'
OTHER = '00000000-0000-4000-8000-000000000004'
SETUP = binding.NATIVE + '/' + TENANT + '/setup.json'
BUNDLE = binding.NATIVE + '/' + TENANT + '/operator.json'
PANEL = 'https://panel.example.test'
SHOP = 'https://shop.example.test'
SECRET = 'D' * 64
PORTAL = 'P' * 64
TOKEN = 'vpt1_' + 'X' * 43


def encoded(data):
    return (json.dumps(data, sort_keys=True, indent=2) + '\n').encode()


def fixture(subscription=PANEL, commerce=SHOP, key=SECRET):
    values = {'CUSTOMER_COMMERCE_ORIGIN': commerce, 'PAUK_STORE_DIRECTORY_KEY': key,
              'CUSTOMER_PORTAL_BRIDGE_SECRET': PORTAL}
    env = ''.join(k + '=' + v + '\n' for k, v in sorted(values.items()))
    digest = sha256(json.dumps(values, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    dropin = '# PAUK managed commerce pairing v1\n[Service]\nEnvironmentFile=/etc/vpn-platform/commerce-bridge.env\n'
    pair = {'schema': 1, 'operation': 'pauk-commerce-pairing-v1', 'nonce': '1' * 48,
            'phase': 'ready', 'env_path': binding.ENV, 'dropin_path': binding.DROPIN,
            'env': env, 'dropin': dropin, 'input_sha256': digest}
    expiry = (datetime.now(timezone.utc) + timedelta(days=360)).isoformat()
    bundle = {'schema': 1, 'credential_id': CREDENTIAL, 'role': 'operator',
              'expires_at': expiry.replace('+00:00', 'Z'),
              'environment': {'VPN_PLATFORM_BASE_URL': PANEL, 'SUBSCRIPTION_PUBLIC_URL': subscription,
                              'VPN_PLATFORM_TENANT_ID': TENANT, 'VPN_PLATFORM_API_TOKEN': TOKEN,
                              'DEFAULT_SQUAD_UUIDS': [PLAN]}}
    setup = {'schema': 1, 'phase': 'ready', 'credential_id': CREDENTIAL, 'expires_at': expiry,
             'credential_name': 'pauk-commerce-' + '2' * 48, 'nonce': '2' * 48,
             'request': {'tenant': TENANT, 'plan': PLAN, 'panel_origin': PANEL,
                         'subscription_origin': subscription, 'output': '/not-present/export.json'},
             'bundle_sha256': sha256(encoded(bundle)).hexdigest()}
    return {binding.WEB: ('WEB_ADMIN_USER=operator\nVPN_PLATFORM_PUBLIC_URL=' + PANEL + '\n').encode(),
            binding.PAIR: encoded(pair), binding.ENV: env.encode(), binding.DROPIN: dropin.encode(),
            SETUP: encoded(setup), BUNDLE: encoded(bundle)}


def replace_field(files, name, **values):
    files[name] = encoded(json.loads(files[name]) | values)


class Receipts(unittest.TestCase):
    def setUp(self):
        self.files = fixture()
        self.candidates = {TENANT}
        readers = patch.multiple(binding, _file=lambda root, name: self.files[name],
                                 _tenants=lambda root: self.candidates)
        readers.start()
        self.addCleanup(readers.stop)

    def test_selects_sole_ready_installation_and_redacts_secrets(self):
        original = dict(self.files)
        first = binding.resolve()
        self.assertEqual((first.tenant, first.panel_host, first.subscription_host, first.commerce_host),
                         (TENANT, 'panel.example.test', 'panel.example.test', 'shop.example.test'))
        self.assertTrue(first.key == SECRET)
        self.assertRegex(first.sha256, '^[0-9a-f]{64}$')
        self.assertEqual(first, binding.resolve(tenant=TENANT, expected_sha256=first.sha256))
        self.assertEqual(self.files, original)
        for value in (SECRET, PORTAL, TOKEN):
            self.assertNotIn(value, repr(first))

    def test_separate_subscription_origin_preserved(self):
        self.files = fixture('https://profiles.example.test:8443')
        current = binding.resolve()
        self.assertEqual(current.subscription_origin, 'https://profiles.example.test:8443')
        self.assertEqual(current.subscription_host, 'profiles.example.test')
        self.assertEqual(current.panel_origin, PANEL)

    def test_web_preferences_change_without_changing_binding(self):
        digest = binding.resolve().sha256
        self.files[binding.WEB] = b'WEB_ADMIN_USER=changed\nVPN_PLATFORM_PUBLIC_URL="https://PANEL.example.test:443/"\n'
        self.assertEqual(binding.resolve(expected_sha256=digest).sha256, digest)
        for suffix in (b'VPN_PLATFORM_PUBLIC_URL=https://other.example.test\n',
                       b'PAUK_STORE_DIRECTORY_KEY=conflict\n'):
            self.files[binding.WEB] = fixture()[binding.WEB] + suffix
            with self.assertRaises(RuntimeError):
                binding.resolve()

    def test_v1_pairing_does_not_guess_between_tenants(self):
        digest = binding.resolve().sha256
        with self.assertRaises(RuntimeError):
            binding.resolve(tenant=OTHER)
        self.candidates.add(OTHER)
        for args in ({}, {'tenant': TENANT}, {'expected_sha256': digest},
                     {'tenant': TENANT, 'expected_sha256': 'c' * 64}):
            with self.assertRaises(RuntimeError):
                binding.resolve(**args)
        self.assertEqual(binding.resolve(tenant=TENANT, expected_sha256=digest).tenant, TENANT)

    def test_repairing_cannot_reuse_an_old_receipt(self):
        digest = binding.resolve().sha256
        replace_field(self.files, binding.PAIR, nonce='3' * 48)
        self.assertNotEqual(binding.resolve().sha256, digest)
        with self.assertRaises(RuntimeError):
            binding.resolve(expected_sha256=digest)

    def test_invalid_or_unfinished_journal_and_changed_companions(self):
        for name, changes in [(SETUP, {'phase': 'issue_intent'}), (SETUP, {'schema': True}),
                              (SETUP, {'bundle_sha256': '0' * 64}), (SETUP, {'credential_id': OTHER}),
                              (binding.PAIR, {'phase': 'recovered'}), (binding.PAIR, {'nonce': ''}),
                              (binding.PAIR, {'env_path': '/other'}), (binding.PAIR, {'dropin_path': '/other'}),
                              (binding.PAIR, {'input_sha256': 'a' * 64})]:
            self.files = fixture()
            replace_field(self.files, name, **changes)
            with self.assertRaises(RuntimeError):
                binding.resolve()
        for name in (BUNDLE, binding.ENV, binding.DROPIN):
            self.files = fixture()
            self.files[name] += b'\n'
            with self.assertRaises(RuntimeError):
                binding.resolve()

    def test_independently_rehashed_wrong_operator_rejected(self):
        for field, value in [('VPN_PLATFORM_TENANT_ID', OTHER), ('VPN_PLATFORM_BASE_URL', SHOP),
                             ('DEFAULT_SQUAD_UUIDS', [OTHER]), ('SUBSCRIPTION_PUBLIC_URL', SHOP),
                             ('VPN_PLATFORM_API_TOKEN', 'not-an-operator')]:
            self.files = fixture()
            env = json.loads(self.files[BUNDLE])['environment']
            replace_field(self.files, BUNDLE, environment=env | {field: value})
            replace_field(self.files, SETUP, bundle_sha256=sha256(self.files[BUNDLE]).hexdigest())
            with self.assertRaises(RuntimeError):
                binding.resolve()
        self.files = fixture()
        past = '2000-01-01T00:00:00Z'
        replace_field(self.files, BUNDLE, expires_at=past)
        replace_field(self.files, SETUP, expires_at=past, bundle_sha256=sha256(self.files[BUNDLE]).hexdigest())
        with self.assertRaises(RuntimeError):
            binding.resolve()

    def test_bad_origins_bad_secrets_and_ambiguous_documents(self):
        for candidate in (fixture(commerce=PANEL), fixture(commerce='http://store.example.test'),
                          fixture('https://user@unsafe.example.test'), fixture('https://bad.example.test/other'),
                          fixture(key='too-short'), fixture(key=SECRET + '\nOTHER=value')):
            self.files = candidate
            with self.assertRaises(RuntimeError):
                binding.resolve()
        for raw in (b'{' + b'"schema":1,' + fixture()[binding.PAIR][1:],
                    b'{"bad":"' + SECRET.encode() + b'",' + PORTAL.encode()):
            self.files = fixture()
            self.files[binding.PAIR] = raw
            with self.assertRaises(RuntimeError) as failure:
                binding.resolve()
            for value in (SECRET, PORTAL, TOKEN):
                self.assertNotIn(value, str(failure.exception))


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux root')
class ProtectedFiles(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix='binding-', dir='/var/lib/pauk-observer-tests')
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.files = fixture()
        for name, data in self.files.items():
            path = self.path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o644 if name == binding.DROPIN else 0o600)

    def path(self, name):
        return self.root / name.lstrip('/')

    def test_reads_only_installed_files_without_rewriting(self):
        before = {name: self.path(name).stat().st_ctime_ns for name in self.files}
        result = binding.resolve(root=self.root)
        self.assertEqual(result.tenant, TENANT)
        self.assertEqual(binding.resolve(root=self.root, expected_sha256=result.sha256), result)
        for name in before:
            self.assertEqual(self.path(name).stat().st_ctime_ns, before[name])
            self.assertTrue(self.path(name).read_bytes() == self.files[name])

    def test_rejects_external_changes_without_repair(self):
        for name in self.files:
            path = self.path(name)
            mode = path.stat().st_mode & 0o777
            path.chmod(0o666)
            with self.assertRaises(RuntimeError):
                binding.resolve(root=self.root)
            self.assertEqual(path.stat().st_mode & 0o777, 0o666)
            path.chmod(mode)
        os.chown(self.path(SETUP), 65534, 65534)
        with self.assertRaises(RuntimeError):
            binding.resolve(root=self.root)

    def test_rejects_links_unprotected_parents_and_missing_files(self):
        original = self.path(BUNDLE)
        saved = self.root / 'saved'
        original.rename(saved)
        with self.assertRaises(RuntimeError):
            binding.resolve(root=self.root)
        original.symlink_to(saved)
        with self.assertRaises(RuntimeError):
            binding.resolve(root=self.root)
        original.unlink()
        os.link(saved, original)
        with self.assertRaises(RuntimeError):
            binding.resolve(root=self.root)
        saved.unlink()
        original.parent.chmod(0o770)
        with self.assertRaises(RuntimeError):
            binding.resolve(root=self.root)
        original.parent.chmod(0o700)
        self.assertEqual(binding.resolve(root=self.root).tenant, TENANT)


if __name__ == '__main__':
    unittest.main()
