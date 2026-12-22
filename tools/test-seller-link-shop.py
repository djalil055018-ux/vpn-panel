#!/usr/bin/env python3
"""Synthetic shop receipts only. No live Docker, systemd, HTTP or TLS calls."""
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT / 'distribution/0.12.113/support'
spec = importlib.util.spec_from_file_location('synthetic_shop', ROOT / 'tools/commerce.py')
commerce = importlib.util.module_from_spec(spec)
stubs = {key: ModuleType(key) for key in ('fcntl', 'grp', 'pwd')} if os.name == 'nt' else {}
with patch.dict(sys.modules, stubs):
    spec.loader.exec_module(commerce)
shop = commerce.module('seller_link_shop', SUPPORT / 'seller_link_shop.py')
renderer = commerce.module('seller_link_nginx', SUPPORT / 'seller_link_nginx.py')
PANEL = 'https://panel.example.test'
SHOP = 'https://shop.example.test'
DIRECTORY = 'K' * 64
BRIDGE = 'B' * 64
PROXY = 'Z' * 64
ENV = commerce.ENV
SITE_COPY = ENV / 'nginx-site.conf'
PAIR = ENV / 'panel-pairing.json'
HEADERS = ENV / 'nginx-proxy-headers.conf'
SYNTHETIC = ROOT / 'synthetic-only'


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def digest(raw):
    return sha256(raw).hexdigest()


def fixture(activity=True, acme=False, supplied=(), names=('bot', 'postgres', 'redis'), bot_name='Пример'):
    config = commerce.config
    pair = dict(PAUK_STORE_DIRECTORY_KEY=DIRECTORY, CUSTOMER_PORTAL_BRIDGE_SECRET=BRIDGE)
    values = config.validate_input(dict(
        BOT_TOKEN='123456:' + 'T'*32, ADMIN_IDS=[12345], BOT_NAME=bot_name,
        VPN_PLATFORM_BASE_URL=PANEL, PUBLIC_BASE_URL=SHOP, SUBSCRIPTION_PUBLIC_URL=PANEL,
        VPN_PLATFORM_TENANT_ID='00000000-0000-4000-8000-000000000001',
        DEFAULT_SQUAD_UUIDS=['00000000-0000-4000-8000-000000000002'],
        VPN_PLATFORM_API_TOKEN='vpt1_' + 'X'*43, **{k: pair[k] for k in supplied}))
    env = config.environment({**values, **pair, 'WEB_PROXY_SECRET': PROXY})
    raw = config.env_bytes(env)
    nonce, image = 'd'*48, 'sha256:' + 'a'*64
    state = dict(schema=1, phase='ready', project=commerce.PROJECT, nonce=nonce, version='2.1.26',
                 input_sha256=digest(config.env_bytes(values)), environment_sha256=digest(raw),
                 source_sha256='e'*64, image_id=image, panel_origin=PANEL, public_origin=SHOP)
    if activity:
        state['subscription_activity_proxy'] = True
    services = {name: str(n)*64 for n, name in enumerate(names, start=1)}
    labels = {'org.pauk.installation': nonce}
    stack = dict(name=commerce.PROJECT, services={name: dict(labels=labels, image=image) for name in services},
                 volumes={'bot-backups': {'labels': labels}}, networks={'private': {'labels': labels}})
    files = {ENV / 'commerce.env': (raw, 0o600),
             commerce.PKG / 'compose.json': (encode(stack), 0o600),
             commerce.RUNTIME_CODE: (b'# synthetic runtime', 0o700),
             commerce.PKG / 'releases' / state['source_sha256'] / 'init-database.sh': (b'# synthetic init', 0o644)}
    plan = dict(schema=1, purpose='pauk-commerce-installed-runtime-v1', ownership='installation',
                project=commerce.PROJECT, version=state['version'], nonce=nonce, services=services,
                files={p.as_posix():dict(uid=0, gid=0, mode=mode, sha256=digest(data))
                       for p, (data, mode) in files.items()},
                objects=dict(container={i:dict(id=i, image=image) for i in services.values()},
                             volume={'data': {'Labels': labels}}, network={'private': {'Labels': labels}}))
    state.update(runtime_code_sha256=digest(files[commerce.RUNTIME_CODE][0]), runtime_state_sha256=digest(encode(plan)))
    files[commerce.RUNTIME_STATE] = encode(plan), 0o600
    files[PAIR] = encode(dict(schema=1, panel_origin=PANEL, commerce_origin=SHOP, **pair)), 0o600
    files[HEADERS] = config.proxy_headers(PROXY, activity_key=DIRECTORY if activity else None), 0o600
    if acme:
        tls = commerce.tls
        cert, key = tls.LINEAGE + '/fullchain.pem', tls.LINEAGE + '/privkey.pem'
        files[tls.HOOK] = tls.CONTENT, 0o700
        state['tls'] = dict(mode='acme', renewal=dict(lineage=tls.LINEAGE, hook=tls.HOOK.as_posix(),
                                                    hook_sha256=digest(tls.CONTENT)))
    else:
        cert, key = '/etc/pauk-commerce/tls/certificate.pem', '/etc/pauk-commerce/tls/private-key.pem'
        files[Path(cert)], files[Path(key)] = (b'synthetic cert', 0o644), (b'synthetic key', 0o600)
        state['tls'] = dict(mode='supplied', certificate_sha256=digest(files[Path(cert)][0]),
                            private_key_sha256=digest(files[Path(key)][0]))
    state.update(tls_certificate=cert, tls_key=key)
    files[commerce.STATE] = encode(state), 0o600
    # The transaction, not this adapter, recognizes the current site contents.
    files[commerce.SITE], files[SITE_COPY] = (b'active test file', 0o644), (b'saved test file', 0o600)
    return files


def change(entries, path, **changes):
    raw, mode = entries[path]
    entries[path] = encode(json.loads(raw) | changes), mode


class Synthetic(unittest.TestCase):
    def test_literal_unicode_is_preserved_in_shop_name(self):
        name = 'Мой\u2028магазин\u2029VPN'
        files = fixture(bot_name=name)
        raw = files[ENV / 'commerce.env'][0]
        state = json.loads(files[commerce.STATE][0])
        self.assertEqual(shop._environment(commerce.config, state, raw)['BOT_NAME'], name)
        self.assertEqual(commerce.parse_env(raw)['BOT_NAME'], name)

    def resolve(self, files, *, recovery=False):
        def entry(safety, root, name, mode, *, metadata_only=False, gid=0):
            self.assertEqual(root, Path('/') if recovery else SYNTHETIC)
            path = Path(name)
            self.assertEqual(gid, 10001 if path == Path('/opt/fixture/worker.pem') else 0)
            data, actual = files[path]
            self.assertEqual(metadata_only, path in {commerce.SITE, SITE_COPY})
            if actual != mode:
                raise ValueError()
            return mode if metadata_only else data

        with patch.object(shop, '_entry', entry), patch.object(shop, '_live', side_effect=AssertionError):
            if recovery:
                return shop.resolve_recovery(commerce, renderer)
            return shop.resolve(commerce, renderer, root=SYNTHETIC, verify_runtime=False)

    def test_receipts_and_original_site(self):
        for activity in (False, True):
            for acme in (False, True):
                for supplied in ((), *[(x,) for x in commerce.config.PAIRED], commerce.config.PAIRED):
                    with self.subTest(activity=activity, acme=acme, supplied=supplied):
                        files = fixture(activity, acme, supplied)
                        state = json.loads(files[commerce.STATE][0])
                        initial = files.copy()
                        result = self.resolve(files)
                        self.assertEqual(result, self.resolve(files))
                        self.assertEqual(initial, files)
                        self.assertEqual((result.panel_origin, result.subscription_origin, result.commerce_origin),
                                         (PANEL, PANEL, SHOP))
                        self.assertEqual((result.mode, result.saved_mode), (0o644, 0o600))
                        self.assertRegex(result.binding_sha256, '^[a-f0-9]{64}$')
                        self.assertEqual(result.site, commerce.config.nginx_site(
                            SHOP, state['tls_certificate'], state['tls_key'], subscription_activity=activity).encode())
                        self.assertEqual(result.private, renderer.merchant(PANEL, PANEL, SHOP, DIRECTORY, PROXY))
                        for key in (PROXY, DIRECTORY, BRIDGE):
                            self.assertNotIn(key, repr(result))

    def test_rejects_mismatches_and_private_details(self):
        for path, fields in [
                (commerce.STATE, {'phase':'starting', 'nonce':'A'*48, 'public_origin':PANEL, 'panel_origin':SHOP,
                                  'input_sha256':'5'*64, 'image_id':'sha256:'+'1'*64, 'tls_key':'/test.pem',
                                  'runtime_code_sha256':'1'*64, 'subscription_activity_proxy':False}),
                (PAIR, {'commerce_origin':PANEL, 'PAUK_STORE_DIRECTORY_KEY':'Y'*64}),
                (commerce.RUNTIME_STATE, {'nonce':'1'*48, 'ownership':'adopted-bot', 'files':{}, 'services':{}})]:
            for field, value in fields.items():
                with self.subTest(path=path, field=field):
                    files = fixture()
                    change(files, path, **{field:value})
                    if path == commerce.RUNTIME_STATE:
                        change(files, commerce.STATE, runtime_state_sha256=digest(files[path][0]))
                    with self.assertRaises(RuntimeError) as err:
                        self.resolve(files)
                    for secret in (DIRECTORY, BRIDGE, PROXY):
                        self.assertNotIn(secret, str(err.exception))

    def test_auxiliary_service_requires_complete_installation_records(self):
        names = ('bot', 'postgres', 'redis', 'worker')
        files = fixture(names=names)
        self.assertEqual(self.resolve(files).commerce_origin, SHOP)
        for missing in names[:3]:
            with self.subTest(missing=missing), self.assertRaises(RuntimeError):
                self.resolve(fixture(names=tuple(x for x in names if x != missing)))
        for key in ('unlisted', 'duplicate', 'missing'):
            with self.subTest(key=key):
                files = fixture(names=names)
                plan = json.loads(files[commerce.RUNTIME_STATE][0])
                ids = plan['services']
                if key == 'unlisted':
                    ids['unlisted'] = ids.pop('worker')
                elif key == 'duplicate':
                    ids['worker'] = ids['redis']
                else:
                    del plan['objects']['container'][ids['worker']]
                change(files, commerce.RUNTIME_STATE, **plan)
                change(files, commerce.STATE, runtime_state_sha256=digest(files[commerce.RUNTIME_STATE][0]))
                with self.assertRaises(RuntimeError):
                    self.resolve(files)

    def test_declared_read_only_worker_inputs_are_verified(self):
        extra = Path('/opt/fixture/worker.pem')
        compose = commerce.PKG / 'compose.json'
        for case in ('valid', 'changed', 'unlisted', 'writable', 'untracked'):
            with self.subTest(case=case):
                files = fixture(names=('bot', 'postgres', 'redis', 'worker'))
                files[extra] = b'synthetic input', 0o640
                plan = json.loads(files[commerce.RUNTIME_STATE][0])
                stack = json.loads(files[compose][0])
                if case != 'unlisted':
                    stack['services']['worker']['volumes'] = [
                        dict(type='bind', source=extra.as_posix(), read_only=case != 'writable')]
                change(files, compose, **stack)
                plan['files'][compose.as_posix()]['sha256'] = digest(files[compose][0])
                if case != 'untracked':
                    plan['files'][extra.as_posix()] = dict(uid=0, gid=10001, mode=0o640, sha256=digest(files[extra][0]))
                change(files, commerce.RUNTIME_STATE, **plan)
                change(files, commerce.STATE, runtime_state_sha256=digest(files[commerce.RUNTIME_STATE][0]))
                if case == 'changed':
                    files[extra] = b'changed', 0o640
                if case == 'valid':
                    self.assertEqual(self.resolve(files).commerce_origin, SHOP)
                else:
                    with self.assertRaises(RuntimeError):
                        self.resolve(files)

    def test_drift_in_protected_inputs(self):
        for path in (HEADERS, ENV/'commerce.env', ENV/'tls/private-key.pem', commerce.tls.HOOK,
                     commerce.RUNTIME_CODE, commerce.PKG/'compose.json'):
            with self.subTest(path=path):
                files = fixture(acme=path == commerce.tls.HOOK)
                raw, mode = files[path]
                files[path] = raw + b'changed', mode
                with self.assertRaises(RuntimeError):
                    self.resolve(files)

    def test_read_only_live_contract_with_stubs(self):
        files = fixture()
        state = json.loads(files[commerce.STATE][0])
        plan = json.loads(files[commerce.RUNTIME_STATE][0])
        unit = ('LoadState=loaded\nFragmentPath=' + commerce.RUNTIME_UNIT.as_posix() +
                '\nDropInPaths=\nActiveState=active\nSubState=exited\nResult=success\n').encode()
        def run(*cmd):
            if cmd[:2] == ('systemctl', 'show'):
                return unit
            self.assertEqual(cmd[0], 'openssl')
            self.assertIn(cmd[1], ('verify', 'x509', 'pkey'))
            return b'public'
        def inspect(identifier, kind='container'):
            if kind == 'image':
                return dict(Id=identifier, Config=dict(Labels={'org.pauk.source-manifest':state['source_sha256']}))
            return dict(Id=identifier, Image=state['image_id'], State={'Running': True},
                        Config={'User':'10001:10001'}, HostConfig={'ReadonlyRootfs':True})
        runtime = SimpleNamespace(run=run, inspect=inspect, validate=Mock(), health=Mock())
        with patch.object(commerce, 'module', return_value=runtime), patch.object(commerce, 'run', side_effect=AssertionError):
            shop._live(commerce, state, plan)
            runtime.validate.assert_called_once_with(plan)
            runtime.health.assert_called_once_with(state['version'])
            unit = unit.replace(b'active', b'inactive')
            with self.assertRaises(ValueError):
                shop._live(commerce, state, plan)

    def test_no_live_checks_in_alternate_root_or_bypass_on_system(self):
        with patch.object(shop, '_entry', side_effect=AssertionError):
            with self.assertRaises(RuntimeError):
                shop.resolve(commerce, renderer, root=SYNTHETIC)
            with self.assertRaises(RuntimeError):
                shop.resolve(commerce, renderer, verify_runtime=False)

    def test_preboot_recovery_requires_our_private_marker_and_consistent_static_files(self):
        guard = Path('/var/lib/pauk-commerce-maintenance/pending.json')
        files = fixture()
        baseline = self.resolve(files)
        with self.assertRaises(RuntimeError):
            self.resolve(files, recovery=True)
        raw = b'{"operation":"pauk-seller-links-v1","role":"commerce"}\n'
        for marker in ((raw.replace(b'commerce', b'native'), 0o600),
                       (raw.replace(b'v1', b'other'), 0o600), (raw, 0o644), (raw + b'{', 0o600)):
            files[guard] = marker
            with self.assertRaises(RuntimeError):
                self.resolve(files, recovery=True)
        files[guard] = raw, 0o600
        self.assertEqual(self.resolve(files, recovery=True), baseline)
        change(files, commerce.STATE, phase='starting')
        with self.assertRaises(RuntimeError):
            self.resolve(files, recovery=True)

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux root')
    def test_private_files_on_disk(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('PAUK_TEST_BASE', '/var/lib')) as tmp:
            root = Path(tmp)
            for path, (raw, mode) in fixture().items():
                target = root / path.relative_to('/')
                target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                target.write_bytes(raw)
                target.chmod(mode)
            def resolve():
                return shop.resolve(commerce, renderer, root=root, verify_runtime=False)
            self.assertEqual(resolve().panel_origin, PANEL)
            pairing = root / PAIR.relative_to('/')
            pairing.chmod(0o644)
            with self.assertRaises(RuntimeError):
                resolve()
            pairing.chmod(0o600)
            os.link(pairing, root/'other')
            with self.assertRaises(RuntimeError):
                resolve()


if __name__ == '__main__':
    unittest.main()
