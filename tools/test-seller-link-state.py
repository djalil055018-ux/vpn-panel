#!/usr/bin/env python3
"""Exercise real publication and recovery in a disposable Linux filesystem.

Only the Nginx worker, input binding, and deterministic include rendering
are simulated. No live service, database, or network is consulted.
"""
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest


SUPPORT = Path(__file__).resolve().parents[1] / 'distribution/0.12.113/support'
SCRATCH = Path(os.environ.get('PAUK_TEST_BASE', '/var/lib/pauk-observer-tests'))
LINUX_ROOT = sys.platform.startswith('linux') and os.geteuid() == 0
ROLES = ('native', 'commerce')
OLD = ['one.example.test', 'two.example.test']
EDIT = b'# owner edit\n'


def module(name):
    spec = importlib.util.spec_from_file_location('fixture_' + name, SUPPORT / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


if LINUX_ROOT:
    links = module('seller_link_state')
    setup = module('observer_setup')
    recovery = module('observer_recovery')
    rename_new = module('commerce_backup_setup').rename_new


class Interrupted(BaseException):
    """Simulate controller exit without exception-based rollback."""


class Renderer:
    @staticmethod
    def panel(binding, previous):
        return ('# private synthetic route ' + ','.join(previous) + '\n').encode()


def put(path, raw, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as f:
        f.write(raw)
        os.fchmod(f.fileno(), mode)


def fingerprint(path, exact=False):
    st = path.lstat()
    value = os.readlink(path) if path.is_symlink() else path.read_bytes()
    item = (st.st_uid, st.st_gid, st.st_mode, value)
    return item + (st.st_ino, st.st_ctime_ns) if exact else item


class Fixture:
    def __init__(self, role, root):
        self.role, self.root = role, root
        self.mode = 0o640 if role == 'native' else 0o644
        self.original = b'server {\n    listen 443 ssl;\n' + links.ANCHOR[role] + b'    }\n}\n'
        self.binding = SimpleNamespace(sha256='a'*64, binding_sha256='b'*64,
                                       private=b'# private synthetic merchant route\n',
                                       mode=self.mode, saved_mode=0o600)
        env = root / links.ROOTS[role].relative_to('/')
        env.mkdir(parents=True, mode=0o700)
        self.reopen()
        item = self.worker
        item.pending.parent.mkdir(parents=True, mode=0o700)
        item.enabled.parent.mkdir(parents=True)
        item.enabled.symlink_to('../sites-available/' + item.site.name)
        put(item.site, self.original, self.mode)
        if item.saved:
            put(item.saved, self.original)
        records = [env / 'settings.json', env / 'synthetic-keys', root / 'var/lib/customer-data']
        if role == 'commerce':
            records += [env / 'nginx-proxy-headers.conf', env / 'runtime.json',
                        root / 'var/lib/pauk-commerce/installation.json']
        else:
            records += [env / 'observer-v2-install.json', env / 'commerce-bridge.env']
        for p in records:
            put(p, ('preserve synthetic ' + p.name + '\n').encode())
        self.fixed = {p:fingerprint(p, True) for p in records + [item.enabled]}
        self.active = (self.original, None)
        self.failure = None
        self.reloads = 0

    def reopen(self):
        io = setup.Setup(source=SUPPORT.parent / 'observer', layout=None, nginx=None,
                         recovery=recovery, host=None, rename_new=rename_new, root=self.root)
        self.worker = links.Links(io, self.role, self.binding, Renderer)

    def snapshot(self, exact=False):
        return {p.relative_to(self.root):fingerprint(p, exact) for p in self.root.rglob('*')
                if p.is_symlink() or p.is_file()}

    def reload(self):
        w = self.worker
        site = w.site.read_bytes()
        if w.saved:
            assert w.saved.read_bytes() == site
        private = w.private.read_bytes() if b'seller-links.conf' in site else None
        self.active = (site, private)
        self.reloads += 1
        if self.failure == 'reload':
            self.failure = None
            raise RuntimeError('reload')

    def confirm(self, enabled):
        site, private = self.active
        assert enabled == (private is not None)
        assert site == self.worker.site.read_bytes()
        if enabled:
            assert private == self.worker.private.read_bytes()
        if self.failure == 'confirm':
            self.failure = None
            raise RuntimeError('confirm')

    def run(self, action, previous=None):
        return self.worker.operate(action, self.original, self.mode, previous, self.reload, self.confirm)


@unittest.skipUnless(LINUX_ROOT, 'Requires isolated Linux root')
class TransactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        recovery.parents(SCRATCH)

    def fixture(self, role, initial=None):
        tmp = tempfile.TemporaryDirectory(prefix='seller-state-', dir=SCRATCH)
        self.addCleanup(tmp.cleanup)
        f = Fixture(role, Path(tmp.name))
        if initial is not None:
            f.run('enable', initial if role == 'native' else None)
        return f

    def stable(self, f, names):
        w = f.worker
        self.assertEqual(w.profile(), names)
        self.assertFalse(os.path.lexists(w.pending))
        self.assertEqual({p:fingerprint(p, True) for p in f.fixed}, f.fixed)
        self.assertFalse(list(f.root.rglob('.pauk-activity-*')))
        private, site = None, f.original
        if names is not None:
            private = Renderer.panel(f.binding, names) if f.role == 'native' else f.binding.private
            self.assertEqual(w.actual(w.private), (private, 0o600))
            self.assertEqual(stat.S_IMODE(w.state.stat().st_mode), 0o600)
            self.assertEqual(json.loads(w.state.read_bytes())['previous'], names)
            site = links.overlay(f.role, f.original)
            self.assertEqual(links.strip_overlay(f.role, site), f.original)
            self.assertNotIn(private, site)
        else:
            self.assertFalse(os.path.lexists(w.private))
            self.assertFalse(os.path.lexists(w.state))
        self.assertEqual(w.active_site(), (site, f.mode))
        self.assertEqual(f.active, (site, private))
        if w.saved:
            self.assertEqual(w.actual(w.saved), (site, 0o600))

    def test_roundtrip_and_no_writes_on_repeat(self):
        for role in ROLES:
            with self.subTest(role=role):
                f = self.fixture(role)
                clean = f.snapshot()
                for enabled in (False, True):
                    before, count = f.snapshot(True), f.reloads
                    for action in ('check', 'recover', 'enable' if enabled else 'disable'):
                        result = f.run(action)
                        self.assertEqual(result, dict(enabled=enabled, changed=False))
                    self.assertEqual(f.snapshot(True), before)
                    self.assertEqual(f.reloads, count)
                    self.stable(f, [] if enabled else None)
                    result = f.run('disable' if enabled else 'enable')
                    self.assertEqual(result, dict(enabled=not enabled, changed=True))
                self.stable(f, None)
                self.assertEqual(f.snapshot(), clean)

    def test_previous_origins_are_explicit_and_retained(self):
        f = self.fixture('native')
        f.run('enable', ['TWO.example.test', 'One.example.test'])
        self.stable(f, OLD)
        before = f.snapshot(True)
        for previous in (None, OLD, OLD[::-1]):
            self.assertFalse(f.run('enable', previous)['changed'])
        for previous in ([OLD[0], OLD[0].upper()], ['invalid'], ['two.example.test:443']):
            with self.assertRaises(ValueError):
                f.run('enable', previous)
        self.assertEqual(f.snapshot(True), before)
        self.assertTrue(f.run('enable', OLD[:1])['changed'])
        self.stable(f, OLD[:1])
        self.assertTrue(f.run('enable', [])['changed'])
        self.stable(f, [])
        shop = self.fixture('commerce')
        with self.assertRaises(ValueError):
            shop.run('enable', OLD)
        self.stable(shop, None)

    def transitions(self):
        for role in ROLES:
            yield role, None, 'enable', None
            yield role, [], 'disable', None
        yield 'native', OLD, 'enable', OLD[:1]

    def test_reload_and_confirm_failures_restore_previous_files(self):
        for role, initial, action, domains in self.transitions():
            for failure in ('reload', 'confirm'):
                with self.subTest(role=role, action=action, initial=initial, failure=failure):
                    f = self.fixture(role, initial)
                    before, count = f.snapshot(), f.reloads
                    f.failure = failure
                    with self.assertRaisesRegex(RuntimeError, failure):
                        f.run(action, domains)
                    self.assertEqual(f.reloads, count + 2)
                    self.assertEqual(f.snapshot(), before)
                    self.stable(f, initial)

    def test_controller_exit_at_each_checkpoint_recovers_previous_state(self):
        for role, initial, action, domains in self.transitions():
            probe = self.fixture(role, initial)
            stages = []
            probe.worker.checkpoint = stages.append
            probe.run(action, domains)
            required = {'marked','reloaded','confirmed','published-seller-links.conf',
                        'published-seller-links.json'}
            if domains is None:
                required.add('published-' + probe.worker.site.name)
            if role == 'commerce':
                required.add('published-nginx-site.conf')
            self.assertTrue(required.issubset(stages))
            for stage in stages:
                with self.subTest(role=role, action=action, initial=initial, stage=stage):
                    f = self.fixture(role, initial)
                    before = f.snapshot()

                    def stop(here):
                        if here == stage:
                            raise Interrupted()

                    f.worker.checkpoint = stop
                    with self.assertRaises(Interrupted):
                        f.run(action, domains)
                    f.reopen()
                    self.assertEqual(stat.S_IMODE(f.worker.pending.lstat().st_mode), 0o600)
                    frozen = f.snapshot(True)
                    with self.assertRaises(ValueError):
                        f.run('check')
                    self.assertEqual(f.snapshot(True), frozen)
                    result = f.run('recover')
                    self.assertEqual(result, dict(enabled=initial is not None, changed=True, recovered=True))
                    self.assertEqual(f.snapshot(), before)
                    self.stable(f, initial)
                    self.assertFalse(f.run('recover')['changed'])

    def test_manual_changes_survive_recovery(self):
        for role in ROLES:
            f = self.fixture(role)

            def edited(here):
                if here == 'reloaded':
                    f.worker.site.write_bytes(EDIT)
                    raise RuntimeError('owner changed site')

            f.worker.checkpoint = edited
            with self.assertRaises((ValueError, RuntimeError)):
                f.run('enable')
            f.reopen()
            self.assertEqual(f.worker.site.read_bytes(), EDIT)
            self.assertTrue(f.worker.pending.is_file())
            before = f.snapshot(True)
            with self.assertRaises(ValueError):
                f.run('recover')
            self.assertEqual(f.snapshot(True), before)

    def test_preexisting_edits_and_foreign_marker_are_preserved(self):
        for role in ROLES:
            for field in ('site','private','pending','saved' if role == 'commerce' else 'state'):
                with self.subTest(role=role, field=field):
                    f = self.fixture(role, [])
                    target = getattr(f.worker, field)
                    if field == 'pending':
                        put(target, b'{"operation":"different-owner"}\n')
                    else:
                        target.write_bytes(EDIT)
                    before = f.snapshot(True)
                    with self.assertRaises(ValueError):
                        f.run('disable')
                    if field == 'pending':
                        with self.assertRaisesRegex(ValueError, 'Another operation'):
                            f.run('recover')
                    self.assertEqual(f.snapshot(True), before)


if __name__ == '__main__':
    unittest.main(verbosity=2)
