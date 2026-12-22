#!/usr/bin/env python3
"""Exercise installation, resume, and removal of the native seller route around v2.

The observer fixture provides isolated files and simulated services. Both
installers, both receipts, file publication and the /s/ renderer are real.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest


LINUX_ROOT = sys.platform.startswith('linux') and os.geteuid() == 0
PREVIOUS = ['older.example.test']


if LINUX_ROOT:
    spec = importlib.util.spec_from_file_location('observer_fixture',
                                                  Path(__file__).with_name('test-observer-setup.py'))
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    links = base.module('seller_link_state')
    renderer = base.module('seller_link_nginx')
    binding = SimpleNamespace(**vars(base.BINDING), commerce_origin='https://shop.example.test',
                              subscription_origin='https://' + base.BINDING.subscription_host)
    STOCK = base.BEFORE + b'server {\n' + links.ANCHOR['native'] + b'    }\n}\n'
    OBSERVED = b'# active observer\n' + STOCK

    class Proxy(base.Proxy):
        @staticmethod
        def render(original, origin, *, current_host):
            if (original, origin, current_host) != (STOCK, binding.panel_origin, binding.subscription_host):
                raise ValueError('The observer needs the original, overlay-free panel')
            return OBSERVED

    class Host(base.Host):
        active_include = None

        def reload(self):
            super().reload()
            private = self.root / 'etc/vpn-platform/seller-links.conf'
            enabled = links.insertion('native') in self.active_site.read_bytes()
            self.active_include = private.read_bytes() if enabled else None

        def confirm(self, enabled):
            if self.site.read_bytes() != self.active_site.read_bytes():
                raise AssertionError('The service did not activate the published site')
            if enabled != (self.active_include is not None):
                raise AssertionError('Wrong seller route state')
            if enabled and self.active_include != renderer.panel(binding, PREVIOUS):
                raise AssertionError('The active seller route changed')

        def test_route(self, current):
            self.calls.append('test_route')
            live = self.active_site.read_bytes()
            selling = links.insertion('native') in live
            self.confirm(selling)
            if live != (links.overlay('native', OBSERVED) if selling else OBSERVED):
                raise AssertionError('Observer route missing')
            if self.fail == 'route':
                raise RuntimeError('Simulated route failure')

    class Fixture(base.Fixture):
        def __init__(self, root):
            super().__init__(root)
            self.host = self.worker.host = Host(root)
            self.worker.nginx = Proxy
            self.worker.seller = (links, renderer)

        def initialize(self):
            super().initialize()
            self.worker.site.write_bytes(STOCK)
            self.host.active_site.write_bytes(STOCK)

        def observer(self, install=True):
            return self.apply(install=install, binding=binding, proof=base.PAIRED)

        def seller(self, action):
            worker = links.Links(self.worker, 'native', binding, renderer)
            before = OBSERVED if self.worker.receipt() else STOCK
            names = PREVIOUS if action == 'enable' else None
            return worker.operate(action, before, 0o644, names, self.host.reload, self.host.confirm)

        def pinned(self):
            paths = [self.worker.state, self.host.database, self.host.log, self.host.runtime,
                     self.root/'etc/vpn-platform/web.env', self.root/'var/lib/vpn-platform/synthetic-customers',
                     self.worker.path(Proxy.RELAY), self.worker.path(base.layout.CONFIG),
                     self.worker.path(base.layout.UNITS / base.layout.TIMER)]
            snapshot = base.snapshot(self.root)
            return {p:snapshot[str(p.relative_to(self.root))] for p in paths}


class Interrupted(BaseException):
    pass


@unittest.skipUnless(LINUX_ROOT, 'Requires isolated Linux root')
class ObserverLinksTests(unittest.TestCase):
    def fresh(self):
        base.recovery.parents(base.SCRATCH)
        tmp = tempfile.TemporaryDirectory(prefix='seller-observer-', dir=base.SCRATCH)
        self.addCleanup(tmp.cleanup)
        f = Fixture(Path(tmp.name))
        f.initialize()
        return f

    def repeat(self, f, enabled, timer, observer):
        expected = links.overlay('native', OBSERVED) if enabled else OBSERVED
        self.assertEqual(f.worker.check_site(), (expected, 0o644))
        self.assertEqual(f.host.active_site.read_bytes(), expected)
        self.assertFalse(os.path.lexists(f.worker.pending))
        receipt = f.worker.receipt()
        self.assertEqual(receipt['phase'], 'ready')
        self.assertEqual(base64.b64decode(receipt['site_before'], validate=True), STOCK)
        self.assertEqual(receipt['site_sha256'], hashlib.sha256(OBSERVED).hexdigest())
        self.assertEqual(receipt['nonce'], json.loads(f.worker.path(base.layout.CONFIG).read_bytes())['nonce'])
        self.assertTrue(base.recovery.inputs(f.root))
        previous = base.snapshot(f.root)
        f.host.calls.clear()
        for install in (False, True):
            result = f.observer(install)
            self.assertEqual(result['status'], 'ready')
            self.assertFalse(result['changed'])
            self.assertEqual((result['timer_active'], result['observer_active']), (timer, observer))
            self.assertEqual(f.seller('check'), dict(enabled=enabled, changed=False))
        self.assertEqual(f.host.calls, ['verify', 'verify'])
        self.assertEqual(base.snapshot(f.root), previous)

    def test_seller_first_and_observer_first_with_owner_timer_choices(self):
        for first in ('observer', 'seller'):
            for timer, observer in ((True, True), (False, True), (False, False)):
                with self.subTest(first=first, timer=timer, observer=observer):
                    f = self.fresh()
                    if first == 'seller':
                        self.assertTrue(f.seller('enable')['changed'])
                        status = f.observer(False)
                        self.assertEqual(status['status'], 'compatible')
                        self.assertFalse(status['changed'])
                    self.assertTrue(f.observer()['changed'])
                    self.assertEqual(f.host.calls.count('start'), 1)
                    self.assertEqual(f.host.calls.count('test_route'), 1)
                    with f.host.database.open('ab') as out:
                        out.write(b'additional synthetic activity\n')
                    with f.host.log.open('ab') as out:
                        out.write(b'pending synthetic request\n')
                    f.host.runtime.write_text(json.dumps(dict(timer=timer, observer=observer)))
                    fixed = f.pinned()
                    if first == 'observer':
                        self.assertTrue(f.seller('enable')['changed'])
                    self.repeat(f, True, timer, observer)
                    self.assertEqual(f.pinned(), fixed)
                    self.assertTrue(f.seller('disable')['changed'])
                    self.repeat(f, False, timer, observer)
                    self.assertEqual(f.pinned(), fixed)

    def test_observer_interruption_retains_seller_route_and_receipt(self):
        for stage in ('marker-created', 'site-written', 'site-reloaded', 'receipt-ready'):
            with self.subTest(stage=stage):
                f = self.fresh()
                f.seller('enable')
                initial = base.snapshot(f.root)

                def stop(here):
                    if here == stage:
                        raise Interrupted()

                f.worker.checkpoint = stop
                with self.assertRaises(Interrupted):
                    f.observer()
                nonce = f.worker.receipt()['nonce']
                self.assertTrue(f.worker.pending.is_file())
                f.worker.checkpoint = lambda here: None
                self.assertEqual(f.observer(False)['status'], 'incomplete')
                self.assertEqual(f.observer()['status'], 'ready')
                self.assertEqual(f.worker.receipt()['nonce'], nonce)
                self.assertEqual(f.host.calls.count('start'), 1)
                self.repeat(f, True, True, True)
                final = base.snapshot(f.root)
                for leaf in ('seller-links.json', 'seller-links.conf'):
                    name = 'etc/vpn-platform/' + leaf
                    self.assertEqual(initial[name], final[name])

    def test_failed_observer_publication_returns_to_working_seller(self):
        f = self.fresh()
        f.seller('enable')
        f.host.fail = 'route'
        with self.assertRaisesRegex(RuntimeError, 'Simulated route failure'):
            f.observer()
        self.assertEqual(f.worker.receipt()['phase'], 'proxy')
        self.assertEqual(f.worker.check_site(), (links.overlay('native', STOCK), 0o644))
        f.host.confirm(True)
        previous = f.pinned()
        f.host.fail = None
        self.assertEqual(f.observer()['status'], 'ready')
        self.repeat(f, True, True, True)
        previous.pop(f.worker.state)
        current = f.pinned()
        current.pop(f.worker.state)
        self.assertEqual(previous, current)

    def test_owner_include_and_incomplete_installations_are_preserved(self):
        for started in (False, True):
            for change in ('private','state','site','foreign','unmanaged'):
                with self.subTest(started=started, change=change):
                    f = self.fresh()
                    if started:
                        f.observer()
                    addon = links.Links(f.worker, 'native', binding, renderer)
                    if change == 'unmanaged':
                        f.worker.site.write_bytes(links.overlay('native', f.worker.site.read_bytes()))
                    else:
                        f.seller('enable')
                        if change == 'private':
                            addon.private.write_bytes(base.FOREIGN)
                        elif change == 'state':
                            addon.state.unlink()
                        elif change == 'site':
                            addon.site.write_bytes(OBSERVED if started else STOCK)
                        else:
                            addon.site.write_bytes(addon.site.read_bytes().replace(
                                links.insertion('native'), b'    include /etc/owner-site.conf;\n'))
                    before = base.snapshot(f.root)
                    for install in (False, True):
                        with self.assertRaises((ValueError, RuntimeError)):
                            f.observer(install)
                        self.assertEqual(base.snapshot(f.root), before)


if __name__ == '__main__':
    unittest.main(verbosity=2)
