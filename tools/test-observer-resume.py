#!/usr/bin/env python3
"""Resume only the unfinished first activation. No actual host units are touched."""
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, call

spec = spec_from_file_location('observer_setup_fixtures', Path(__file__).with_name('test-observer-setup.py'))
base = module_from_spec(spec)
spec.loader.exec_module(base)
host = base.module('observer_host')
timer, service, publisher = base.layout.TIMER, base.layout.SERVICE, base.layout.PUBLISHER


class Activation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        layout = SimpleNamespace(STATE=Path(tmp.name), TIMER=timer, SERVICE=service, PUBLISHER=publisher)
        self.worker = host.Panel(layout, base.recovery, None, None)
        self.db = layout.STATE/'activity.sqlite3'
        self.db.write_bytes(b'SQLite format 3\0' + b'fixture')
        self.db.chmod(0o640)
        self.worker.storage = lambda: SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid())
        self.states = {u: dict(ActiveState='active', UnitFileState='enabled') for u in (timer, service)}
        self.worker.system = lambda: self.states
        self.worker.wait = lambda *a, **k: None
        self.worker.test_route = lambda *a: None
        mock = patch.object(host, 'command')
        self.command = mock.start()
        self.addCleanup(mock.stop)
        self.refresh = call('systemctl', 'start', publisher, timeout=120)

    def test_expired_mapping_refreshed_without_restart(self):
        self.worker.resume_activation()
        self.assertEqual(self.command.call_args_list, [self.refresh])

    def test_only_stopped_enabled_timer_is_started(self):
        self.states[timer]['ActiveState'] = 'inactive'
        self.worker.resume_activation()
        self.assertEqual(self.command.call_args_list, [self.refresh, call('systemctl','start',timer,timeout=150)])

    def test_only_disabled_timer_is_enabled(self):
        self.states[timer]['UnitFileState'] = 'disabled'
        with self.assertRaises(host.HostError):
            self.worker.verify(base.BINDING, require_active=True)
        self.worker.resume_activation()
        self.assertEqual(self.command.call_args_list, [self.refresh, call('systemctl','enable',timer,timeout=150)])

    def test_mixed_partial_activation(self):
        self.states[timer]['UnitFileState'] = 'disabled'
        self.states[service]['ActiveState'] = 'failed'
        self.worker.resume_activation()
        self.assertEqual(self.command.call_args_list, [
            self.refresh, call('systemctl','enable',timer,timeout=150), call('systemctl','start',service,timeout=150)])

    def test_post_install_pauses_do_not_refresh_or_change_units(self):
        self.states[timer] = dict(ActiveState='inactive', UnitFileState='disabled')
        self.assertEqual(self.worker.verify(base.BINDING, require_active=False), dict(observer=True, timer=False))
        self.command.assert_not_called()

    def test_unavailable_or_transitioning_units_do_not_change_anything(self):
        for state, enabled in [('activating','enabled'),('deactivating','enabled'),('inactive','masked'),
                               ('inactive','enabled-runtime')]:
            self.states[timer] = dict(ActiveState=state, UnitFileState=enabled)
            with self.subTest(state=state, enabled=enabled), self.assertRaises(host.HostError):
                self.worker.resume_activation()
        self.command.assert_not_called()

    def test_deleted_or_empty_database_is_never_reinitialized(self):
        self.db.unlink()
        with self.assertRaises(FileNotFoundError):
            self.worker.resume_activation()
        self.assertFalse(self.db.exists())
        self.db.write_bytes(b'unknown data')
        self.db.chmod(0o640)
        with self.assertRaises(host.HostError):
            self.worker.resume_activation()
        self.assertEqual(self.db.read_bytes(), b'unknown data')
        self.command.assert_not_called()

    def test_refresh_error_keeps_units_paused(self):
        self.states[timer] = dict(ActiveState='inactive', UnitFileState='disabled')
        self.command.side_effect = host.HostError('publication failed')
        with self.assertRaises(host.HostError):
            self.worker.resume_activation()
        self.assertEqual(self.command.call_args_list, [self.refresh])


@unittest.skipUnless(os.geteuid() == 0, 'Requires isolated Linux root')
class Resume(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=base.SCRATCH)
        self.addCleanup(tmp.cleanup)
        self.f = base.Fixture(Path(tmp.name))
        self.f.initialize()

    def interrupt(self, stage):
        def stop(label):
            if label == stage:
                raise base.Stopped()
        self.f.worker.checkpoint = stop
        with self.assertRaises(base.Stopped):
            self.f.apply()
        self.f = base.Fixture(self.f.root)

    def test_check_is_read_only_and_install_resumes_only_once(self):
        self.interrupt('receipt-proxy')
        before = base.snapshot(self.f.root)
        self.assertEqual(self.f.apply(install=False)['status'], 'incomplete')
        self.assertEqual(base.snapshot(self.f.root), before)
        self.assertEqual(self.f.host.calls, [])
        self.assertTrue(self.f.apply()['changed'])
        self.assertFalse(self.f.apply()['changed'])
        self.assertEqual(self.f.host.calls.count('resume_activation'), 1)
        self.assertNotIn('start', self.f.host.calls)

    def test_ready_with_marker_keeps_manual_pause(self):
        self.interrupt('receipt-ready')
        base.write(self.f.host.runtime, b'{"observer":true,"timer":false}')
        self.assertFalse(self.f.apply()['timer_active'])
        self.assertNotIn('resume_activation', self.f.host.calls)
        self.assertNotIn('start', self.f.host.calls)

    def test_failed_map_refresh_does_not_replace_proxy_or_erase_history(self):
        self.interrupt('receipt-proxy')
        before = base.snapshot(self.f.root)
        with patch.object(self.f.host, 'resume_activation', side_effect=host.HostError('map')):
            with self.assertRaises(host.HostError):
                self.f.apply()
        self.assertEqual(base.snapshot(self.f.root), before)
        self.assertEqual(self.f.apply()['status'], 'ready')

    def test_new_install_never_runs_the_resume_path(self):
        self.assertEqual(self.f.apply()['status'], 'ready')
        self.assertNotIn('resume_activation', self.f.host.calls)


if __name__ == '__main__':
    unittest.main()
