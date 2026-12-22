#!/usr/bin/env python3
"""Offline seller-links CLI tests. No system libraries, sockets or services are used."""
from contextlib import contextmanager, redirect_stdout, ExitStack
import importlib.util
from io import StringIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, call, patch, sentinel


spec = importlib.util.spec_from_file_location('seller_command', Path(__file__).with_name('seller-links.py'))
cmd = importlib.util.module_from_spec(spec)
with patch.object(sys, 'dont_write_bytecode', True):
    spec.loader.exec_module(cmd)
    state = cmd.support('seller_link_state')

BINDING = NS(panel_origin='https://panel.example.test', panel_host='panel.example.test',
             subscription_host='current.example.test', commerce_origin='https://shop.example.test',
             site=b'fixture', mode=0o644)


class ScheduledBackup(unittest.TestCase):
    def test_waits_for_a_running_transfer_only(self):
        vault = Mock()
        vault.backup_lock.side_effect = [BlockingIOError(), BlockingIOError(), sentinel.fd]
        with patch.object(state, 'time', NS(monotonic=Mock(side_effect=[10, 10.1, 10.6]), sleep=Mock())) as clock:
            self.assertIs(state.wait_for_backup(lambda: vault.backup_lock('native')), sentinel.fd)
            self.assertEqual(clock.sleep.call_args_list, [call(.5), call(.5)])
        self.assertEqual(vault.backup_lock.call_args_list, [call('native')]*3)

    def test_bounded_wait_and_immediate_other_errors(self):
        for error, attempts in ((BlockingIOError, 2), (PermissionError, 1), (ValueError, 1)):
            with self.subTest(error=error):
                vault = Mock()
                vault.backup_lock.side_effect = error
                with patch.object(state, 'time', NS(monotonic=Mock(side_effect=[0, .75, 1]), sleep=Mock())) as clock:
                    with self.assertRaises(error):
                        state.wait_for_backup(lambda: vault.backup_lock('commerce'), timeout=1)
                    self.assertEqual(vault.backup_lock.call_count, attempts)
                    self.assertEqual(clock.sleep.call_args_list, [call(.25)] if attempts == 2 else [])


    def test_only_context_entry_retries_and_work_runs_once(self):
        events = []
        @contextmanager
        def lock():
            events.append('enter')
            try:
                if len(events) == 1:
                    raise BlockingIOError()
                yield
            finally:
                events.append('close')
        with patch.object(state, 'time', NS(monotonic=lambda: 0, sleep=Mock())):
            with self.assertRaisesRegex(BlockingIOError, 'inside'):
                with ExitStack() as locks:
                    state.wait_for_backup(lambda: locks.enter_context(lock()))
                    events.append('work')
                    raise BlockingIOError('inside')
        self.assertEqual(events, ['enter', 'close', 'enter', 'work', 'close'])


class Routes(unittest.TestCase):
    def setUp(self):
        self.connect = Mock()
        self.https = Mock()
        self.sleep = Mock()
        patches = patch.multiple(cmd,
            http=NS(client=NS(HTTPSConnection=self.https, HTTPException=cmd.http.client.HTTPException)),
            ssl=NS(create_default_context=Mock(return_value=sentinel.trust)),
            socket=NS(create_connection=self.connect),
            time=NS(monotonic=Mock(return_value=10), sleep=self.sleep))
        patches.start()
        self.addCleanup(patches.stop)

    def reply(self, marker, status=204, body=b''):
        conn = Mock()
        response = conn.getresponse.return_value
        response.status = status
        response.getheader.return_value = marker
        response.read.return_value = body
        return conn

    def assert_probe(self, conn, host):
        conn.request.assert_called_once_with('GET', '/s/', headers={
            'Host': host, 'Connection': 'close', 'User-Agent': 'PAUK-Health'})
        conn.getresponse.return_value.getheader.assert_called_once_with('X-Pauk-Seller-Route')
        conn.close.assert_called_once_with()
        self.connect.reset_mock()
        conn._create_connection((host, 443))
        self.connect.assert_called_once_with(('127.0.0.1', 443), timeout=4)

    def test_confirm_shop_current_and_distinct_previous_hosts(self):
        previous = ['z.example.test', 'a.example.test', 'z.example.test',
                    BINDING.panel_host, BINDING.subscription_host]
        hosts = ['shop.example.test', BINDING.subscription_host, 'a.example.test',
                 BINDING.panel_host, 'z.example.test']
        connections = [self.reply(m) for m in ['shop', 'current', 'legacy', 'legacy', 'legacy']]
        self.https.side_effect = connections
        cmd.confirm(BINDING, 'commerce', None, True)
        cmd.confirm(BINDING, 'native', previous, True)
        self.assertEqual(self.https.call_args_list, [
            call(host, 443, timeout=4, context=sentinel.trust)
            for host in ['shop.example.test'] + [BINDING.panel_host] * 4])
        for conn, host in zip(connections, hosts):
            self.assert_probe(conn, host)
            conn.getresponse.return_value.read.assert_called_once_with(1)
        self.sleep.assert_not_called()

    def test_disabled_has_no_route_marker(self):
        for role, host in [('native', BINDING.panel_host), ('commerce', 'shop.example.test')]:
            with self.subTest(role=role):
                conn = self.reply(None, 404)
                self.https.side_effect = [conn]
                cmd.confirm(BINDING, role, [], False)
                self.assert_probe(conn, host)

    def test_wrong_marker_status_or_body_does_not_confirm(self):
        for expected, marker, status, body in [
            ('shop', 'current', 204, b''), ('current', 'legacy', 204, b''),
            ('legacy', None, 204, b''), ('current', 'current', 200, b''),
            ('shop', 'shop', 204, b'x'), (None, 'shop', 204, b''), (None, None, 503, b'')]:
            with self.subTest(expected=expected, marker=marker, status=status, body=body):
                conn = self.reply(marker, status, body)
                self.https.side_effect = [conn]
                with self.assertRaises(RuntimeError):
                    cmd.route(BINDING.panel_origin, BINDING.panel_host, expected, timeout=0)
                self.assert_probe(conn, BINDING.panel_host)
        self.sleep.assert_not_called()


class Command(unittest.TestCase):
    @contextmanager
    def lock(self, name):
        self.assertNotIn(name, self.locks)
        self.locks.append(name)
        try:
            yield
        finally:
            self.assertEqual(self.locks.pop(), name)

    def backup_lock(self, role):
        self.assertEqual(role, self.role)
        self.assertNotIn('backup', self.locks)
        self.locks.append('backup')
        return sentinel.fd

    def close(self, fd):
        self.assertIs(fd, sentinel.fd)
        self.assertEqual(self.locks.pop(), 'backup')

    def start(self, *args, timeout):
        self.assertEqual(self.locks, ['installer'])
        self.assertEqual(args, ('systemctl', 'start', self.service))
        self.assertEqual(timeout, 1850 if self.role == 'native' else 950)
        self.events.append('start')
        if self.outcome == 'failed':
            raise OSError('simulated unavailable service')
        if self.outcome == 'saved':
            self.saved = self.names

    def covered(self, io, collector, links, expected):
        self.assertIs(io, self.io)
        self.assertIs(collector, sentinel.collector)
        self.assertIs(links, self.links)
        self.assertEqual(expected, {'names': self.names})
        self.assertIn(self.locks, [self.source_locks, ['installer', 'backup']])
        self.events.append('covered')
        if self.saved == self.names:
            return dict(recovery_copy='fixture', covered_files=3)
        return None

    def operate(self, action, site, mode, requested, reload, verify):
        self.assertEqual(self.locks, self.source_locks)
        if self.role == 'commerce' or action != 'enable':
            self.assertIsNone(requested)
        self.assertEqual((site, mode), (BINDING.site, BINDING.mode))
        self.events.append(action)
        before = self.names
        if action == 'enable':
            self.names = requested or []
        elif action == 'disable':
            self.names = None
        if before != self.names:
            reload()
        verify(self.names is not None)
        return dict(changed=before != self.names)

    @contextmanager
    def fixture(self, role):
        self.role = role
        self.names = None
        self.saved = None
        self.locks, self.events = [], []
        native = role == 'native'
        self.source_locks = ['installer', 'backup'] if native else ['installer', 'runtime', 'backup']
        self.service = 'vpn-platform-managed-backup.service' if native else 'pauk-commerce-backup.service'
        self.io = NS(host=NS(reload=Mock()))
        self.links = NS(profile=lambda: self.names, operate=self.operate,
                        private='private', actual=lambda path: self.names,
                        parts=lambda names: {'private': names},
                        baseline=lambda site, mode, names: {'names': names}, assert_files=Mock())
        modules = {
            'seller_link_state': NS(FENCES={role: 'fixture'}, Links=Mock(return_value=self.links),
                                    wait_for_backup=state.wait_for_backup),
            'seller_link_shop': NS(resolve=Mock(return_value=BINDING)),
            'seller_link_nginx': sentinel.renderer,
            'seller_link_backup': NS(covered=self.covered),
            'backup_health': sentinel.collector,
            'vault_pair': NS(backup_lock=self.backup_lock),
        }
        health = NS(run=self.start, anchor=Mock(),
                    safety=NS(lock=lambda path: self.lock('installer')),
                    runtime=NS(lock=lambda name: self.lock('runtime')))
        tools = {'backup-health': health, 'commerce': sentinel.shop}
        fake_os = NS(close=self.close, path=NS(lexists=lambda path: False),
                     geteuid=lambda: 0, umask=Mock())
        self.confirm = Mock()
        with patch.multiple(cmd, sources=Mock(), support=modules.__getitem__, tool=tools.__getitem__,
                            controller=Mock(return_value=self.io), os=fake_os, confirm=self.confirm,
                            native_site=Mock(return_value=(BINDING, BINDING.site, BINDING.mode))):
            yield

    def invoke(self, action, *options, required=False):
        self.events.clear()
        output = StringIO()
        argv = ['seller-links.py', action, '--layout', self.role, *options]
        with patch.object(sys, 'argv', argv), redirect_stdout(output):
            if required:
                with self.assertRaises(SystemExit) as exc:
                    cmd.main()
                self.assertEqual(exc.exception.code, 2)
            else:
                cmd.main()
        self.assertEqual(self.locks, [])
        data = json.loads(output.getvalue())
        self.assertEqual(data['layout'], self.role)
        self.assertEqual(data['status'], 'backup-required' if required else 'ready')
        self.assertEqual(data['recovery_copy'], None if required else 'fixture')
        return data

    def test_shop_repeat_does_not_pass_previous_host_arguments(self):
        with self.fixture('commerce'):
            self.outcome = 'saved'
            self.assertTrue(self.invoke('enable')['changed'])
            self.assertFalse(self.invoke('enable')['changed'])
            self.io.host.reload.assert_called_once_with()
            self.assertEqual(self.events, ['enable', 'covered'])

    def test_retry_after_failed_job_or_uncovered_archive(self):
        for role in ['native', 'commerce']:
            for outcome in ['failed', 'stale']:
                with self.subTest(role=role, outcome=outcome), self.fixture(role):
                    self.outcome = outcome
                    options = ['--previous-host', 'old.example.test'] if role == 'native' else []
                    self.assertTrue(self.invoke('enable', *options, required=True)['changed'])
                    self.assertEqual(self.events, ['enable', 'start'] + (['covered'] if outcome == 'stale' else []))
                    self.assertFalse(self.invoke('check', required=True)['changed'])
                    self.assertEqual(self.events, ['check', 'covered'])
                    self.outcome = 'saved'
                    retry = self.invoke('enable')
                    self.assertFalse(retry['changed'])
                    self.assertEqual(self.events, ['enable', 'covered', 'start', 'covered'])
                    if role == 'native':
                        self.assertEqual(retry['previous_hosts'], ['old.example.test'])
                        self.confirm.assert_called_with(BINDING, role, ['old.example.test'], True)
                    self.assertFalse(self.invoke('enable')['changed'])
                    self.assertEqual(self.events, ['enable', 'covered'])
                    self.io.host.reload.assert_called_once_with()
                    self.assertTrue(self.invoke('disable')['changed'])
                    self.assertEqual(self.events, ['disable', 'start', 'covered'])
                    self.assertEqual(self.io.host.reload.call_count, 2)


if __name__ == '__main__':
    unittest.main()
