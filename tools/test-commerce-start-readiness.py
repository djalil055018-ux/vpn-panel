#!/usr/bin/env python3
"""Exercise native commerce startup without system services, Docker or HTTP."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
from types import ModuleType
import unittest
from unittest.mock import Mock, call, patch


path = Path(__file__).with_name('commerce.py')
spec = importlib.util.spec_from_file_location('commerce_start_tested', path)
installer = importlib.util.module_from_spec(spec)
# The shared Linux updater imports these modules. None are used by the mocks.
stubs = {name: ModuleType(name) for name in ('fcntl', 'grp', 'pwd')} if os.name == 'nt' else {}
with patch.dict(sys.modules, stubs):
    spec.loader.exec_module(installer)


UNIT = 'pauk-commerce.service'
SHOW = ('systemctl', 'show', UNIT, '--all',
        '--property=LoadState,FragmentPath,DropInPaths,ActiveState,SubState,Result')
START = ('systemctl', 'start', UNIT)


def status(active='active', sub='exited', result='success', **overrides):
    fields = dict(Result=result, SubState=sub, LoadState='loaded', DropInPaths='',
                  FragmentPath=str(installer.RUNTIME_UNIT), ActiveState=active)
    fields.update(overrides)
    return ''.join(f'{name}={value}\n' for name, value in fields.items()).encode()


READY = status()
FAILED = status('failed', 'failed', 'exit-code')


class CommerceStartupTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.stdout = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.state = dict(phase='ready', environment_sha256='fixture', image_id='image',
                          nonce='a' * 48, version='2.1.28')
        self.runtime = Mock()
        self.runtime.lock.side_effect = lambda _: contextlib.nullcontext()
        self.runtime.objects.return_value = []
        self.backups = Mock()
        self.calls = []
        self.replies = []
        self.compose = Mock(return_value=b'existing-bot\n')
        self.health = Mock(return_value={'status': 'ok'})
        self.runtime.capture.return_value = {'ownership': 'installation'}
        safety = Mock()
        self.saved = stack.enter_context(patch.object(installer, 'saved_environment', return_value={}))
        safety.read_file.return_value = b'fixture'
        modules = {'installed_commerce_runtime': self.runtime, 'commerce_local_backups': self.backups}
        stack.enter_context(patch.multiple(installer, run=self.run_command, module=lambda name, _: modules[name],
                                          own_project=Mock(), compose=self.compose, save=Mock(),
                                          health=self.health, safety=safety))
        stack.enter_context(patch.object(Path, 'exists', return_value=False))
        stack.enter_context(patch.object(os.path, 'lexists', return_value=False))
        stack.enter_context(patch.object(installer.subprocess, 'run', side_effect=AssertionError('live command')))
        stack.enter_context(patch.object(installer.http.client, 'HTTPConnection',
                                         side_effect=AssertionError('live HTTP')))

    def run_command(self, *args, **kwargs):
        self.calls.append(args)
        if args == SHOW:
            return self.replies.pop(0)
        if args == START:
            self.assertEqual(kwargs, {'timeout': 450})
            return b''
        if args == ('docker', 'inspect', 'existing-bot'):
            return b'[{"Image":"image","Config":{"User":"10001:10001"},"HostConfig":{"ReadonlyRootfs":true}}]'
        if args in (('systemctl', 'daemon-reload'), ('systemctl', 'enable', '--now', UNIT),
                   ('python3', str(installer.ROOT / 'tools/backup-health.py'), 'install', '--layout', 'commerce')):
            return b''
        self.fail(f'Unexpected command {args!r}')

    def test_other_release_is_rejected_before_startup(self):
        for version in ('2.1.26', '2.1.27', '2.1.29', None):
            for phase in ('prepared', 'starting', 'ready'):
                with self.subTest(version=version, phase=phase), self.assertRaisesRegex(RuntimeError, 'release mismatch'):
                    installer.start(dict(self.state, phase=phase, version=version))
        self.state['version'] = '2.1.26'
        with self.assertRaisesRegex(RuntimeError, 'release mismatch'):
            self.run_status()
        self.assertEqual(self.calls, [])
        self.saved.assert_not_called()
        self.compose.assert_not_called()
        self.backups.ensure.assert_not_called()
        installer.save.assert_not_called()
        self.health.assert_not_called()

    def test_bad_credentials_block_direct_start_before_service_changes(self):
        self.saved.side_effect = RuntimeError('invalid saved environment')
        for phase in ('prepared', 'starting', 'ready'):
            with self.subTest(phase=phase), self.assertRaisesRegex(RuntimeError, 'invalid saved environment'):
                installer.start(dict(self.state, phase=phase))
        self.assertEqual(self.calls, [])
        self.compose.assert_not_called()
        self.backups.ensure.assert_not_called()
        installer.save.assert_not_called()

    def test_healthy_unit_needs_no_retry(self):
        self.replies = [READY, READY]
        installer.start(self.state)
        self.assertEqual(json.loads(self.stdout.getvalue())['status'], 'ready')
        self.assertNotIn(START, self.calls)
        self.assertEqual(self.calls[-1], SHOW)
        self.assertFalse(self.replies)

    def run_status(self):
        installer.safety.lock.return_value = contextlib.nullcontext()
        with patch.object(installer, 'private_json', return_value=self.state), \
                patch.object(sys, 'argv', ['commerce.py', 'status']), \
                patch.object(os, 'geteuid', return_value=0, create=True), patch.object(os, 'umask'):
            installer.main()

    def test_status_checks_healthy_unit_without_changing_it(self):
        self.replies = [READY]
        self.run_status()
        self.assertEqual(self.calls, [SHOW])
        self.assertTrue(json.loads(self.stdout.getvalue())['healthy'])
        self.health.assert_called_once_with(self.state)

    def test_status_refuses_failed_unit_even_with_healthy_http(self):
        self.replies = [FAILED]
        with self.assertRaises(RuntimeError):
            self.run_status()
        self.assertEqual(self.calls, [SHOW])
        self.assertEqual(self.stdout.getvalue(), '')
        self.health.assert_called_once_with(self.state)

    def test_delayed_boot_recovers_only_the_bound_unit(self):
        self.replies = [FAILED, READY, READY]
        installer.start(self.state)
        self.assertEqual(json.loads(self.stdout.getvalue())['status'], 'ready')
        self.assertEqual([cmd for cmd in self.calls if cmd in (SHOW, START)], [SHOW, START, SHOW, SHOW])
        self.assertEqual(self.compose.call_args_list, [call(self.state, 'ps', '-aq', 'bot')])
        self.runtime.start.assert_called_once_with(self.runtime.capture.return_value)
        self.health.assert_called_once_with(self.state)

    def test_failed_retry_never_reports_ready(self):
        self.replies = [FAILED, FAILED]
        with self.assertRaises(RuntimeError):
            installer.start(self.state)
        self.assertEqual(self.calls.count(START), 1)
        self.backups.ensure.assert_not_called()
        self.assertEqual(self.stdout.getvalue(), '')

    def test_failure_during_backups_cannot_print_ready_or_start_again(self):
        self.replies = [FAILED, READY, FAILED]
        with self.assertRaises(RuntimeError):
            installer.start(self.state)
        self.assertEqual(self.calls.count(START), 1)
        self.health.assert_called_once_with(self.state)
        self.assertEqual(self.backups.ensure.call_count, 2)
        self.assertEqual(self.stdout.getvalue(), '')

    def test_only_loaded_owned_successfully_exited_unit_is_ready(self):
        for response in (status(sub='running'), status(result='timeout'), status(LoadState='not-found'),
                         status('failed', 'failed', 'exit-code', FragmentPath='/other.service'),
                         status('inactive', 'dead', DropInPaths='/other.conf'),
                         b'ActiveState=active\nSubState=exited\n', READY + b'Result=success\n'):
            with self.subTest(response=response):
                self.replies = [response]
                with self.assertRaises(RuntimeError):
                    installer.confirm_runtime_unit(retry=True)
        self.assertNotIn(START, self.calls)


if __name__ == '__main__':
    unittest.main(verbosity=2)
