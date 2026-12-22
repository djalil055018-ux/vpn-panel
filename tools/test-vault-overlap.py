#!/usr/bin/env python3
"""Offline verification overlap tests. Only lock tests touch a private scratch tree."""
import fcntl
import importlib.util
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('overlap_cli', Path(__file__).with_name('vault.py'))
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


def status(state='inactive', start=1000000, end=3000000, result='success'):
    return (f'LoadState=loaded\nActiveState={state}\nResult={result}\n'
            f'ExecMainStartTimestampMonotonic={start}\nExecMainExitTimestampMonotonic={end}\n').encode()


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.unit = 'pauk-panel-vault-sync.service'
        self.now = 2
        self.pending = []
        self.starts = 0
        for stub in (patch.object(cli.health, 'run', self.run_command),
                     patch.object(cli.time, 'monotonic', lambda: self.now),
                     patch.object(cli.time, 'sleep', self.advance)):
            stub.start()
            self.addCleanup(stub.stop)

    def advance(self, seconds):
        self.now += seconds

    def run_command(self, cmd, action, unit, *args, timeout):
        self.assertEqual((cmd, unit), ('systemctl', self.unit))
        self.assertGreater(timeout, 0)
        if action == 'start':
            self.starts += 1
            return b''
        self.assertEqual(action, 'show')
        return self.pending.pop(0)

    def check(self, *steps, starts=0, failure=None):
        self.pending = list(steps)
        if failure is None:
            self.assertEqual(cli.sync_window(self.unit, 2000000, 3), (1000000, 3000000))
        else:
            with self.assertRaisesRegex(RuntimeError, failure):
                cli.sync_window(self.unit, 2000000, 3)
        self.assertFalse(self.pending)
        self.assertEqual(self.starts, starts)

    def test_idle_sync_runs_once(self):
        self.check(status(start=0, end=0), status(), starts=1)

    def test_running_sync_is_only_observed(self):
        self.unit = 'pauk-bot-vault-sync.service'
        self.check(status('activating', end=0), status('deactivating'), status())

    def test_finished_during_preflight(self):
        self.check(status())

    def test_failure_during_preflight_is_not_restarted(self):
        self.check(status('failed', result='exit-code'), failure='same job')

    def test_disappearing_job_does_not_trigger_a_second_start(self):
        self.check(status('activating', end=0), status(end=1500000), failure='same job')

    def test_idle_start_without_new_completion_fails(self):
        self.check(status(end=1500000), status(end=1500000), starts=1, failure='same job')

    def test_timeout_does_not_start_or_stop_anything(self):
        self.check(*[status('activating', end=0)] * 3, failure='Timed out')

    def test_missing_unit_is_not_started(self):
        self.check(status().replace(b'=loaded', b'=not-found'), failure='unavailable')


class ReceiptTest(unittest.TestCase):
    def setUp(self):
        self.local = dict(state='verified', id='fixture', tables=107, manifest_sha256='0'*64)
        self.receipt = dict(id='fixture', status='verified', tables=107, manifest_sha256='0'*64,
                            encrypted=True, signature_verified=True, source_snapshot_matched=True)
        self.data = dict(id='fixture', status='verified', receipt=self.receipt)

    def check(self, checked=102, **changes):
        with patch.object(cli.time, 'time', return_value=105), patch.object(cli.time, 'monotonic', return_value=5):
            return cli.verified_receipt({**self.data, **changes}, self.local, (1000000, 3000000), checked)

    def test_rechecked_existing_snapshot_is_valid(self):
        self.assertEqual(self.check(already_present=True), self.receipt)

    def test_old_missing_or_future_receipt_is_not_success(self):
        for stamp in (None, 100, 104):
            with self.subTest(stamp=stamp), self.assertRaisesRegex(RuntimeError, 'fresh'):
                self.check(stamp)

    def test_source_has_advanced(self):
        self.local['id'] = 'another'
        with self.assertRaisesRegex(RuntimeError, 'latest'):
            self.check()

    def test_incomplete_or_inconsistent_proof(self):
        for field, value in (('tables', True), ('tables', 89), ('encrypted', 1), ('signature_verified', False),
                             ('source_snapshot_matched', False), ('manifest_sha256', 'f'*64),
                             ('id', 'older'), ('status', 'failed')):
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, 'latest'):
                self.check(receipt={**self.receipt, field: value})
        for item in (dict(status='busy'), dict(id='earlier'), dict(receipt=None)):
            with self.subTest(item=item), self.assertRaisesRegex(RuntimeError, 'latest'):
                self.check(**item)


@unittest.skipUnless(os.geteuid() == 0, 'Requires an isolated Linux root')
class SourceLockTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir='/var/lib')
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.worker = SimpleNamespace(layout='native', root=self.root)
        self.path = self.root/'run/lock/vpn-platform-backup.lock'
        self.path.parent.mkdir(parents=True)
        self.path.touch(mode=0o600)

    def test_wait_for_sender_preserves_inode_and_releases_lock_on_error(self):
        inode = self.path.stat().st_ino
        with self.path.open('rb') as reader:
            fcntl.flock(reader, fcntl.LOCK_SH)
            with patch.object(cli.time, 'sleep', side_effect=lambda _: reader.close()) as pause:
                with self.assertRaisesRegex(ValueError, 'inside'):
                    with cli.verification_lock(self.worker):
                        with self.assertRaises(BlockingIOError):
                            cli.pairs.backup_lock('native', self.root)
                        raise ValueError('inside')
                pause.assert_called_once()
        self.assertEqual(self.path.stat().st_ino, inode)
        os.close(cli.pairs.backup_lock('native', self.root))

    def test_busy_writer_is_never_bypassed(self):
        with self.path.open('rb') as writer:
            fcntl.flock(writer, fcntl.LOCK_EX)
            with self.assertRaisesRegex(RuntimeError, 'busy'):
                with cli.verification_lock(self.worker, timeout=0):
                    self.fail('unexpected entry')
            with self.assertRaises(BlockingIOError):
                cli.pairs.backup_lock('native', self.root)

    def test_missing_commerce_lock_stays_missing(self):
        self.worker.layout = 'commerce'
        commerce = self.root/'var/lib/pauk-bot-backups/.lock'
        commerce.parent.mkdir(parents=True)
        with self.assertRaises(FileNotFoundError):
            with cli.verification_lock(self.worker):
                self.fail('unexpected entry')
        self.assertFalse(commerce.exists())


class PairCheckCliTest(unittest.TestCase):
    """Run the real argument parser and verification_lock with a synthetic sync owner."""

    def invoke(self, layout, action, *, busy=False):
        from contextlib import contextmanager
        from unittest.mock import Mock

        root = Path('/fixture')
        source = Path('/run/lock/vpn-platform-backup.lock' if layout == 'native'
                      else '/var/lib/pauk-bot-backups/.lock')
        self.owner, self.events = 'sync', []
        now = 0

        @contextmanager
        def lock(path):
            if path == source:
                self.events.append('nonblocking')
                raise BlockingIOError('source held')
            self.assertIn(path, (Path('/run/lock/pauk-vault-prepare.lock'),
                                 Path('/run/lock/pauk-vault-pair.lock')))
            yield

        def acquire(kind, directory):
            self.assertEqual((kind, directory), (layout, root))
            self.events.append('acquire')
            if self.owner == 'sync':
                raise BlockingIOError('source held')
            self.assertIsNone(self.owner)
            self.owner = 'cli'
            return 41

        def pause(seconds):
            nonlocal now
            self.assertEqual(self.owner, 'sync')
            self.assertTrue(0 < seconds <= 0.5)
            self.assertNotIn('wait', self.events)
            self.events.append('wait')
            now += 121 if busy else seconds
            if not busy:
                self.owner = None

        def check(stage):
            self.assertEqual(self.owner, 'cli')
            self.events.append(stage)

        def release(fd):
            self.assertEqual(fd, 41)
            check('close')
            self.owner = None

        pair = Mock(layout=layout, root=root)
        pair.check.side_effect = lambda: check('pair')
        health, bootstrap = Mock(), Mock()
        health.worker.return_value.check.side_effect = lambda anchor: check('health')
        bootstrap.Prepare.return_value.check.side_effect = lambda anchor, key: check('prepared')
        clock = SimpleNamespace(monotonic=lambda: now, monotonic_ns=lambda: 0, sleep=pause)
        system = SimpleNamespace(geteuid=lambda: 0, umask=lambda mode: None, close=release,
                                 path=SimpleNamespace(lexists=lambda path: False))
        denied = Mock(side_effect=AssertionError('check must never start or verify a sync'))
        health.run = denied
        with patch.multiple(cli, os=system, time=clock, health=health, bootstrap=bootstrap,
                            pairs=SimpleNamespace(Pair=Mock(return_value=pair), backup_lock=acquire),
                            safety=Mock(lock=lock), sync_window=denied, verify_pair=denied), \
                patch('sys.argv', ['vault.py', action, '--layout', layout]), \
                patch('builtins.print') as output:
            try:
                cli.main()
            finally:
                denied.assert_not_called()
                if self.owner == 'sync':
                    output.assert_not_called()
            output.assert_called_once()
            return cli.json.loads(output.call_args.args[0])

    def test_check_pair_waits_then_checks_under_lock_without_sync(self):
        for layout in ('native', 'commerce'):
            with self.subTest(layout=layout):
                result = self.invoke(layout, 'check-pair')
                self.assertEqual(self.events, ['acquire', 'wait', 'acquire', 'health', 'prepared', 'pair', 'close'])
                self.assertIsNone(self.owner)
                self.assertEqual(result, dict(status='configured', layout=layout, peer_connected=False,
                                              services_activated=True, independent_copy_verified=False))

    def test_check_pair_timeout_preserves_sync_lock(self):
        for layout in ('native', 'commerce'):
            with self.subTest(layout=layout):
                with self.assertRaisesRegex(RuntimeError, 'busy') as failure:
                    self.invoke(layout, 'check-pair', busy=True)
                self.assertIsInstance(failure.exception.__cause__, BlockingIOError)
                self.assertEqual(self.events, ['acquire', 'wait', 'acquire'])
                self.assertEqual(self.owner, 'sync')

    def test_plain_check_keeps_nonblocking_source_lock(self):
        for layout in ('native', 'commerce'):
            with self.subTest(layout=layout):
                with self.assertRaisesRegex(BlockingIOError, 'source held'):
                    self.invoke(layout, 'check')
                self.assertEqual(self.events, ['nonblocking'])
                self.assertEqual(self.owner, 'sync')


if __name__ == '__main__':
    unittest.main()
