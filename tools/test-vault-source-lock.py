#!/usr/bin/env python3
"""Real native sender locks and synthetic checkpoints in an isolated Linux guest."""
import fcntl
import hashlib
import importlib.util
import os
from pathlib import Path
import signal
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('sender_under_test',
    ROOT / 'distribution/0.12.113/backup/vault-panel/send.py')
sender = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sender)


class Deadline(Exception):
    pass


def expired(*_):
    raise Deadline("Unexpected wait while opening the source guard")


@unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid() == 0, 'Requires isolated Linux Root')
class SourceLockTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(sender.NATIVE_LOCK, '/run/lock/vpn-platform-backup.lock')
        temp = tempfile.TemporaryDirectory(prefix='pauk-lock-test-', dir='/var/lib')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / sender.NATIVE_LOCK.lstrip('/')
        self.path.parent.mkdir(parents=True, mode=0o700)
        redirect = patch.object(sender, 'NATIVE_LOCK', str(self.path))
        redirect.start()
        self.addCleanup(redirect.stop)
        self.config = dict(native_lock=str(self.path), backup_root=str(self.root / 'backups'),
                           state=str(self.root / 'sender'))
        (self.root / 'backups').mkdir(mode=0o700)
        previous = signal.signal(signal.SIGALRM, expired)
        self.addCleanup(signal.signal, signal.SIGALRM, previous)
        signal.alarm(5)
        self.addCleanup(signal.alarm, 0)

    def test_cold_start_creates_only_root_lock_and_preserves_existing_inode(self):
        self.path.parent.chmod(0o1777)
        with self.assertRaisesRegex(ValueError, 'No verified checkpoint'):
            sender.synchronize(self.config)
        info = self.path.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual((info.st_uid, info.st_nlink, stat.S_IMODE(info.st_mode)), (0, 1, 0o600))
        self.path.write_bytes(b'preserve guard')
        fd = sender.open_source_lock(str(self.path))
        try:
            self.assertEqual(os.fstat(fd).st_ino, info.st_ino)
            self.assertFalse(os.get_inheritable(fd))
            self.assertTrue(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK)
        finally:
            os.close(fd)
        self.assertEqual(self.path.read_bytes(), b'preserve guard')

    def test_other_lock_is_never_created_and_noncanonical_names_are_refused(self):
        alternate = self.root / 'vpn-platform-backup.lock'
        with self.assertRaises(FileNotFoundError):
            sender.open_source_lock(str(alternate))
        self.assertFalse(alternate.exists())
        alternate.touch(mode=0o600)
        os.close(sender.open_source_lock(str(alternate)))
        for value in ('guard', str(self.path.parent) + '/../lock/' + self.path.name,
                      str(self.path.parent) + '//' + self.path.name, '/' + str(self.path)):
            with self.subTest(path=value), self.assertRaises(ValueError):
                sender.open_source_lock(value)
        self.assertFalse(self.path.exists())
        self.path.parent.chmod(0o1777)
        other = self.path.with_name('other.lock')
        other.touch(mode=0o600)
        with self.assertRaises(ValueError):
            sender.open_source_lock(str(other))

    def test_parent_permissions_owner_and_redirect_are_checked_before_creation(self):
        for parent, mode in [(self.path.parent, 0o777), (self.root / 'run', 0o1777)]:
            parent.chmod(mode)
            with self.assertRaises(ValueError):
                sender.open_source_lock(str(self.path))
            self.assertFalse(self.path.exists())
            parent.chmod(0o700)
        os.chown(self.path.parent, 65534, -1)
        with self.assertRaises(ValueError):
            sender.open_source_lock(str(self.path))
        self.assertFalse(self.path.exists())
        self.path.parent.rmdir()
        self.path.parent.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            sender.open_source_lock(str(self.path))
        self.assertFalse((self.root / self.path.name).exists())

    def test_links_fifo_foreign_owner_and_writable_guard_are_refused(self):
        target = self.root / 'target'
        target.write_bytes(b'unchanged')
        target.chmod(0o600)
        self.path.symlink_to(target)
        with self.assertRaises(OSError):
            sender.open_source_lock(str(self.path))
        self.path.unlink()
        os.link(target, self.path)
        with self.assertRaises(ValueError):
            sender.open_source_lock(str(self.path))
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        with self.assertRaises(ValueError):
            sender.open_source_lock(str(self.path))
        self.path.unlink()
        self.path.touch(mode=0o600)
        self.path.chmod(0o660)
        with self.assertRaises(ValueError):
            sender.open_source_lock(str(self.path))
        self.path.chmod(0o600)
        os.chown(self.path, 65534, -1)
        with self.assertRaises(ValueError):
            sender.open_source_lock(str(self.path))
        self.assertEqual(target.read_bytes(), b'unchanged')

    def test_sender_holds_shared_lock_until_checkpoint_is_checked_then_releases(self):
        checkpoint = self.root / 'backups/20261122T170000Z-aabbccdd'
        checkpoint.mkdir(mode=0o700)
        raw = b'fixture'
        (checkpoint / 'manifest.json').write_bytes(raw)
        manifest = {'status': 'verified', 'id': checkpoint.name}

        def status(config, operation):
            self.assertEqual(operation, ['status-v1', checkpoint.name])
            with self.path.open('rb') as guard:
                fcntl.flock(guard, fcntl.LOCK_SH | fcntl.LOCK_NB)
                fcntl.flock(guard, fcntl.LOCK_UN)
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return {**manifest, 'manifest_sha256': hashlib.sha256(raw).hexdigest()}

        with patch.object(sender.native, 'manifest', return_value=manifest), patch.object(sender, 'rpc', status):
            result = sender.synchronize(self.config)
        self.assertTrue(result['already_present'])
        with self.path.open('rb') as guard:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_active_writer_blocks_sender_without_replacing_lock_or_leaking_descriptors(self):
        self.path.touch(mode=0o600)
        with self.path.open('rb') as guard:
            fcntl.flock(guard, fcntl.LOCK_EX)
            signal.setitimer(signal.ITIMER_REAL, 0.25)
            with self.assertRaises(Deadline):
                sender.synchronize(self.config)
            self.assertEqual(os.fstat(guard.fileno()).st_ino, self.path.stat().st_ino)
        signal.alarm(5)
        with self.assertRaisesRegex(ValueError, 'No verified checkpoint'):
            sender.synchronize(self.config)
        with self.path.open('rb') as guard:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)


if __name__ == '__main__':
    unittest.main(verbosity=2)
