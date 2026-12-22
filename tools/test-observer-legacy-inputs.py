#!/usr/bin/env python3
"""Exercise legacy byte capture on a disposable Linux directory only."""
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SOURCE = (Path(__file__).resolve().parents[1] /
          'distribution/0.12.113/support/observer_legacy_inputs.py')
spec = importlib.util.spec_from_file_location('fixture_legacy_inputs', SOURCE)
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)
ERRORS = (ValueError, OSError)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Requires Linux root')
class Capture(unittest.TestCase):
    def setUp(self):
        import pwd
        self.addCleanup(os.umask, os.umask(0o077))
        self.worker = pwd.getpwnam('nobody')
        self.web = pwd.getpwnam('www-data')
        base = Path(os.environ.get('PAUK_TEST_BASE', '/var/lib/pauk-observer-tests'))
        self.assertTrue(base.is_absolute() and base.resolve() == base)
        for parent in reversed(base.parents):
            self.assertEqual(parent.stat().st_uid, 0)
            self.assertFalse(parent.stat().st_mode & 0o022)
        base.mkdir(mode=0o700, exist_ok=True)
        self.assertEqual(base.stat().st_uid, 0)
        self.assertFalse(base.stat().st_mode & 0o022)
        tmp = tempfile.TemporaryDirectory(dir=base)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / 'var/lib/pauk-subscription-activity'
        self.logs = self.root / 'var/log/pauk-subscription-activity'
        self.target = self.root / 'copy'
        self.target.mkdir(mode=0o700)
        for directory, uid in ((self.state, self.worker.pw_uid), (self.logs, 0)):
            directory.mkdir(parents=True)
            os.chown(directory, uid, self.worker.pw_gid)
            directory.chmod(0o750)
        # Deliberately opaque input. This step must never open a SQLite connection.
        self.db = self.write(self.state / 'activity.sqlite3', b'old-db', self.worker.pw_uid)
        self.mapping = self.write(self.state / 'accounts.json', b'{"accounts":{}}', 0)
        self.event = self.write(self.logs / 'events.log', b'new\n', self.web.pw_uid)
        self.previous = self.write(self.logs / 'events.log.1', b'first\n', 0)
        self.wal = self.state / 'activity.sqlite3-wal'
        self.shm = self.state / 'activity.sqlite3-shm'
        self.inputs = self.reader()

    def reader(self):
        return legacy.Inputs(self.state, self.logs, self.worker, nginx_uid=self.web.pw_uid)

    def write(self, path, data, uid, mode=0o640):
        with path.open('xb') as f:
            f.write(data)
        os.chown(path, uid, self.worker.pw_gid)
        path.chmod(mode)
        return path

    def test_exact_bytes_permissions_and_reproducibility(self):
        self.write(self.wal, b'wal', self.worker.pw_uid, 0o600)
        self.write(self.shm, b'shared-memory', self.worker.pw_uid)
        expected = {p.name: p.read_bytes() for p in (self.db, self.mapping, self.wal)}
        expected.update({'logs/events.log': b'new\n', 'logs/events.log.1': b'first\n'})
        digests = {name: sha256(value).hexdigest() for name, value in expected.items()}
        encoded = json.dumps(digests, sort_keys=True, separators=(',', ':')).encode()
        signature = self.inputs.capture(self.target)
        self.assertEqual(signature, sha256(encoded).hexdigest())
        self.assertEqual(self.inputs.digests, digests)
        self.assertEqual({p.relative_to(self.target).as_posix() for p in self.target.rglob('*')},
                         set(expected) | {'logs'})
        for name, raw in expected.items():
            path = self.target / name
            info = path.lstat()
            self.assertEqual((info.st_uid, info.st_gid, info.st_nlink, stat.S_IMODE(info.st_mode)),
                             (0, 0, 1, 0o600))
            self.assertEqual(path.read_bytes(), raw)
        for folder in (self.target, self.target / 'logs'):
            info = folder.lstat()
            self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 0, 0o700))
        self.inputs.digests.clear()
        self.assertEqual(self.inputs.digests, digests)
        self.inputs.confirm()
        second = self.root / 'another'
        second.mkdir(mode=0o700)
        self.assertEqual(self.reader().capture(second), signature)
        self.inputs.confirm()

    def test_changed_bytes_with_same_length_and_mtime(self):
        self.inputs.capture(self.target)
        before = self.db.stat()
        self.db.write_bytes(b'new-db')
        os.utime(self.db, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaises(ERRORS):
            self.inputs.confirm()
        self.assertEqual((self.target / self.db.name).read_bytes(), b'old-db')

    def test_new_inode_with_identical_data(self):
        self.inputs.capture(self.target)
        replacement = self.write(self.root / 'replacement', self.mapping.read_bytes(), 0)
        replacement.replace(self.mapping)
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_changed_metadata(self):
        self.inputs.capture(self.target)
        before = self.event.stat()
        os.utime(self.event, ns=(before.st_atime_ns, before.st_mtime_ns - 1_000_000_000))
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_empty_event_then_append(self):
        self.event.write_bytes(b'')
        self.inputs.capture(self.target)
        self.assertEqual((self.target / 'logs/events.log').read_bytes(), b'')
        with self.event.open('ab') as log:
            log.write(b'newer\n')
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_rotation_and_recreation(self):
        self.inputs.capture(self.target)
        self.event.replace(self.previous)
        self.write(self.event, b'', 0)
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_new_rotation_during_capture(self):
        transfer = legacy._transfer

        def append_rotation(*args):
            result = transfer(*args)
            if args[1] == self.event.name:
                self.write(self.logs / 'events.log.2', b'other\n', 0)
            return result

        with patch.object(legacy, '_transfer', append_rotation):
            with self.assertRaises(ERRORS):
                self.inputs.capture(self.target)
        self.assertEqual(self.inputs.digests, {})

    def test_wal_appearance(self):
        self.inputs.capture(self.target)
        self.write(self.wal, b'wal', self.worker.pw_uid)
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_wal_disappearance(self):
        self.write(self.wal, b'', self.worker.pw_uid)
        self.inputs.capture(self.target)
        self.assertTrue((self.target / self.wal.name).is_file())
        self.wal.unlink()
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_wal_changed(self):
        self.write(self.wal, b'wal', self.worker.pw_uid)
        self.inputs.capture(self.target)
        self.wal.write_bytes(b'new wal')
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_unused_shm_is_ignored_but_must_be_regular(self):
        self.write(self.shm, b'before', self.worker.pw_uid)
        self.inputs.capture(self.target)
        self.shm.write_bytes(b'after')
        self.inputs.confirm()
        self.shm.unlink()
        self.inputs.confirm()
        self.shm.symlink_to(self.root / 'missing')
        with self.assertRaises(ERRORS):
            self.inputs.confirm()
        self.assertFalse((self.target / self.shm.name).exists())

    def test_unexpected_files_and_sidecars(self):
        for path in (self.state / 'activity.sqlite3-journal', self.state / 'accounts.json.tmp',
                     self.logs / 'events.log.1.gz', self.logs / 'events.log.16'):
            with self.subTest(path=path.name):
                self.write(path, b'extra', self.worker.pw_uid)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                path.unlink()
        self.assertFalse(list(self.target.iterdir()))

    def test_source_links_and_missing_files(self):
        self.wal.symlink_to(self.root / 'missing')
        with self.assertRaises(ERRORS):
            self.inputs.capture(self.target)
        self.wal.unlink()
        os.link(self.mapping, self.root / 'copy-map')
        with self.assertRaises(ERRORS):
            self.inputs.capture(self.target)
        (self.root / 'copy-map').unlink()
        self.event.unlink()
        with self.assertRaises(ERRORS):
            self.inputs.capture(self.target)
        self.event.symlink_to(self.previous)
        with self.assertRaises(ERRORS):
            self.inputs.capture(self.target)
        self.assertFalse(list(self.target.iterdir()))

    def test_ownership_and_mode(self):
        for path in (self.state, self.logs, self.mapping, self.db, self.event, self.target):
            with self.subTest(path=path.name):
                old = path.stat()
                path.chmod(stat.S_IMODE(old.st_mode) | 0o002)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                path.chmod(stat.S_IMODE(old.st_mode))
                os.chown(path, self.worker.pw_uid if old.st_uid == 0 else self.web.pw_uid, 0)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                os.chown(path, old.st_uid, old.st_gid)
        self.assertFalse(list(self.target.iterdir()))

    def test_syslog_exception_scoped_to_log_parent(self):
        import grp
        self.logs.chmod(0o751)
        self.logs.parent.chmod(0o775)
        os.chown(self.logs.parent, 0, self.web.pw_gid)
        with patch.object(grp, 'getgrnam', return_value=SimpleNamespace(gr_gid=self.worker.pw_gid)):
            with self.assertRaises(ERRORS):
                self.inputs.capture(self.target)
            os.chown(self.logs.parent, 0, self.worker.pw_gid)
            self.state.parent.chmod(0o775)
            os.chown(self.state.parent, 0, self.worker.pw_gid)
            with self.assertRaises(ERRORS):
                self.inputs.capture(self.target)
            self.state.parent.chmod(0o755)
            self.inputs.capture(self.target)
            self.inputs.confirm()

    def test_directory_link_and_unrelated_paths(self):
        with self.assertRaises(ERRORS):
            legacy.Inputs(self.state, self.root / 'foreign', self.worker, nginx_uid=self.web.pw_uid)
        renamed = self.root / 'original'
        self.state.rename(renamed)
        self.state.symlink_to(renamed, target_is_directory=True)
        with self.assertRaises(ERRORS):
            self.inputs.capture(self.target)

    def test_size_limits_before_copy(self):
        self.write(self.wal, b'x', self.worker.pw_uid)
        for path, mib in ((self.db, 256), (self.wal, 256), (self.mapping, 16), (self.event, 64)):
            with self.subTest(path=path.name):
                raw = path.read_bytes()
                with path.open('wb') as f:
                    f.truncate((mib << 20) + 1)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                path.write_bytes(raw)
        self.assertFalse(list(self.target.iterdir()))

    def test_no_overwrite(self):
        with self.assertRaises(ERRORS):
            self.inputs.confirm()
        existing = self.target / self.db.name
        existing.write_bytes(b'keep')
        with self.assertRaises(ERRORS):
            self.inputs.capture(self.target)
        self.assertEqual(existing.read_bytes(), b'keep')
        self.assertEqual(list(self.target.iterdir()), [existing])
        existing.unlink()
        self.inputs.capture(self.target)
        with self.assertRaises(ERRORS):
            self.reader().capture(self.target)
        with self.assertRaises(ERRORS):
            self.inputs.capture(self.root / 'another')
        self.inputs.confirm()


if __name__ == '__main__':
    unittest.main()
