#!/usr/bin/env python3
"""Check split 0.2.0 input capture in a synthetic Linux filesystem."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch


ERRORS = (OSError, ValueError)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Requires Linux root')
class Capture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import pwd
        source = Path(__file__).resolve().parents[1] / 'distribution/0.12.113/support/observer_reverse_inputs.py'
        spec = importlib.util.spec_from_file_location('reverse_inputs_tested', source)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)
        cls.worker = pwd.getpwnam('nobody')
        cls.web = pwd.getpwnam('www-data')

    def setUp(self):
        rec = self.module.rec
        self.addCleanup(os.umask, os.umask(0o077))
        base = Path(os.environ.get('PAUK_TEST_BASE', '/var/lib/pauk-observer-tests'))
        rec.parents(base)
        tmp = tempfile.TemporaryDirectory(dir=base)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.target = self.root / 'out'
        self.target.mkdir(mode=0o700)
        self.state, self.mapdir, self.logs = (self.root / p for p in (rec.DATA, rec.MAP, rec.LOGS))
        self.config = self.root / rec.CONFIG
        self.config.parent.mkdir(parents=True)
        self.config.parent.chmod(0o755)
        self.state.parent.mkdir(parents=True)
        tenant = '00000000-0000-4000-8000-000000000311'
        config = dict(schema=1, purpose='pauk-subscription-activity-v2', nonce='b' * 48,
                      key_sha256='e' * 64, tenant_id=tenant, port=19449,
                      data_directory=str(self.state), map_directory=str(self.mapdir), log_directory=str(self.logs))
        rec.new_root_file(self.config, json.dumps(config).encode(), 0, 0o644)
        rec.fresh_directories(self.root, config, self.worker)
        self.marker = self.mapdir / '.pauk-owner.json'
        self.mapping = self.mapdir / 'accounts.json'
        record = dict(schema=1, purpose='pauk-subscription-activity-map-v2', tenant_id=tenant,
                      generated_at=1712100001.99, accounts={'h:' + 'e' * 64: 1234})
        rec.new_root_file(self.mapping, (json.dumps(record) + '\n').encode(), self.worker.pw_gid, 0o640)
        # Byte capture does not invoke SQLite or use the wall clock to rewrite a stale map.
        self.db = self.write(self.state / 'activity.sqlite3', b'opaque database', self.worker.pw_uid)
        self.wal = self.state / 'activity.sqlite3-wal'
        self.shm = self.state / 'activity.sqlite3-shm'
        self.event = self.logs / 'events.log'
        self.previous = self.write(self.logs / 'events.log.1', b'older\n', 0)
        self.inputs = self.reader()

    def reader(self):
        return self.module.Inputs(self.root, self.worker, nginx_uid=self.web.pw_uid)

    def write(self, path, raw, uid, mode=0o640):
        with path.open('xb') as f:
            f.write(raw)
            os.fchown(f.fileno(), uid, self.worker.pw_gid)
            os.fchmod(f.fileno(), mode)
        return path

    def test_exact_package_and_modes(self):
        (self.mapdir / '.lock').touch(mode=0o600)
        self.logs.chmod(0o751)
        self.event.write_bytes(b'last\n')
        os.chown(self.event, self.web.pw_uid, self.worker.pw_gid)
        self.write(self.wal, b'wal', self.worker.pw_uid, 0o600)
        self.write(self.shm, b'shared', self.worker.pw_uid)
        entries = {p.name: p.read_bytes() for p in (self.db, self.wal, self.mapping)}
        entries.update({'logs/events.log': b'last\n', 'logs/events.log.1': b'older\n'})
        digests = {name: hashlib.sha256(raw).hexdigest() for name, raw in entries.items()}
        expected = hashlib.sha256(json.dumps(digests, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        self.assertEqual(self.inputs.capture(self.target), expected)
        self.assertEqual(self.inputs.digests, digests)
        self.assertEqual({p.relative_to(self.target).as_posix() for p in self.target.rglob('*')},
                         set(entries) | {'logs'})
        for name, raw in entries.items():
            dest = self.target / name
            info = dest.lstat()
            self.assertEqual((info.st_uid, info.st_gid, info.st_nlink, stat.S_IMODE(info.st_mode)),
                             (0, 0, 1, 0o600))
            self.assertEqual(dest.read_bytes(), raw)
        self.assertEqual(stat.S_IMODE((self.target / 'logs').stat().st_mode), 0o700)
        self.inputs.digests.clear()
        self.inputs.confirm()
        extra = self.root / 'again'
        extra.mkdir()
        self.assertEqual(self.reader().capture(extra), expected)
        self.inputs.confirm()

    def test_only_empty_native_map_lock_is_ignored(self):
        lock = self.mapdir / '.lock'
        lock.write_bytes(b'unknown data')
        with self.assertRaises(ValueError):
            self.inputs.capture(self.target)
        lock.write_bytes(b'')
        lock.chmod(0o644)
        with self.assertRaises(ValueError):
            self.inputs.capture(self.target)
        self.assertEqual(list(self.target.iterdir()), [])

    def test_wal_optional_and_empty_log_allowed(self):
        self.inputs.capture(self.target)
        self.assertEqual((self.target / 'logs/events.log').read_bytes(), b'')
        self.assertFalse((self.target / self.wal.name).exists())
        self.inputs.confirm()
        self.write(self.wal, b'late', self.worker.pw_uid)
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_shm_does_not_change_capture(self):
        self.inputs.capture(self.target)
        self.write(self.shm, b'index', self.worker.pw_uid, 0o600)
        self.inputs.confirm()
        self.shm.unlink()
        self.inputs.confirm()
        self.shm.symlink_to(self.db)
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_catalogue_rejects_misplaced_inputs(self):
        for path in (self.state / 'accounts.json', self.mapdir / 'activity.sqlite3',
                     self.mapdir / '.pauk-map-incomplete', self.logs / 'events.log.16',
                     self.logs / 'events.log.1.gz', self.state / 'activity.sqlite3-journal'):
            with self.subTest(path=path):
                self.write(path, b'extra', 0)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                path.unlink()
        self.assertEqual(list(self.target.iterdir()), [])

    def test_marker_and_config_must_match_each_other_and_source(self):
        for path, key, wrong in ((self.marker, 'nonce', 'a' * 48), (self.marker, 'path', str(self.logs)),
                                 (self.marker, 'purpose', 'other'), (self.config, 'nonce', 'f' * 48),
                                 (self.config, 'map_directory', str(self.state)),
                                 (self.config, 'log_directory', str(self.mapdir)),
                                 (self.config, 'data_directory', str(self.logs))):
            with self.subTest(path=path, key=key):
                original = path.read_bytes()
                value = json.loads(original)
                value[key] = wrong
                path.write_bytes(json.dumps(value).encode())
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                path.write_bytes(original)
        self.assertEqual(list(self.target.iterdir()), [])

    def test_permissions_and_ownership(self):
        for path in (self.mapping, self.mapdir, self.marker, self.config, self.logs, self.state,
                     self.event, self.db, self.target):
            with self.subTest(path=path):
                original = path.lstat()
                path.chmod(stat.S_IMODE(original.st_mode) | 0o002)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                path.chmod(stat.S_IMODE(original.st_mode))
                os.chown(path, self.worker.pw_uid if not original.st_uid else 0, original.st_gid)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                os.chown(path, original.st_uid, original.st_gid)
        self.assertEqual(list(self.target.iterdir()), [])

    def test_rejects_wrong_directory_even_with_matching_files(self):
        for original in (self.mapdir, self.state, self.logs):
            with self.subTest(directory=original):
                other = self.root / 'moved'
                original.rename(other)
                original.symlink_to(other, target_is_directory=True)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                original.unlink()
                other.rename(original)

    def test_missing_or_linked_inputs(self):
        backup = self.root / 'original'
        for path in (self.event, self.db, self.mapping, self.marker, self.config):
            with self.subTest(path=path):
                path.rename(backup)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                path.symlink_to(backup)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                path.unlink()
                os.link(backup, path)
                with self.assertRaises(ERRORS):
                    self.inputs.capture(self.target)
                path.unlink()
                backup.rename(path)

    def test_event_rotation_during_capture(self):
        transfer = self.module.legacy._transfer
        def rotating(*args):
            result = transfer(*args)
            if args[1] == self.event.name:
                self.write(self.logs / 'events.log.2', b'rotated\n', 0)
            return result
        with patch.object(self.module.legacy, '_transfer', side_effect=rotating):
            with self.assertRaises(ERRORS):
                self.inputs.capture(self.target)
        self.assertEqual(self.inputs.digests, {})

    def test_map_republished_with_identical_data(self):
        self.inputs.capture(self.target)
        same = self.write(self.root / 'replacement', self.mapping.read_bytes(), 0)
        same.replace(self.mapping)
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_database_changed_with_same_size(self):
        self.inputs.capture(self.target)
        self.db.write_bytes(b'x' * self.db.stat().st_size)
        with self.assertRaises(ERRORS):
            self.inputs.confirm()
        self.assertEqual((self.target / self.db.name).read_bytes(), b'opaque database')

    def test_config_pinned_on_confirm(self):
        self.inputs.capture(self.target)
        config = json.loads(self.config.read_bytes())
        config['key_sha256'] = '1' * 64
        self.config.write_bytes(json.dumps(config).encode())
        with self.assertRaises(ERRORS):
            self.inputs.confirm()

    def test_prior_output_is_preserved(self):
        with self.assertRaises(ERRORS):
            self.inputs.confirm()
        keep = self.target / 'accounts.json'
        keep.write_bytes(b'original')
        with self.assertRaises(ERRORS):
            self.inputs.capture(self.target)
        self.assertEqual(keep.read_bytes(), b'original')
        self.assertEqual(list(self.target.iterdir()), [keep])


if __name__ == '__main__':
    unittest.main()
