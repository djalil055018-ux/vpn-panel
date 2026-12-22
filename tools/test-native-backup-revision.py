#!/usr/bin/env python3
"""Native backup revision in an isolated Linux filesystem, with real hard exits.

Use --predecessor-dir to exercise a public or companion historical release.
Repeat --intermediate-dir with known releases in chronological order.
Otherwise the publication tests use a synthetic predecessor local to this process.
"""
import argparse
import base64
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT / 'distribution/0.12.113/support'
PREVIOUS = None
INTERMEDIATE = None


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


safety = module('revision_web_preflight', ROOT / 'tools/0113-update.py')
native = module('revision_installer', SUPPORT / 'native_backup_install.py')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_ctime_ns


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux root')
class RevisionTests(unittest.TestCase):
    def setUp(self):
        parent = Path('/var/lib/pauk-native-backup-tests')
        safety.safe_parents(parent)
        parent.mkdir(mode=0o700, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.paths = {'code': self.root / 'program/platform-backup.py',
                      'state': self.root / 'native-backup-isolation.json',
                      'pending': self.root / 'boundary/pending.json',
                      'lock': self.root / 'backup.lock'}
        self.code, self.base, self.pending = (self.paths[k] for k in ('code', 'state', 'pending'))
        self.code.parent.mkdir(mode=0o700)
        self.variant = 'public'
        if PREVIOUS is not None:
            variants = [name for name in ('public', 'companions')
                        if (PREVIOUS / f'platform-backup-isolated-{name}.py').is_file()]
            self.assertEqual(len(variants), 1, 'Provide one predecessor per directory')
            self.variant = variants[0]
        if self.variant == 'companions':
            bootstrap = SUPPORT / 'historical/platform-backup-companions.py'
            companion = self.code.with_name('backup_companions.py')
            safety.atomic_bytes(companion, (SUPPORT / 'historical/backup_companions-0.1.4.py').read_bytes(), 0o640)
            os.chown(companion, 0, 65534)
        else:
            bootstrap = SUPPORT / 'platform-backup-boundary.py'
        safety.atomic_bytes(self.code, bootstrap.read_bytes(), 0o750)
        os.chown(self.code, 0, 65534)
        self.worker = native.Install(safety, SUPPORT, paths=self.paths)
        self.receipt = self.worker.revision_path
        self.current = self.worker.payloads(self.variant)
        self.observer = self.code.with_name(native.OBSERVER)
        self.assertEqual(self.observer in self.current, self.variant == 'public')
        self.assertEqual(len(self.current), 4)
        if PREVIOUS is not None:
            self.old = self.historical(PREVIOUS)
        else:
            self.old = {p: (raw if p.name == 'postgres_reference.py' else b'# old program\n' + raw)
                        for p, raw in self.current.items() if p != self.observer}
            predecessor = tuple(map(digest, self.old.values()))
            patch = mock.patch.object(native, 'PUBLIC_PREDECESSORS', native.PUBLIC_PREDECESSORS | {predecessor})
            patch.start()
            self.addCleanup(patch.stop)
        self.assertNotEqual(digest(self.current[self.code]), digest(self.old[self.code]))
        with mock.patch.object(self.worker, 'payloads', return_value=self.old):
            self.worker.install()
        self.original = self.base.read_bytes()
        self.previous_receipt = None
        for directory in INTERMEDIATE or ():
            self.old = self.historical(directory)
            with mock.patch.object(self.worker, 'payloads', return_value=self.old):
                self.assertFalse(self.worker.install()['already_installed'])
            self.previous_receipt = self.worker.private(self.receipt)
            self.assertEqual(self.previous_receipt['phase'], 'ready')
            self.assertEqual(self.base.read_bytes(), self.original)
        self.metadata = {p: self.worker.record(p) for p in self.old}
        if self.variant == 'public':
            self.metadata[self.observer] = {'uid': 0, 'gid': 0, 'mode': 0o600}
        self.untouched = {p: identity(p) for p in self.current if self.current[p] == self.old.get(p)}
        self.untouched[self.base] = identity(self.base)

    def historical(self, directory):
        main = f'platform-backup-isolated-{self.variant}.py'
        payloads = {p: (directory / (main if p == self.code else p.name)).read_bytes()
                    for p in self.current if p != self.observer or (directory / p.name).is_file()}
        allowed = native.PUBLIC_PREDECESSORS if self.variant == 'public' else native.COMPANION_PREDECESSORS
        self.assertIn(tuple(map(digest, payloads.values())), allowed)
        return payloads

    def assert_previous_receipt(self):
        actual = self.worker.private(self.receipt) if self.receipt.exists() else None
        self.assertEqual(actual, self.previous_receipt)

    def preflight(self):
        with mock.patch.multiple(safety, BACKUP_CODE=self.code, PENDING=self.pending, NATIVE_BACKUP_STATE=self.base):
            if PREVIOUS is None:
                with mock.patch.object(safety, 'load_module', return_value=native):
                    return safety.isolated_backup_ready(safety.sha(self.code))
            return safety.isolated_backup_ready(safety.sha(self.code))

    def verify(self, expected):
        self.assertEqual(self.base.read_bytes(), self.original)
        self.assertFalse(os.path.lexists(self.pending))
        for path, raw in expected.items():
            self.assertEqual(self.worker.record(path), {**self.metadata[path], 'sha256': digest(raw)})
        for path in self.current.keys() - expected.keys():
            self.assertFalse(os.path.lexists(path))
        self.assertEqual(self.untouched, {p: identity(p) for p in self.untouched})
        self.assertTrue(self.preflight())
        result = self.worker.check()
        self.assertEqual((result['status'], result['variant']), ('ready', self.variant))

    def test_preflight_install_repeat_and_no_downgrade(self):
        self.verify(self.old)
        self.assertFalse(self.worker.install()['already_installed'])
        self.verify(self.current)
        self.assertEqual(self.worker.record(self.receipt)['mode'], 0o600)
        stamp = self.receipt.read_bytes()
        self.assertEqual(self.worker.private(self.receipt)['variant'], self.variant)
        self.assertEqual(self.worker.private(self.receipt).get('previous'), self.previous_receipt)
        installed = {p: identity(p) for p in self.current}
        self.assertTrue(self.worker.install()['already_installed'])
        self.assertEqual(installed, {p: identity(p) for p in self.current})
        with self.assertRaises(RuntimeError):
            self.worker.recover()
        self.assertEqual(stamp, self.receipt.read_bytes())
        self.verify(self.current)

    def test_unknown_dependency_even_with_matching_base_receipt(self):
        path = self.code.with_name('backup_companions.py' if self.variant == 'companions' else 'native_postgres_backup.py')
        changed = b'# another locally installed dependency\n'
        safety.atomic_bytes(path, changed)
        state = self.worker.load()
        state['files'][str(path)]['new'] = {'data_b64': base64.b64encode(changed).decode(),
                                           'metadata': self.worker.record(path)}
        safety.atomic_json(self.base, state)
        for action in (self.preflight, self.worker.install):
            with self.assertRaises(RuntimeError):
                action()
        self.assertEqual(path.read_bytes(), changed)
        self.assert_previous_receipt()
        self.assertFalse(self.pending.exists())

    def test_foreign_marker_before_and_during_revision(self):
        marker = {'operation': 'unrelated', 'revision': '0' * 16}
        safety.atomic_json(self.pending, marker)
        with self.assertRaises(RuntimeError):
            self.worker.install()
        self.assert_previous_receipt()
        self.assertEqual(self.worker.private(self.pending), marker)
        self.pending.unlink()
        self.interrupt('programs-installed')
        safety.atomic_json(self.pending, marker)
        for action in (self.worker.install, self.worker.recover):
            with self.assertRaises(RuntimeError):
                action()
        self.assertEqual(self.worker.private(self.pending), marker)
        self.assertEqual(self.base.read_bytes(), self.original)

    def test_reject_changed_base_and_revision(self):
        self.worker.install()
        safety.atomic_bytes(self.base, self.original + b'\n')
        with self.assertRaises(RuntimeError):
            self.preflight()
        safety.atomic_bytes(self.base, self.original)
        state = self.worker.private(self.receipt)
        state['files'][str(self.code)]['old']['metadata']['gid'] = 0
        safety.atomic_json(self.receipt, state)
        with self.assertRaises(RuntimeError):
            self.worker.install()
        self.assertEqual(self.base.read_bytes(), self.original)
        self.assertEqual(self.code.read_bytes(), self.current[self.code])

    def test_preserve_owner_edit_on_interruption(self):
        self.interrupt('programs-installed')
        safety.atomic_bytes(self.code, b'# owner edit\n')
        for action in (self.worker.install, self.worker.recover):
            with self.assertRaises(RuntimeError):
                action()
        self.assertEqual(self.code.read_bytes(), b'# owner edit\n')
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.base.read_bytes(), self.original)

    def test_owner_observer_is_never_adopted_or_overwritten(self):
        safety.atomic_bytes(self.observer, b'# locally installed observer\n')
        before = self.worker.read(self.observer)
        if self.variant == 'companions':
            self.worker.install()
            self.verify(self.current)
        else:
            with self.assertRaises(RuntimeError):
                self.worker.install()
            self.assert_previous_receipt()
            self.assertFalse(self.pending.exists())
            self.assertEqual(self.code.read_bytes(), self.old[self.code])
        self.assertEqual(self.worker.read(self.observer), before)
        if self.variant == 'public':
            safety.atomic_bytes(self.observer, self.current[self.observer])
            if self.observer in self.old:
                # The exact file is already managed in four-file receipts.
                self.untouched[self.observer] = identity(self.observer)
                self.verify(self.old)
                return
            with self.assertRaises(RuntimeError):
                self.worker.install()
            self.assert_previous_receipt()
            self.assertFalse(self.pending.exists())

    def test_observer_publication_cannot_replace_late_owner_file(self):
        def late_file(step):
            if step == 'before-publish:' + native.OBSERVER:
                safety.atomic_bytes(self.observer, b'# late owner file\n')

        with mock.patch.object(native, 'checkpoint', side_effect=late_file):
            if self.variant == 'companions':
                self.worker.install()
                self.assertFalse(self.observer.exists())
                return
            if self.observer in self.old:
                stamp = identity(self.observer)
                self.worker.install()
                self.assertEqual(identity(self.observer), stamp)
                self.verify(self.current)
                return
            with self.assertRaises(FileExistsError):
                self.worker.install()
        for action in (self.worker.install, self.worker.recover):
            with self.assertRaises(RuntimeError):
                action()
        self.assertEqual(self.observer.read_bytes(), b'# late owner file\n')
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.base.read_bytes(), self.original)

    def test_preflight_validates_entire_revision(self):
        self.worker.install()
        value = self.worker.private(self.receipt)
        if self.previous_receipt is not None:
            value['previous']['files'][str(self.code)]['new']['data_b64'] = 'ZmlsZQ=='
        elif self.variant == 'public':
            value['files'][str(self.observer)]['new']['metadata']['mode'] = 0o640
        else:
            del value['files'][str(self.code.with_name('backup_companions.py'))]
        safety.atomic_json(self.receipt, value)
        for action in (self.worker.install, self.preflight):
            with self.assertRaises(RuntimeError):
                action()
        self.assertEqual(self.worker.private(self.receipt), value)
        self.assertFalse(self.pending.exists())

    def interrupt(self, stage, *, recover=False):
        pid = os.fork()
        if pid == 0:
            try:
                native.checkpoint = lambda step: os._exit(91) if step == stage else None
                if recover:
                    self.worker.recover()
                else:
                    self.worker.install()
            finally:
                os._exit(92)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 91)
        self.assertEqual(self.base.read_bytes(), self.original)
        with self.assertRaises(RuntimeError):
            self.worker.check()

    def test_resume_and_recover_all_publication_steps(self):
        stages = ['revision-prepared', 'marker-claimed']
        for path in self.current:
            if self.current[path] != self.old.get(path):
                stages.extend(['before-publish:' + path.name, 'file-new:' + path.name])
        stages.extend(['programs-installed', 'before-commit', 'marker-cleared'])
        for rollback in (False, True):
            for stage in stages:
                with self.subTest(stage=stage, rollback=rollback):
                    self.doCleanups()
                    self.setUp()
                    self.interrupt(stage)
                    if rollback:
                        changed = [p for p in self.current if (p.read_bytes() if p.exists() else None) != self.old.get(p)]
                        fault = 'file-old:' + changed[0].name if changed else 'recovery-started'
                        self.interrupt(fault, recover=True)
                        self.assertFalse(self.worker.recover()['database_restored'])
                        self.verify(self.old)
                    self.worker.install()
                    self.verify(self.current)
                    if rollback:
                        self.assertEqual(len(list(self.root.glob('native-backup-revision.json.rolled-back-*'))), 1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--predecessor-dir', type=Path)
    parser.add_argument('--intermediate-dir', type=Path, action='append')
    args = parser.parse_args()
    PREVIOUS, INTERMEDIATE = args.predecessor_dir, args.intermediate_dir
    if INTERMEDIATE is not None and PREVIOUS is None:
        parser.error('--intermediate-dir requires --predecessor-dir')
    unittest.main(argv=[__file__], verbosity=2)
