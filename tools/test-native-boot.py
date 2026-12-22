#!/usr/bin/env python3
"""Exercise the native installer on a private scratch tree, without systemd."""
from contextlib import contextmanager
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'distribution/0.12.113/support/native_boot.py'
STOCK = ROOT / 'control-plane/deploy/systemd'
spec = importlib.util.spec_from_file_location('native_boot', SOURCE)
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)
PUBLISH = boot.publish
WINDOWS = os.name == 'nt'


class Safety:
    CONTROLLER_SHA = hashlib.sha256(b'CP178').hexdigest()

    def __init__(self, root):
        self.root = root
        self.pending = False
        self.locks = []

    @contextmanager
    def lock(self, path):
        self.locks.append(path.relative_to(self.root).as_posix())
        try:
            yield
        finally:
            self.locks.pop()

    def no_pending(self):
        if self.pending:
            raise RuntimeError('pending update')

    def safe_parents(self, parent):
        parent.relative_to(self.root)
        for directory in (parent, *parent.parents):
            if directory == self.root:
                break
            if os.path.lexists(directory):
                mode = directory.lstat().st_mode
                if not stat.S_ISDIR(mode) or (not WINDOWS and mode & 0o022):
                    raise RuntimeError('unsafe parent')

    def read_file(self, path):
        if path == SOURCE.with_name('native_boot_probe.py'):
            return path.read_bytes()
        self.safe_parents(path.parent)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise RuntimeError('unsafe file')
        return path.read_bytes()

    def sha(self, path):
        return hashlib.sha256(self.read_file(path)).hexdigest()

    def fsync_dir(self, path):
        self.safe_parents(path)


class InstallTests(unittest.TestCase):
    def setUp(self):
        base = '/var/lib' if not WINDOWS and os.geteuid() == 0 else None
        scratch = tempfile.TemporaryDirectory(prefix='pauk-boot-', dir=base)
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.safety = Safety(self.root)
        self.instance = boot.Install(self.safety, self.root, self.systemctl)
        self.units = self.instance.units
        self.controller = self.root / 'opt/vpn-platform/bin/control-plane'
        self.controller.parent.mkdir(parents=True)
        self.controller.write_bytes(b'CP178')
        self.instance.probe.parent.mkdir(parents=True)
        self.units.mkdir(parents=True)
        for directory in self.root.rglob('*'):
            if directory.is_dir():
                directory.chmod(0o755)
        self.jobs = tuple(boot.JOBS)
        self.worker = self.jobs[0]
        self.drop = self.instance.dropin(self.worker)
        self.stock = {}
        for name in self.jobs:
            for path in (self.units / name, (self.units / name).with_suffix('.timer')):
                path.write_bytes((STOCK / path.name).read_bytes().replace(b'\r\n', b'\n'))
                self.stock[path] = self.snapshot(path)
        self.calls = []
        self.show = {}
        self.loaded = set()
        self.interrupt = None
        self.reload_error = False
        self.mode = 0o644
        self.stub(boot, 'publish', self.publish)
        if WINDOWS:
            # NTFS has neither executable-by-others nor Linux permission bits.
            self.stub(boot, 'stat', SimpleNamespace(S_IMODE=lambda _: self.mode,
                                                     S_IXOTH=stat.S_IXOTH))

    def stub(self, obj, name, value):
        stub = patch.object(obj, name, value)
        stub.start()
        self.addCleanup(stub.stop)

    def snapshot(self, path):
        info = path.lstat()
        return info.st_ino, info.st_mtime_ns, info.st_mode, path.read_bytes()

    def tree(self):
        return {p: self.snapshot(p) if p.is_file() else None for p in self.root.rglob('*')}

    def assert_locked(self):
        self.assertEqual(self.safety.locks, ['run/lock/pauk-0113-upgrade.lock',
                                              'run/lock/vpn-platform-backup.lock'])

    def publish(self, path, data, safety):
        self.assert_locked()
        self.assertIn(path, self.instance.files)
        self.calls.append(path)
        if self.interrupt == path:
            raise InterruptedError('publication interrupted')
        if WINDOWS:
            safety.safe_parents(path.parent)
            path.parent.mkdir(exist_ok=True)
            with path.open('xb') as target:
                target.write(data)
        else:
            PUBLISH(path, data, safety)

    def systemctl(self, action, *args):
        self.assert_locked()
        if action == 'daemon-reload':
            self.assertEqual(args, ())
            self.calls.append(action)
            if self.reload_error:
                raise RuntimeError('reload interrupted')
            self.loaded = {p for p in self.instance.files if p.is_file()}
            return ''
        self.assertEqual(action, 'show')  # No enable, start, stop or restart.
        option, name = args
        self.assertEqual(option, '--property=' + ','.join(boot.PROPERTIES))
        self.assertIn(name, (*self.jobs, boot.WAIT))
        unit = self.units / name
        props = dict(Id=name, Names=name, FragmentPath=str(unit), LoadState='loaded',
                     NeedDaemonReload='no', DropInPaths='', After='', Wants='')
        if name == boot.WAIT:
            if unit not in self.loaded:
                props.update(LoadState='not-found', FragmentPath='')
        elif self.instance.dropin(name) in self.loaded:
            props.update(DropInPaths=str(self.instance.dropin(name)),
                         After='network.target ' + boot.WAIT, Wants=boot.WAIT)
        props.update(self.show.get(name, {}))
        return ''.join(f'{key}={value}\n' for key, value in props.items())

    def apply(self):
        return self.instance.run(apply=True)

    def unchanged_failure(self, pattern):
        before = self.tree()
        with self.assertRaisesRegex(RuntimeError, pattern):
            self.apply()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.safety.locks, [])

    def test_check_does_not_install_or_reload(self):
        before = self.tree()
        self.assertFalse(self.instance.run(apply=False))
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.calls, [])
        self.safety.pending = True
        with self.assertRaisesRegex(RuntimeError, 'pending'):
            self.instance.run(apply=False)

    def test_order_and_repeat_leave_workers_and_timers_untouched(self):
        self.assertTrue(self.apply())
        self.assertEqual(self.calls, [self.instance.owner, self.instance.probe, self.units / boot.WAIT,
                                      *(self.instance.dropin(n) for n in self.jobs), 'daemon-reload'])
        for path, data in self.instance.files.items():
            self.assertEqual(path.read_bytes(), data)
            if not WINDOWS:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertEqual({p: self.snapshot(p) for p in self.stock}, self.stock)
        self.calls.clear()
        before = self.tree()
        self.assertFalse(self.apply())
        self.assertEqual(self.calls, [])
        self.assertEqual(self.tree(), before)

    def test_pending_update(self):
        self.safety.pending = True
        self.unchanged_failure('pending')

    def test_wrong_controller(self):
        self.controller.write_bytes(b'other')
        self.unchanged_failure('controller')

    def test_modified_worker(self):
        (self.units / self.jobs[-1]).write_bytes(b'customized')
        self.unchanged_failure('worker')

    def test_alias_or_foreign_fragment(self):
        for props in (dict(Names=self.worker + ' other.service'), dict(Id='other.service'),
                      dict(FragmentPath='/usr/lib/systemd/system/' + self.worker)):
            with self.subTest(props=props):
                self.show[self.worker] = props
                self.unchanged_failure('alias')

    def test_effective_override_outside_local_directory(self):
        self.show[self.worker] = dict(DropInPaths='/run/systemd/system/service.d/local.conf')
        self.unchanged_failure('override')

    def test_unloaded_local_override(self):
        for name in (self.worker, boot.WAIT):
            path = self.instance.dropin(name).with_name('10-local.conf')
            path.parent.mkdir()
            path.write_bytes(b'[Unit]\n')
            self.unchanged_failure('override')
            path.unlink()

    def test_symlink_parent_and_symlink_file(self):
        # Windows developer mode is not needed to model a reparse point.
        target = self.root / 'foreign'
        target.mkdir()
        original = Path.lstat
        for path in (self.drop.parent, self.drop):
            with self.subTest(path=path.name):
                if WINDOWS:
                    if path == self.drop.parent:
                        path.mkdir()
                    else:
                        path.write_bytes(b'foreign')

                    def lstat(p):
                        if p == path:
                            return SimpleNamespace(st_mode=stat.S_IFLNK, st_nlink=1)
                        return original(p)
                    with patch.object(Path, 'lstat', lstat), self.assertRaisesRegex(RuntimeError, 'unsafe'):
                        self.apply()
                else:
                    if path == self.drop.parent:
                        path.symlink_to(target, target_is_directory=True)
                    else:
                        path.parent.mkdir()
                        (target / 'file').write_bytes(b'foreign')
                        path.symlink_to(target / 'file')
                    with self.assertRaisesRegex(RuntimeError, 'unsafe'):
                        self.apply()
                    self.assertTrue(path.is_symlink())
                    path.unlink()
                self.assertEqual(self.calls, [])

    def test_private_probe_parent(self):
        parent = self.instance.probe.parent
        if WINDOWS:
            original = Path.lstat

            def lstat(path):
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700) if path == parent else original(path)
            self.stub(Path, 'lstat', lstat)
        else:
            parent.chmod(0o700)
        with self.assertRaisesRegex(RuntimeError, 'private'):
            self.apply()
        self.assertEqual(self.calls, [])

    def test_matching_unowned_file_preserved(self):
        self.instance.probe.write_bytes(self.instance.files[self.instance.probe])
        self.instance.probe.chmod(0o644)
        self.unchanged_failure('owner|owned|managed')

    def test_changed_readiness_content_preserved(self):
        self.apply()
        self.calls.clear()
        self.drop.write_bytes(b'user override')
        self.unchanged_failure('preserved')

    def test_wrong_readiness_mode_preserved(self):
        self.apply()
        self.calls.clear()
        if WINDOWS:
            self.mode = 0o600
        else:
            self.instance.probe.chmod(0o600)
        self.unchanged_failure('preserved')

    def test_resume_partial_publication(self):
        files = list(self.instance.files)
        self.interrupt = files[-2]
        with self.assertRaises(InterruptedError):
            self.apply()
        self.assertEqual(self.calls, files[:-1])
        saved = {p: self.snapshot(p) for p in files[:-2]}
        self.assertFalse(files[-2].exists())
        self.calls.clear()
        self.interrupt = None
        self.assertTrue(self.apply())
        self.assertEqual(self.calls, [*files[-2:], 'daemon-reload'])
        self.assertEqual({p: self.snapshot(p) for p in saved}, saved)

    def test_retry_after_interrupted_reload(self):
        self.reload_error = True
        with self.assertRaisesRegex(RuntimeError, 'reload interrupted'):
            self.apply()
        self.calls.clear()
        before = self.tree()
        self.reload_error = False
        self.assertTrue(self.apply())
        self.assertEqual(self.calls, ['daemon-reload'])
        self.assertEqual(self.tree(), before)

    def test_reject_incomplete_effective_dependencies_after_reload(self):
        self.show[self.worker] = dict(Wants='network.target')
        with self.assertRaisesRegex(RuntimeError, 'not loaded'):
            self.apply()
        self.calls.clear()
        self.show.clear()
        self.show[self.worker] = dict(NeedDaemonReload='yes')
        with self.assertRaisesRegex(RuntimeError, 'not loaded'):
            self.apply()
        self.assertEqual(self.calls, ['daemon-reload'])


    def test_unowned_loaded_unit_or_dropin(self):
        for path in (self.units / boot.WAIT, self.drop):
            with self.subTest(path=path.name):
                self.loaded = {path}
                self.unchanged_failure('Unowned')

    def test_concurrent_publication_does_not_replace_foreign_file(self):
        owner = self.instance.owner
        owner.write_bytes(b'local')
        with self.assertRaises(FileExistsError):
            if WINDOWS:
                with self.safety.lock(self.root / 'run/lock/pauk-0113-upgrade.lock'), \
                     self.safety.lock(self.root / 'run/lock/vpn-platform-backup.lock'):
                    self.publish(owner, b'new', self.safety)
            else:
                PUBLISH(owner, b'new', self.safety)
        self.assertEqual(owner.read_bytes(), b'local')
        self.assertEqual(list(owner.parent.glob('.pauk-ready-*')), [])

    def test_remove_owned_only_in_reverse_order(self):
        self.assertFalse(self.instance.remove())
        self.apply()
        self.calls.clear()
        other = self.drop.with_name('notes.txt')
        other.write_bytes(b'custom')
        unlink = Path.unlink

        def log(path, **kwargs):
            self.assert_locked()
            self.calls.append(path)
            unlink(path, **kwargs)

        with patch.object(Path, 'unlink', log):
            self.assertTrue(self.instance.remove())
        self.assertEqual(self.calls, [*list(reversed(self.instance.files))[:-1],
                                      'daemon-reload', self.instance.owner])
        self.assertEqual(other.read_bytes(), b'custom')
        self.assertEqual({p: self.snapshot(p) for p in self.stock}, self.stock)
        self.calls.clear()
        self.assertFalse(self.instance.remove())
        self.assertEqual(self.calls, [])

    def test_remove_protects_modified_file_and_missing_marker(self):
        self.apply()
        self.calls.clear()
        for path in (self.instance.probe, self.instance.owner):
            with self.subTest(path=path.name):
                if path == self.instance.owner:
                    path.unlink()
                else:
                    path.write_bytes(b'edited')
                before = self.tree()
                with self.assertRaisesRegex(RuntimeError, 'preserved'):
                    self.instance.remove()
                self.assertEqual(self.tree(), before)
                self.assertEqual(self.calls, [])
                path.write_bytes(self.instance.files[path])

    def test_remove_holds_receipt_until_reload_verified(self):
        self.apply()
        self.reload_error = True
        with self.assertRaisesRegex(RuntimeError, 'reload interrupted'):
            self.instance.remove()
        self.assertTrue(self.instance.owner.exists())
        self.reload_error = False
        self.show[self.worker] = dict(After=boot.WAIT)
        with self.assertRaisesRegex(RuntimeError, 'removal'):
            self.instance.remove()
        self.assertTrue(self.instance.owner.exists())
        self.show.clear()
        self.assertTrue(self.instance.remove())
        self.assertFalse(self.instance.owner.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
