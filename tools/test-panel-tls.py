#!/usr/bin/env python3
"""Offline native TLS transition tests. All paths refer to disposable fixtures."""
from pathlib import Path
import importlib.util
import os
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('panel_cli', Path(__file__).with_name('panel-tls.py'))
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
tls = cli.tls
OLD, NEW = (b'old-chain', b'old-key'), (b'new-chain', b'new-key')


class Stop(BaseException):
    pass


class IO:
    def __init__(self):
        self.rec = SimpleNamespace(parents=lambda p: tls.require(p.is_dir() and p.resolve() == p),
                                   sync=lambda p: tls.require(p.is_dir()))
        self.host = SimpleNamespace(reload=Mock())

    def ensure_directory(self, path, mode, create=False):
        if create:
            path.mkdir(mode=mode, exist_ok=True)
        self.rec.parents(path)
        tls.require(stat.S_IMODE(path.stat().st_mode) == mode)

    def metadata(self, p, mode=None):
        info = p.lstat()
        actual = stat.S_IMODE(info.st_mode)
        tls.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and mode in (None, actual))
        return p.read_bytes(), actual

    def publish(self, target, raw, mode, previous=None):
        if previous is not None:
            tls.require(self.metadata(target, mode)[0] == previous)
        else:
            tls.require(not os.path.lexists(target))
        target.write_bytes(raw)
        target.chmod(mode)


@unittest.skipUnless(hasattr(os, 'O_TMPFILE'), 'Linux required')
class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.io = IO()
        self.live = self.root/'managed/tls'
        self.live.mkdir(parents=True, mode=0o700)
        self.pending = self.root/'bridge/pending.json'
        for name, value in zip(tls.FILES, OLD):
            self.io.publish(self.live/name, value, 0o600)
        self.pin = tls.identity(self.live)
        self.check, self.confirm = Mock(), Mock()
        self.tx = self.new()

    def new(self, checkpoint=lambda _: None):
        return tls.Rotation(self.io, self.pending, 'site', self.check,
                            self.confirm, root=self.live, checkpoint=checkpoint)

    def stop(self, point):
        def die(step):
            if step == point:
                raise Stop()
        with self.assertRaises(Stop):
            self.new(die).apply(OLD, NEW)
        self.assertIn(self.tx.pair(), (OLD, NEW))
        return self.tx.path(self.tx.marker())

    def clean(self, pair=OLD):
        self.assertEqual(self.new().pair(), pair)
        self.assertEqual(tls.identity(self.live) == self.pin, pair == OLD)
        self.assertFalse(self.pending.exists())
        self.assertFalse(list(self.root.glob('.pauk-panel-tls-*')))

    def test_apply(self):
        self.tx.apply(OLD, NEW)
        self.clean(NEW)
        self.confirm.assert_called_once_with(NEW)
        self.io.host.reload.assert_called_once_with()

    def test_failed_reload(self):
        self.io.host.reload.side_effect = [RuntimeError(), None]
        with self.assertRaises(RuntimeError):
            self.tx.apply(OLD, NEW)
        self.assertEqual(self.io.host.reload.call_count, 2)
        self.clean()

    def test_failed_health(self):
        self.confirm.side_effect = RuntimeError()
        with self.assertRaises(RuntimeError):
            self.tx.apply(OLD, NEW)
        self.clean()

    def test_reverse_interruption(self):
        self.stop('reloaded')
        with self.assertRaises(Stop):
            self.new(lambda s: (_ for _ in ()).throw(Stop()) if s == 'reverted' else None).recover()
        self.assertEqual(self.tx.pair(), OLD)
        self.new().recover()
        self.clean()

    def test_busy_or_unrelated(self):
        self.pending.parent.mkdir(mode=0o700)
        self.io.publish(self.pending, b'{"operation":"seller-links"}', 0o600)
        with self.assertRaises(ValueError):
            self.tx.apply(OLD, NEW)
        with self.assertRaises(ValueError):
            self.new().recover()
        self.assertEqual(self.pending.read_bytes(), b'{"operation":"seller-links"}')

    def test_edited_backup(self):
        other = self.stop('swapped')
        (other/tls.FILES[0]).write_bytes(b'changed')
        with self.assertRaises(ValueError):
            self.tx.recover()
        self.assertEqual(self.tx.pair(), NEW)
        self.assertEqual((other/tls.FILES[0]).read_bytes(), b'changed')

    def test_edited_live(self):
        self.stop('swapped')
        (self.live/tls.FILES[1]).write_bytes(b'changed')
        with self.assertRaises(ValueError):
            self.tx.recover()
        self.assertEqual(self.tx.pair()[1], b'changed')

    def test_edited_site(self):
        self.stop('prepared')
        self.check.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.tx.recover()
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.tx.pair(), OLD)

    def test_foreign_file(self):
        other = self.stop('committed')
        (other/'other').touch()
        with self.assertRaises(ValueError):
            self.tx.recover()
        self.assertTrue((other/'other').exists())
        self.assertEqual(self.tx.pair(), NEW)

    def test_replaced_directory(self):
        other = self.stop('prepared')
        moved = other.rename(self.root/'retained')
        other.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            self.tx.recover()
        self.assertTrue(other.is_dir() and moved.is_dir())

    def test_equal_or_stale(self):
        for old, new in ((OLD, OLD), (NEW, OLD)):
            with self.assertRaises(ValueError):
                self.tx.apply(old, new)
        self.clean()

    def test_invalid_key_mode(self):
        cert, key = self.root/'cert', self.root/'key'
        self.io.publish(cert, NEW[0], 0o644)
        self.io.publish(key, NEW[1], 0o644)
        with self.assertRaises(ValueError):
            tls.inputs(self.io, cert, key)
        key.chmod(0o600)
        self.assertEqual(tls.inputs(self.io, cert, key), NEW)
        link = self.root/'alias'
        link.symlink_to(key)
        with self.assertRaises(ValueError):
            tls.inputs(self.io, cert, link)

    def test_staged_failure(self):
        with patch.object(tls, 'staged', side_effect=OSError()), self.assertRaises(OSError):
            self.tx.apply(OLD, NEW)
        self.clean()

    def test_exchange_unsupported(self):
        with patch.object(tls, 'exchange', side_effect=OSError()), self.assertRaises(OSError):
            self.tx.apply(OLD, NEW)
        self.clean()


def recovery(point, committed):
    def test(self):
        self.stop(point)
        result = self.new().recover()
        self.assertEqual(result, 'committed' if committed else 'rolled-back')
        self.clean(NEW if committed else OLD)
    return test


for phase, stages in enumerate((
        ('marked','staged-fullchain.pem','staged-privkey.pem','prepared','swapped','reloaded','confirmed'),
        ('committed','removed-fullchain.pem','removed-privkey.pem','retired'))):
    for stage in stages:
        setattr(Tests, 'test_crash_' + stage.replace('-', '_').replace('.', '_'), recovery(stage, bool(phase)))


if __name__ == '__main__':
    unittest.main()
