#!/usr/bin/env python3
"""Rebuild synthetic 0.1.1 history, archive it on 0.2.0 and recover twice.

The native backup fixture substitutes PostgreSQL only. No external service,
live identity, actual systemd unit or production directory is used.
"""
import importlib.util
import os
from pathlib import Path
import shutil
import tarfile
import time
import unittest
from unittest.mock import patch


def fixture(name):
    source = Path(__file__).with_name('test-observer-' + name + '.py')
    spec = importlib.util.spec_from_file_location('fixture_' + name, source)
    instance = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(instance)
    return instance


stage = fixture('legacy-stage')
recovery = fixture('recovery')
rec = recovery.r
START = '2023-11-14T22:13:20.125000+00:00'
SEVEN = {
    'legacy': {'first': '2023-11-14T22:13:20.250000+00:00', 'last': '2023-11-14T22:13:29.125000+00:00'},
    'current': {'first': '2023-11-14T22:13:28.125000+00:00', 'last': '2023-11-14T22:13:28.125000+00:00'},
}
FIRST_EIGHT = '2023-11-14T22:13:27.125000+00:00'
LAST_EIGHT = '2023-11-14T22:13:40.125000+00:00'
HIDDEN = '2023-11-14T22:13:23.125000+00:00'


class RoundTrip(unittest.TestCase):
    def setUp(self):
        self.source = stage.Stage()
        self.addCleanup(self.source.doCleanups)
        self.source.setUp()
        self.machine = recovery.Recovery()
        self.addCleanup(self.machine.doCleanups)

        # Recovery originally uses a fixed scratch parent. Direct that single
        # literal into Stage's temporary tree, including with PAUK_TEST_BASE.
        def scoped_path(*parts):
            path = Path(*parts)
            return self.source.base if path == Path('/var/lib/pauk-observer-tests') else path

        with patch.object(recovery, 'Path', scoped_path), patch.object(recovery, 'TENANT', stage.TENANT), \
                patch.object(self.machine, 'publish', self.publish):
            self.machine.setUp()
        self.assertEqual(self.machine.base.parent, self.source.base)
        self.assertEqual(self.machine.config['tenant_id'], stage.TENANT)

    def publish(self, refresh=False):
        mapping = {'h:' + stage.HASH: 7}
        if refresh:
            mapping.update({'h:' + stage.RAW: 8, 'h:' + 'f' * 64: 99})
        recovery.mapper.publish(self.machine.config, {
            'schema': 1, 'purpose': recovery.mapper.common.MAP_PURPOSE,
            'tenant_id': stage.TENANT, 'generated_at': time.time(), 'accounts': mapping,
        }, recovery.WORKER.pw_gid)

    def history(self, *, refresh=False, advanced=False):
        report = self.machine.worker('print(json.dumps(w.report()))')
        self.assertEqual(report['tenant_id'], stage.TENANT)
        self.assertEqual(report['version'], '0.2.0')
        self.assertEqual(report['started_at'], START)
        expected = {'7': SEVEN}
        if refresh:
            expected['8'] = {'current': {'first': FIRST_EIGHT, 'last': LAST_EIGHT if advanced else FIRST_EIGHT}}
            expected['99'] = {'current': {'first': HIDDEN, 'last': HIDDEN}}
        self.assertEqual(report['accounts'], expected)

    def archive_and_restore(self, counts, name):
        # take() checks the native manifest, runs the actual receiver's
        # verify_activity and verifies cleanup of both scratch directories.
        machine = self.machine
        machine.take()
        self.assertEqual(machine.report['counts'], counts)
        self.assertEqual(machine.report['tenant_id'], stage.TENANT)
        self.assertEqual(machine.report['version'], '0.2.0')
        with tarfile.open(machine.packet, 'r:gz') as archive:
            names = archive.getnames()
            self.assertTrue(all(names.count(p) == 1 for p in rec.REQUIRED))
            self.assertFalse(any(p.startswith((rec.MAP + '/', rec.LOGS + '/',
                                               'var/lib/pauk-subscription-activity/'))
                                 or p.endswith(('-wal', '-shm')) for p in names))
        # Keep each retired data set distinct. Restore cannot reuse a live file.
        retired = machine.base / name
        retired.mkdir(mode=0o700)
        with patch.object(machine, 'base', retired):
            machine.retire_source()
        self.assertFalse(machine.live.exists())
        result = machine.restore()
        self.assertEqual(result, {'status': 'restored', 'counts': counts, 'account_refresh_required': True})
        self.assertEqual(rec.checksum(machine.live.read_bytes()), machine.report['database_sha256'])
        self.assertEqual(machine.log.read_bytes(), b'')
        self.assertFalse(machine.map.exists())
        return machine.manifest['id']

    def test_old_observations_and_unmatched_log_survive_cold_restore(self):
        source, machine = self.source, self.machine
        original = stage.legacy.contents(source.src), stage.legacy.contents(source.logs)
        result = source.stage()
        staged = source.output / result['input_sha256']
        saved = stage.legacy.contents(staged)
        with (staged / stage.engine.DB).open('rb') as src, machine.live.open('xb') as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fchown(dst.fileno(), recovery.WORKER.pw_uid, recovery.WORKER.pw_gid)
            os.fchmod(dst.fileno(), 0o640)
        self.assertEqual(rec.checksum(machine.live.read_bytes()), result['database_sha256'])
        self.history()
        counts = dict(meta=1, identity=1, offsets=0, observations=3, direct=2)
        self.assertEqual(result['counts'], counts)
        first = self.archive_and_restore(counts, 'retired-first')
        self.publish()
        self.history()
        self.publish(refresh=True)
        self.history(refresh=True)

        # A new current-origin event has not yet been consumed by the worker.
        # Its time must be in the next sealed snapshot even with empty logs
        # after a second restore, and the original first timestamp must remain.
        machine.started = stage.legacy.START
        machine.event('current', stage.RAW, age=20)
        second = self.archive_and_restore(counts, 'retired-second')
        self.assertNotEqual(first, second)
        self.publish(refresh=True)
        self.history(refresh=True, advanced=True)
        self.assertEqual(saved, stage.legacy.contents(staged))
        self.assertEqual(original, (stage.legacy.contents(source.src), stage.legacy.contents(source.logs)))


if __name__ == '__main__':
    unittest.main(verbosity=2)
