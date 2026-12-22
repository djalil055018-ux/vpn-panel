#!/usr/bin/env python3
"""Exercise real detached history rebuilds on an isolated Linux test machine."""
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT/'distribution/0.12.113'
TENANT = '00000000-0000-4000-8000-000000000311'
HASH = 'a'*64
RAW = 'e'*64


def load(path):
    spec = importlib.util.spec_from_file_location('fixture_'+path.stem, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


cli = load(ROOT/'tools/subscription-activity.py')
rec = cli.support('observer_recovery')
inputs = cli.support('observer_legacy_inputs')
engine = cli.support('observer_legacy_stage')
rename_new = cli.support('commerce_backup_setup').rename_new
legacy = load(ROOT/'tools/test-observer-legacy.py')
worker = pwd.getpwnam('nobody')
checker = pwd.getpwnam('daemon')
CREATE = """
import sqlite3,sys
from contextlib import closing
with closing(sqlite3.connect(sys.argv[1])) as db, db:
    db.executescript(sys.argv[2])
    db.execute("INSERT INTO identity VALUES(1,?)",(sys.argv[3],))
    db.execute("INSERT INTO meta VALUES('started_at',1700000000.125)")
    db.execute("INSERT INTO offsets VALUES('3:39',100)")
    db.execute("INSERT INTO direct VALUES (7,'legacy',1700000001.125,1700000004.125)")
    db.execute("INSERT INTO direct VALUES (99,'current',1700000003.125,1700000003.125)")
    db.execute("INSERT INTO observations VALUES (?,'','legacy',1700000002.125,1700000009.125,7)",('a'*64,))
"""
REPORT = """
from pathlib import Path
import sys,json,importlib.util
spec=importlib.util.spec_from_file_location('fixture',Path(sys.argv[1]))
s=importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
v=s.Observer(json.loads(sys.argv[2]),None)
v.initialize()
print(json.dumps(v.report()))
"""


class Stage(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0)
        self.addCleanup(os.umask, os.umask(0o077))
        scratch = Path(os.environ.get('PAUK_TEST_BASE', '/var/lib/pauk-observer-tests'))
        rec.parents(scratch)
        tmp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.base.chmod(0o711)
        self.src, self.logs = self.base/inputs.STATE, self.base/inputs.LOGS
        for parent in (self.base/'var', self.base/'var/lib', self.base/'var/log'):
            parent.mkdir()
            parent.chmod(0o755)
        self.own(self.src, worker.pw_uid)
        self.own(self.logs, 0)
        self.files = cli.sources()
        self.db = self.src/inputs.DB
        self.command(CREATE, str(self.db), legacy.SCHEMA, TENANT)
        self.db.chmod(0o640)
        self.publish(self.src/inputs.MAP, json.dumps(dict(
            tenant_id=TENANT, generated_at=time.time(), accounts={'h:'+HASH:7})).encode())
        self.publish(self.logs/'events.log.1', legacy.event(HASH, 0.125, 'legacy'))
        self.log = self.logs/'events.log'
        self.publish(self.log, legacy.event(HASH, 8)+legacy.event(RAW, 7))
        self.output = self.base/engine.OUTPUT
        self.calls = 0

    def own(self, path, uid):
        path.mkdir()
        os.chown(path, uid, worker.pw_gid)
        path.chmod(0o750)

    def publish(self, file, data):
        file.write_bytes(data)
        os.chown(file, 0, worker.pw_gid)
        file.chmod(0o640)

    def command(self, code, *args):
        return subprocess.check_output(['/usr/bin/python3','-I','-B','-c',code,*args], cwd='/',
                   env=rec.CLEAN_ENV, user=worker.pw_uid, group=worker.pw_gid, extra_groups=[],
                   stdin=subprocess.DEVNULL, timeout=30, umask=0o077)

    def check_stopped(self):
        self.calls += 1

    def stage(self, publish=True, **extra):
        result = engine.stage(rec, inputs, DIST, self.files, rename_new, TENANT, root=self.base,
                              publish=publish, reader_name=worker.pw_name, checker_name=checker.pw_name,
                              require_stopped=extra.get('guard', self.check_stopped))
        self.assertEqual(list((self.base/engine.SCRATCH).iterdir()), [])
        self.assertFalse(result['activated'])
        self.assertTrue(result['independently_rebuilt'])
        self.assertNotIn(TENANT, json.dumps(result))
        self.assertNotIn(HASH, json.dumps(result))
        return result

    def test_check_publish_repeat(self):
        old = legacy.contents(self.src), legacy.contents(self.logs)
        preview = self.stage(False)
        self.assertEqual(preview['status'], 'compatible')
        self.assertFalse(preview['changed'])
        self.assertEqual(self.calls, 0)
        self.assertFalse(self.output.exists())
        result = self.stage()
        self.assertTrue(result['changed'])
        self.assertEqual(result['counts'], dict(meta=1, identity=1, offsets=0, observations=3, direct=2))
        self.assertEqual(result['log_rows'], 3)
        self.assertEqual(result['database_sha256'], preview['database_sha256'])
        folder = self.output/result['input_sha256']
        before = legacy.contents(folder)
        self.assertEqual(set(before), {Path(engine.DB), Path(engine.NOTE)})
        self.assertTrue(all(stat.S_IMODE(mode) == 0o600 for mode, _ in before.values()))
        self.assertGreaterEqual(self.calls, 2)
        again = self.stage()
        self.assertEqual(again, dict(result, changed=False))
        self.assertEqual(before, legacy.contents(folder))
        self.assertEqual(old, (legacy.contents(self.src), legacy.contents(self.logs)))

    def test_new_source_never_replaces_old_copy(self):
        first = self.stage()
        previous = self.output/first['input_sha256']
        before = legacy.contents(previous)
        with self.log.open('ab') as out:
            out.write(legacy.event(HASH, 12))
        second = self.stage()
        self.assertNotEqual(first['database_sha256'], second['database_sha256'])
        self.assertNotEqual(first['input_sha256'], second['input_sha256'])
        self.assertEqual(legacy.contents(previous), before)

    def test_preserve_existing_output(self):
        initial = self.stage()
        db = self.output/initial['input_sha256']/engine.DB
        db.write_bytes(b'owner file')
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(db.read_bytes(), b'owner file')

    def test_refuse_new_activity_before_commit(self):
        def append():
            self.calls += 1
            if self.calls == 3:
                with self.log.open('ab') as stream:
                    stream.write(legacy.event(RAW, 11))
        with self.assertRaises(ValueError):
            self.stage(guard=append)
        self.assertEqual(self.calls, 3)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(self.stage()['log_rows'], 4)

    def test_second_reader_must_agree(self):
        original = engine.run_once
        def disagree(*args):
            path, result = original(*args)
            if args[-1] == 'second':
                result['counts']['direct'] += 1
            return path, result
        with patch.object(engine, 'run_once', disagree), self.assertRaises(ValueError):
            self.stage()
        self.assertFalse(self.output.exists())

    def test_active_writer_blocks_publish(self):
        def active():
            raise RuntimeError('active')
        with self.assertRaises(RuntimeError):
            self.stage(guard=active)
        self.assertFalse(self.output.exists())

    def test_publication_interruption_and_resume(self):
        with patch.object(engine, 'saved', side_effect=OSError()), self.assertRaises(OSError):
            self.stage()
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertTrue(self.stage()['changed'])

    def test_stage_runs_in_v2_and_resolves_unmatched_rows_after_refresh(self):
        result = self.stage()
        data = self.base/'v2-data'
        mapping = self.base/'v2-map'
        logs = self.base/'v2-logs'
        self.own(data, worker.pw_uid)
        self.own(mapping, 0)
        self.own(logs, 0)
        db = data/engine.DB
        shutil.copyfile(self.output/result['input_sha256']/engine.DB, db)
        os.chown(db, worker.pw_uid, worker.pw_gid)
        db.chmod(0o640)
        marker = {'purpose':'pauk-subscription-activity-map-directory-v2','nonce':'3'*48,'path':str(mapping)}
        own = mapping/'.pauk-owner.json'
        self.publish(own, json.dumps(marker).encode())
        own.chmod(0o644)
        cfg = {'map_directory':str(mapping),'log_directory':str(logs),'data_directory':str(data),
               'tenant_id':TENANT,'nonce':marker['nonce']}
        def report(accounts):
            self.publish(mapping/'accounts.json', json.dumps(dict(
                schema=1, purpose='pauk-subscription-activity-map-v2', generated_at=time.time(),
                tenant_id=TENANT, accounts=accounts)).encode())
            return json.loads(self.command(REPORT, str(DIST/'observer/service.py'), json.dumps(cfg)))
        first = report({'h:'+HASH:7})
        self.assertEqual(first['started_at'], '2023-11-14T22:13:20.125000+00:00')
        self.assertEqual(first['accounts'], {'7':{
            'legacy':{'first':'2023-11-14T22:13:20.250000+00:00','last':'2023-11-14T22:13:29.125000+00:00'},
            'current':{'first':'2023-11-14T22:13:28.125000+00:00','last':'2023-11-14T22:13:28.125000+00:00'}}})
        second = report({'h:'+HASH:7, 'h:'+RAW:8, 'h:'+'f'*64:99})
        self.assertEqual(second['accounts']['7'], first['accounts']['7'])
        self.assertEqual(second['accounts']['8']['current']['first'], '2023-11-14T22:13:27.125000+00:00')
        self.assertEqual(second['accounts']['99']['current']['last'], '2023-11-14T22:13:23.125000+00:00')


if __name__ == '__main__':
    unittest.main()
