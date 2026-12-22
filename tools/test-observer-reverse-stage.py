#!/usr/bin/env python3
"""Real 0.1.1 export -> native import -> activity -> detached rollback."""
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import unittest
from unittest.mock import patch


path = Path(__file__).with_name('test-observer-legacy-import.py')
spec = importlib.util.spec_from_file_location('reverse_import', path)
forward = importlib.util.module_from_spec(spec)
spec.loader.exec_module(forward)
src = forward.src
reverse = src.cli.support('observer_reverse_stage')
inputs = src.cli.support('observer_reverse_inputs')
START = src.legacy.START
SQL = """
import sqlite3,sys
from contextlib import closing
with closing(sqlite3.connect(sys.argv[1])) as db, db:
    db.executescript(sys.argv[2])
"""


def interval(first, last):
    def utc(t):
        return datetime.fromtimestamp(START+t, timezone.utc).isoformat()
    return {'first':utc(first), 'last':utc(last)}


class Reverse(unittest.TestCase):
    def setUp(self):
        installation = forward.Import()
        self.addCleanup(installation.doCleanups)
        installation.setUp()
        self.assertTrue(installation.apply()['history_imported'])
        self.app = installation
        self.orig = installation.original
        self.worker = installation.f.worker
        self.pin = installation.pin
        self.tenant = src.TENANT
        self.base = self.orig.base
        self.root = installation.root
        self.output = self.root/reverse.OUTPUT
        self.map = self.root/src.rec.MAP/'accounts.json'
        self.log = self.root/src.rec.LOGS/'events.log'
        self.accounts = {'h:'+src.HASH:7, 'h:'+src.RAW:8}
        self.expected = {'7':{'legacy':interval(.125,21), 'current':interval(8,33)},
                         '8':{'legacy':interval(14,14), 'current':interval(7,7)},
                         '99':{'current':interval(3,3)}}
        self.sql(f"""
           UPDATE direct SET last={START+21} WHERE account=7;
           INSERT INTO direct VALUES(7,'current',{START+17},{START+24});
        """)
        self.log.write_bytes(src.legacy.event(src.HASH,33,n='') + src.legacy.event(src.RAW,14,'legacy',n=''))
        self.calls = 0

    def sql(self, sql):
        self.orig.command(SQL, str(self.app.db), sql)

    def guard(self):
        self.calls += 1

    def stage(self, publish=True, guard=None, verify_pin=None):
        answer = reverse.stage(self.worker, inputs, src.DIST, self.orig.files, self.tenant, self.pin,
                               publish=publish, verify_pin=verify_pin,
                               reader_name=src.worker.pw_name, checker_name=src.checker.pw_name,
                               require_stopped=guard or self.guard)
        self.folder = self.output/answer['input_sha256']
        self.assertTrue(answer['prior_intervals_preserved'] and answer['independently_rebuilt'])
        self.assertFalse(answer['activated'])
        self.assertEqual(list((self.root/src.engine.SCRATCH).iterdir()), [])
        for private in [self.pin,self.tenant,src.HASH,src.RAW]:
            self.assertNotIn(private, json.dumps(answer))
        return answer

    def test_preview_repeat_and_unmodified_originals(self):
        old = [self.app.package, self.root/src.rec.DATA, self.map.parent, self.log.parent]
        old_files = [src.legacy.contents(path) for path in old]
        preview = self.stage(False)
        self.assertFalse(self.output.exists())
        self.assertFalse(preview['changed'])
        self.assertNotIn('rollback_history',preview)
        self.assertEqual(self.calls,0)
        first = self.stage()
        self.assertEqual(first['database_sha256'],preview['database_sha256'])
        self.assertTrue(first['changed'])
        self.assertEqual(first['log_rows'],2)
        self.assertEqual(first['started_at'], START)
        self.assertEqual(first['version'],'0.1.1')
        self.assertEqual(first['counts'],dict(meta=1, identity=1, offsets=0, observations=4, direct=3))
        self.assertEqual(set(p.name for p in self.folder.iterdir()),{'activity.sqlite3','receipt.json'})
        self.assertEqual(stat.S_IMODE(self.folder.stat().st_mode),0o700)
        for file in self.folder.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode),0o600)
        receipt = (self.folder/'receipt.json').read_bytes()
        self.assertEqual(first['rollback_history'],first['input_sha256']+'.'+src.rec.checksum(receipt))
        self.assertEqual(json.loads(receipt)['legacy_history'],self.pin)
        self.assertEqual(self.stage(),dict(first,changed=False))
        self.assertEqual(old_files,[src.legacy.contents(path) for path in old])
        self.assertEqual(self.app.customers.read_bytes(),b'original customer\n')
        self.assertEqual(self.app.settings.read_bytes(),b'OWNER_SETTING=preserved\n')

    def test_multiple_snapshots_preserve_old_exports(self):
        first = self.stage()
        prior = self.folder
        before = src.legacy.contents(prior)
        with self.log.open('ab') as out:
            out.write(src.legacy.event(src.HASH,42,n=''))
        newer = self.stage()
        self.assertNotEqual(first['rollback_history'],newer['rollback_history'])
        self.assertEqual(before,src.legacy.contents(prior))

    def test_verify_rebuilds_without_writing(self):
        first = self.stage()
        before = src.legacy.contents(self.output)
        self.calls = 0
        engine = self.worker.history.staging
        with patch.object(engine,'persist',side_effect=AssertionError('unexpected publication')):
            result = self.stage(False,verify_pin=first['rollback_history'])
        self.assertEqual(result,dict(first,status='verified',changed=False))
        self.assertEqual(self.calls,3)
        self.assertEqual(before,src.legacy.contents(self.output))

    def test_verify_refuses_to_recreate_missing_package(self):
        pin = self.stage()['rollback_history']
        self.folder.rename(self.folder.with_name('offline'))
        with self.assertRaises((ValueError,OSError)):
            self.stage(False,verify_pin=pin)
        self.assertFalse(self.folder.exists())

    def test_verify_detects_new_activity_without_publishing(self):
        pin = self.stage()['rollback_history']
        before = src.legacy.contents(self.output)
        with self.log.open('ab') as out:
            out.write(src.legacy.event(src.HASH,44,n=''))
        with self.assertRaises(ValueError):
            self.stage(False,verify_pin=pin)
        self.assertEqual(before,src.legacy.contents(self.output))
        newer = self.stage()['rollback_history']
        self.assertNotEqual(pin,newer)
        self.assertEqual(self.stage(False,verify_pin=newer)['status'],'verified')

    def test_verify_requires_original_receipt_and_matching_database(self):
        pin = self.stage()['rollback_history']
        wrong = pin[:-1]+('b' if pin[-1]=='a' else 'a')
        with self.assertRaises(ValueError):
            self.stage(False,verify_pin=wrong)
        with (self.folder/'activity.sqlite3').open('ab') as out:
            out.write(b'changed')
        with self.assertRaises(ValueError):
            self.stage(False,verify_pin=pin)

    def test_verify_refuses_restart_before_returning(self):
        pin = self.stage()['rollback_history']
        self.calls = 0
        def fenced():
            self.guard()
            if self.calls == 3:
                raise RuntimeError('writer restarted')
        with self.assertRaises(RuntimeError):
            self.stage(False,guard=fenced,verify_pin=pin)
        self.assertEqual(self.calls,3)

    def test_no_current_data_on_pin_mismatch(self):
        self.pin = 'c'*64+self.pin[64:]
        with self.assertRaises((ValueError, OSError)):
            self.stage()
        self.assertFalse(self.output.exists())

    def test_forward_package_required(self):
        self.app.package.rename(self.app.package.with_name('offline'))
        with self.assertRaises((ValueError,OSError)):
            self.stage()

    def test_receipt_must_be_for_this_source(self):
        self.tenant = src.legacy.FOREIGN
        with self.assertRaises(ValueError):
            self.stage()

    def test_no_snapshot_for_incomplete_import(self):
        doc=self.worker.receipt()
        self.worker.save(doc,'services')
        with self.assertRaises(ValueError):
            self.stage()

    def test_lost_inactive_direct_row_with_unchanged_counts(self):
        self.sql("UPDATE direct SET account=100 WHERE account=99;")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse(self.output.exists())

    def test_shorter_interval_in_direct_row(self):
        self.sql(f"UPDATE direct SET first={START+2} WHERE account=7 AND origin='legacy';")
        with self.assertRaises(ValueError):
            self.stage()

    def test_shorter_interval_in_legacy_record(self):
        self.sql(f"UPDATE observations SET last={START+4} WHERE origin='legacy';")
        with self.assertRaises(ValueError):
            self.stage()

    def test_account_reassignment_even_with_consistent_current_map(self):
        mapping=json.loads(self.map.read_bytes())
        mapping['accounts']['h:'+src.HASH]=14
        self.map.write_text(json.dumps(mapping))
        self.sql(f"UPDATE observations SET account=14 WHERE fingerprint='{src.HASH}';")
        with self.assertRaises(ValueError):
            self.stage()

    def test_start_time_must_match_import(self):
        self.sql(f"UPDATE meta SET value={START-1};")
        with self.assertRaises(ValueError):
            self.stage()

    def test_strict_map_version(self):
        obj = json.loads(self.map.read_bytes())
        for field in ('schema','purpose'):
            obj.pop(field)
        self.map.write_text(json.dumps(obj))
        with self.assertRaises(ValueError):
            self.stage()

    def test_reject_records_the_native_service_does_not_ingest(self):
        for extra in ({}, {'n':'','unexpected':True}):
            self.log.write_bytes(src.legacy.event(src.HASH,44,**extra))
            with self.assertRaises((ValueError,RuntimeError)):
                self.stage()
        self.assertFalse(self.output.exists())

    def test_real_native_report_and_committed_wal_survive_return(self):
        # A second open connection prevents the final writer from checkpointing.
        # Exiting the test subprocess leaves no open handle on the source.
        cfg = json.loads((self.root/src.rec.CONFIG).read_bytes())
        code = src.REPORT.replace('print(json.dumps(v.report()))', """
import os
with v.connection() as keep:
    keep.execute('SELECT count(*) FROM direct').fetchone()
    v.record(7,'legacy')
    print(json.dumps(v.report()),flush=True)
    os._exit(0)
""")
        live = json.loads(self.orig.command(code,str(src.DIST/'observer/service.py'),json.dumps(cfg)))
        self.assertEqual(live['accounts']['7']['current'], self.expected['7']['current'])
        self.assertEqual(live['accounts']['8'], self.expected['8'])
        self.assertNotIn('99',live['accounts'])
        self.assertTrue(self.stage()['wal'])
        view = self.base/'returned.sqlite3'
        shutil.copyfile(self.folder/'activity.sqlite3', view)
        os.chown(view, src.worker.pw_uid, src.worker.pw_gid)
        code = """
import sqlite3,sys
from pathlib import Path
db=sqlite3.connect(Path(sys.argv[1]).as_uri()+'?mode=ro&immutable=1',uri=True)
print(db.execute("SELECT last FROM direct WHERE account=7 AND origin='legacy'").fetchone()[0])
"""
        latest = float(self.orig.command(code, str(view)))
        self.assertGreater(latest,START+21)
        self.assertEqual(datetime.fromtimestamp(latest,timezone.utc).isoformat(),live['accounts']['7']['legacy']['last'])

    def test_truncated_tail_must_not_omit_event(self):
        self.log.write_bytes(self.log.read_bytes()[:-1])
        with self.assertRaises(ValueError):
            self.stage()

    def test_must_be_stopped_at_commit(self):
        def unstable():
            self.guard()
            if self.calls==3:
                raise RuntimeError('writer restarted')
        with self.assertRaises(RuntimeError):
            self.stage(guard=unstable)
        self.assertFalse(any(self.output.iterdir()))
        self.assertTrue(self.stage()['changed'])

    def test_publication_interruption_and_recovery(self):
        engine = self.worker.history.staging
        saved = engine.saved
        def interrupt(folder, note, rec):
            saved(folder,note,rec)
            if note['purpose'] == 'pauk-observer-rollback-stage':
                self.assertEqual(folder.name,'history')
                self.assertEqual(folder.parent.parent,self.output)
                raise OSError('interrupted after staging both files')
        with patch.object(engine,'saved',side_effect=interrupt), self.assertRaisesRegex(OSError,'after staging'):
            self.stage()
        self.assertFalse(any(self.output.iterdir()))
        self.assertTrue(self.stage()['changed'])

    def test_old_output_is_never_replaced(self):
        self.stage()
        path=self.folder/'receipt.json'
        path.write_bytes(b'preserve this')
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(path.read_bytes(), b'preserve this')


if __name__ == '__main__':
    unittest.main(verbosity=2)
