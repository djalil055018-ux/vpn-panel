#!/usr/bin/env python3
"""Exercise offline conversion of synthetic 0.1.1 subscription history as a Linux user."""
from contextlib import closing
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time
import unittest


SUPPORT = Path(__file__).resolve().parents[1] / 'distribution/0.12.113/support'
spec = importlib.util.spec_from_file_location('observer_legacy', SUPPORT / 'observer_legacy.py')
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)

TENANT = '00000000-0000-4000-8000-000000000311'
FOREIGN = '00000000-0000-4000-8000-000000000312'
A, B, C, D, N = (x * 64 for x in 'abcd5')
START = 1700000000.125

# Independent fixture from the old worker. Do not construct it with the converter.
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value REAL NOT NULL);
CREATE TABLE IF NOT EXISTS offsets (file TEXT PRIMARY KEY, position INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), tenant_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS observations (
 fingerprint TEXT NOT NULL, native TEXT NOT NULL, origin TEXT NOT NULL,
 first REAL NOT NULL, last REAL NOT NULL, account INTEGER,
 PRIMARY KEY(fingerprint,native,origin));
CREATE TABLE IF NOT EXISTS direct (
 account INTEGER NOT NULL, origin TEXT NOT NULL, first REAL NOT NULL, last REAL NOT NULL,
 PRIMARY KEY(account,origin));
"""


def event(fingerprint, delta, origin='current', **extra):
    return json.dumps({'h': fingerprint, 't': START + delta, 'origin': origin, **extra}).encode() + b'\n'


def contents(directory):
    return {p.relative_to(directory): (p.stat().st_mode, hashlib.sha256(p.read_bytes()).digest())
            for p in directory.rglob('*') if p.is_file()}


class LegacyHistory(unittest.TestCase):
    def setUp(self):
        if os.geteuid() == 0:
            self.fail('Run this test suite as an unprivileged user')
        self.addCleanup(os.umask, os.umask(0o077))
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        base = Path(scratch.name).resolve()
        self.src, self.out = base/'source', base/'output'
        self.logs = self.src/'logs'
        for directory in (self.src, self.logs, self.out):
            directory.mkdir(mode=0o700)
        self.target = self.out/'converted.sqlite3'
        self.db = self.src/'activity.sqlite3'
        self.log = self.logs/'events.log'
        self.log.write_bytes(b'')
        self.mapping()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executescript(SCHEMA)
            db.execute("INSERT INTO meta VALUES('started_at',?)", (START,))
            db.execute('INSERT INTO identity VALUES(1,?)', (TENANT,))

    def mapping(self, *, tenant=TENANT, age=0, accounts=None):
        data = {'generated_at': time.time() - age, 'tenant_id': tenant,
                'accounts': {'h:'+A: 7, 'n:'+N: 8} if accounts is None else accounts}
        (self.src/'accounts.json').write_text(json.dumps(data), encoding='utf-8')

    def edit(self, sql, *args):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(sql, args)

    def convert(self, target=None):
        target = target or self.target
        before = contents(self.src)
        result = legacy.convert(self.src, target, TENANT)
        self.assertEqual(contents(self.src), before)
        with closing(sqlite3.connect(target.as_uri()+'?mode=ro&immutable=1', uri=True)) as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
            rows = {name: db.execute('SELECT * FROM '+name+' ORDER BY '+order).fetchall()
                    for name, order in [('meta','1'), ('identity','1'), ('offsets','1'),
                                        ('observations','1,2,3'), ('direct','1,2')]}
        self.assertEqual(result['counts'], {k: len(v) for k,v in rows.items()})
        self.assertEqual(rows['identity'], [(1, TENANT)])
        self.assertEqual(rows['meta'], [('started_at', START)])
        self.assertEqual(rows['offsets'], [])
        return rows

    def reject(self):
        before = contents(self.src), contents(self.out)
        with self.assertRaises((ValueError, OSError)):
            legacy.convert(self.src, self.target, TENANT)
        self.assertEqual((contents(self.src), contents(self.out)), before)

    def test_exact_history_including_hidden_and_pending_accounts(self):
        direct = [(7, 'current', START+9, START+10.75), (7, 'legacy', START+2, START+4),
                  (101, 'current', START+1, START+1)]
        observations = [(A, '', 'legacy', START+3, START+7, 7),
                        (B, N, 'current', START+4, START+4, 8),
                        (C, '', 'current', START+1, START+3, None),
                        (D, '', 'legacy', START+5, START+6, 101)]
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executemany('INSERT INTO direct VALUES(?,?,?,?)', direct)
            db.executemany('INSERT INTO observations VALUES(?,?,?,?,?,?)', observations)
        result = self.convert()
        self.assertEqual(result['direct'], direct)
        self.assertEqual(result['observations'], observations)

    def test_rotated_logs_replay_both_sides_of_an_old_cursor(self):
        self.edit('INSERT INTO observations VALUES(?,?,?,?,?,?)', A, '', 'current', START+2, START+4, 7)
        rotated = self.logs/'events.log.1'
        before = event(A, 1.25, old_field=1)
        rotated.write_bytes(before + event(A, 2, n='') + event(A, 6, 'legacy'))
        self.log.write_bytes(event(A, 8) + event(B, 10, n=N) + event(A, 8) + event(C, 7))
        for path, cursor in [(rotated, len(before)), (self.log, 1000000)]:
            info = path.stat()
            self.edit('INSERT INTO offsets VALUES(?,?)', f'{info.st_dev}:{info.st_ino}', cursor)
        result = self.convert()
        self.assertEqual(result['observations'], [
            (A, '', 'current', START+1.25, START+8, 7),
            (A, '', 'legacy', START+6, START+6, 7),
            (B, N, 'current', START+10, START+10, 8),
            (C, '', 'current', START+7, START+7, None)])
        self.assertEqual(result, self.convert(self.out/'repeated.sqlite3'))
        self.reject()  # Existing target remains intact.

    def test_committed_rows_in_detached_wal(self):
        live = self.src.parent/'live.sqlite3'
        shutil.copyfile(self.db, live)
        with closing(sqlite3.connect(live)) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode=WAL').fetchone(), ('wal',))
            db.execute('PRAGMA wal_autocheckpoint=0')
            db.execute("INSERT INTO direct VALUES(8,'current',?,?)", (START+1, START+4))
            db.commit()
            shutil.copyfile(live, self.db)
            shutil.copyfile(Path(str(live)+'-wal'), self.src/'activity.sqlite3-wal')
        with closing(sqlite3.connect(self.db.as_uri()+'?mode=ro&immutable=1', uri=True)) as base:
            self.assertEqual(base.execute('SELECT count(*) FROM direct').fetchone(), (0,))
        self.assertEqual(self.convert()['direct'], [(8, 'current', START+1, START+4)])

    def test_partial_final_wal_transaction_never_publishes_the_previous_state(self):
        live = self.src.parent/'source-with-two-transactions.sqlite3'
        shutil.copyfile(self.db, live)
        with closing(sqlite3.connect(live)) as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('PRAGMA wal_autocheckpoint=0')
            for value in (8, 9):
                db.execute("INSERT INTO direct VALUES(?,'legacy',?,?)", (value, START, START+value))
                db.commit()
            shutil.copyfile(live, self.db)
            data = Path(str(live)+'-wal').read_bytes()
        wal = self.src/'activity.sqlite3-wal'
        for invalid in [data[:-1], data[:-1] + bytes([data[-1] ^ 1])]:
            wal.write_bytes(invalid)
            self.reject()
        wal.write_bytes(data)
        self.assertEqual(len(self.convert()['direct']), 2)

    def test_wal_reuse_after_checkpoint(self):
        live = self.src.parent/'checkpoint.sqlite3'
        shutil.copyfile(self.db, live)
        with closing(sqlite3.connect(live)) as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('PRAGMA wal_autocheckpoint=0')
            for value in (7, 8, 9):
                db.execute("INSERT INTO direct VALUES(?,'current',?,?)", (value, START, START+value))
                db.commit()
            self.assertEqual(db.execute('PRAGMA wal_checkpoint(RESTART)').fetchone()[0], 0)
            db.execute("UPDATE direct SET last=? WHERE account=7", (START+37,))
            db.commit()
            shutil.copyfile(live, self.db)
            shutil.copyfile(Path(str(live)+'-wal'), self.src/'activity.sqlite3-wal')
        self.assertEqual(self.convert()['direct'][0], (7, 'current', START, START+37))

    def test_expired_map_does_not_bind_pending_records(self):
        self.mapping(age=600)
        self.edit('INSERT INTO observations VALUES(?,?,?,?,?,?)', A, '', 'legacy', START+1, START+1, 7)
        self.log.write_bytes(event(A, 5, 'legacy') + event(A, 6) + event(B, 2, n=N))
        self.assertEqual(self.convert()['observations'], [
            (A, '', 'current', START+6, START+6, None),
            (A, '', 'legacy', START+1, START+5, 7),
            (B, N, 'current', START+2, START+2, None)])

    def test_wrong_database_tenant(self):
        self.edit('UPDATE identity SET tenant_id=?', FOREIGN)
        self.reject()

    def test_wrong_mapping_tenant_even_if_expired(self):
        for age in (0, 600):
            with self.subTest(age=age):
                self.mapping(tenant=FOREIGN, age=age)
                self.reject()

    def test_four_table_history_needs_separate_confirmation(self):
        self.edit('DROP TABLE identity')
        self.reject()

    def test_unbound_identity(self):
        self.edit('DELETE FROM identity')
        self.reject()

    def test_conflicting_native_and_alias(self):
        self.log.write_bytes(event(A, 3, n=N))
        self.reject()

    def test_saved_account_cannot_be_reassigned(self):
        self.edit('INSERT INTO observations VALUES(?,?,?,?,?,?)', A, '', 'current', START+1, START+2, 8)
        self.reject()

    def test_invalid_time_order(self):
        self.edit('INSERT INTO direct VALUES(?,?,?,?)', 7, 'legacy', START+10, START+1)
        self.reject()

    def test_incomplete_or_invalid_event_never_publishes_partial_history(self):
        for tail in (event(B, 2)[:-1], b'{\n', event(A, 3, 'unknown'), event('invalid', 3)):
            with self.subTest(tail=tail[:10]):
                self.log.write_bytes(event(A, 1) + tail)
                self.reject()
        self.log.write_bytes(event(A, 1) + event(B, 2))
        self.assertEqual(len(self.convert()['observations']), 2)


if __name__ == '__main__':
    unittest.main()
