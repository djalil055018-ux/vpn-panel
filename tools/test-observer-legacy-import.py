#!/usr/bin/env python3
"""Exercise legacy seeding and first-start resume on synthetic installations."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
from types import SimpleNamespace
import unittest


def fixture(suffix):
    import importlib.util
    path = Path(__file__).with_name('test-observer-'+suffix+'.py')
    spec = importlib.util.spec_from_file_location('fixture_'+suffix, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


src = fixture('legacy-stage')
setup = fixture('setup')
history = src.cli.support('observer_legacy_import')
mapper = src.load(src.DIST/'observer/account_map.py')
BINDING = SimpleNamespace(**{**vars(setup.BINDING), 'tenant':src.TENANT})


class Database:
    """Only SQL transport is simulated. The shipped publisher builds the map."""
    def __init__(self):
        self.account = 7
        self.fetched = False

    def database_source_identity(self, *, require_controller):
        return 'original' if require_controller else None

    def Snapshot(self, name):
        if name != 'vpn-platform-postgres':
            raise ValueError()
        self.fetched = False
        return self

    def query(self, text, **kwargs):
        if text == 'SHOW transaction_read_only;':
            return ['on']
        if text == 'SHOW transaction_isolation;':
            return ['repeatable read']
        if text.startswith('SELECT tenant_id::text'):
            return [src.TENANT]
        if text.startswith('FETCH'):
            if self.fetched:
                return []
            self.fetched = True
            return [json.dumps(['h:'+src.HASH,self.account]), json.dumps(['h:'+src.RAW,8])]
        if text.startswith(('BEGIN ', 'DECLARE ')):
            return []
        raise AssertionError('Unexpected database query')

    def close(self):
        pass


class Import(unittest.TestCase):
    def setUp(self):
        self.original = src.Stage()
        self.addCleanup(self.original.doCleanups)
        self.original.setUp()
        self.seed = self.original.stage()
        self.pin = self.seed['legacy_history']
        self.root = self.original.base/'new'
        self.root.mkdir()
        self.root.chmod(0o755)
        self.f = setup.Fixture(self.root)
        self.f.initialize()
        self.settings = self.root/'etc/vpn-platform/web.env'
        self.customers = self.root/'var/lib/vpn-platform/synthetic-customers'
        self.rootdirs()
        self.package = self.root/src.engine.OUTPUT
        shutil.copytree(self.original.output, self.package)
        self.image = self.package/self.seed['input_sha256']/src.engine.DB
        self.db = self.root/src.rec.DATABASE
        self.pg = Database()
        self.starts = 0
        self.attach(self.pin)

    def rootdirs(self):
        for name in ['var','var/lib','usr','usr/local','usr/local/share']:
            (self.root/name).chmod(0o755)

    def attach(self, pin):
        self.f = setup.Fixture(self.root)
        self.f.worker.history = history.History(pin,src.rec,src.engine,mapper,root=self.root,
                                                source_user='nobody',validator='daemon')
        self.f.host.pg = self.pg
        self.f.host.start = self.start
        self.f.host.verify = self.verify
        self.f.host.enable_log_reopen = lambda: (self.root/src.rec.LOGS).chmod(0o751)

    def start(self, binding):
        self.starts += 1
        self.assertTrue(self.db.is_file())
        self.verify(binding, require_active=True)

    def verify(self, binding, *, require_active):
        self.assertEqual(self.f.host.history_started_at, 1700000000.125)
        cfg = json.loads((self.root/src.rec.CONFIG).read_bytes())
        out = self.original.command(src.REPORT,str(src.DIST/'observer/service.py'),json.dumps(cfg))
        report = json.loads(out)
        self.assertEqual(report['started_at'],'2023-11-14T22:13:20.125000+00:00')
        self.assertEqual(report['accounts']['7']['legacy']['last'],'2023-11-14T22:13:29.125000+00:00')
        self.assertEqual(report['accounts']['8']['current']['first'],'2023-11-14T22:13:27.125000+00:00')
        return dict(observer=True, timer=True)

    def apply(self, install=True):
        return self.f.apply(binding=BINDING,install=install)

    def test_seed_and_reuse_without_export(self):
        self.assertEqual(self.apply(False)['status'],'compatible')
        self.assertFalse(self.db.exists())
        result = self.apply()
        self.assertTrue(result['history_imported'])
        self.assertEqual(self.starts,1)
        self.assertEqual(self.db.stat().st_uid,src.worker.pw_uid)
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode),0o640)
        self.package.rename(self.package.with_name('offline'))
        self.attach(None)
        before = self.db.stat().st_ino
        self.assertFalse(self.apply()['changed'])
        self.assertEqual(before, self.db.stat().st_ino)
        self.assertEqual(self.starts,1)
        self.assertEqual(self.customers.read_bytes(),b'original customer\n')
        self.assertEqual(self.settings.read_bytes(),b'OWNER_SETTING=preserved\n')

    def test_missing_or_changed_package(self):
        for suffix in ('missing','changed'):
            with self.subTest(suffix=suffix):
                if suffix=='missing':
                    self.attach('0'*64+self.pin[64:])
                else:
                    self.attach(self.pin)
                    self.image.write_bytes(b'changed')
                with self.assertRaises((ValueError,OSError)):
                    self.apply()
                self.assertFalse(self.f.worker.state.exists())
                self.assertFalse(self.db.exists())

    def test_missing_pin_cannot_start_empty_with_staged_data(self):
        self.attach(None)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse(self.f.worker.state.exists())
        self.assertFalse(self.db.exists())

    def test_conflicting_account_stops_before_start(self):
        self.pg.account=71
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse(self.db.exists())
        self.assertEqual(self.starts,0)
        self.pg.account=7
        self.assertTrue(self.apply()['history_imported'])

    def test_change_selection_after_prepare(self):
        def stop(label):
            if label == 'receipt-prepared':
                raise setup.Stopped()
        self.f.worker.checkpoint=stop
        with self.assertRaises(setup.Stopped):
            self.apply()
        self.attach(self.pin.split('.')[0]+'.'+'1'*64)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse(self.db.exists())
        self.attach(None)
        self.assertTrue(self.apply()['history_imported'])

    def interrupt(self, label):
        def stop(point):
            if point == label:
                os._exit(56)
        child = os.fork()
        if child == 0:
            try:
                self.f.worker.checkpoint=stop
                self.apply()
            except BaseException:
                os._exit(2)
            os._exit(3)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child,0)[1]),56)
        self.attach(None)

    def test_resume_before_publication(self):
        self.interrupt('receipt-history')
        self.assertFalse(self.db.exists())
        self.assertTrue(self.apply()['history_imported'])

    def test_resume_after_publication(self):
        self.interrupt('history-published')
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).hexdigest(), self.seed['database_sha256'])
        ino=self.db.stat().st_ino
        self.assertTrue(self.apply()['history_imported'])
        self.assertEqual(self.db.stat().st_ino,ino)

    def test_preexisting_state_after_interruption(self):
        self.interrupt('receipt-history')
        self.db.write_bytes(b'owner data')
        with self.assertRaises((ValueError, OSError)):
            self.apply()
        self.assertEqual(self.db.read_bytes(),b'owner data')
        self.assertEqual(self.starts,0)

    def test_never_start_empty_after_losing_committed_seed(self):
        self.interrupt('receipt-services')
        self.db.rename(self.db.with_name('offline.sqlite3'))
        with self.assertRaises((ValueError, OSError)):
            self.apply()
        self.assertEqual(self.starts,0)

    def test_previous_installation_cannot_be_replaced(self):
        self.apply()
        ino = self.db.stat().st_ino
        self.attach('a'*64+'.'+'b'*64)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(ino,self.db.stat().st_ino)


if __name__ == '__main__':
    unittest.main()
