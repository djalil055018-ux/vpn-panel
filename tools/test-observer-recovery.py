#!/usr/bin/env python3
"""Round trip the real worker, online WAL database, native archive and vault.

All addresses, events, account IDs, paths and tenant records are synthetic.
Only PostgreSQL and installed systemd metadata use local fixtures.
"""
from functools import partial
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import secrets
import select
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest

DIST = Path(__file__).resolve().parents[1] / 'distribution/0.12.113'
SUPPORT = DIST / 'support'
VAULT = DIST / 'backup/vault-panel'
sys.path.insert(0, str(VAULT))
import native as vault


def module(path):
    spec = importlib.util.spec_from_file_location('test_' + path.stem, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


r = module(SUPPORT / 'observer_recovery.py')
mapper = module(DIST / 'observer/account_map.py')
TENANT = '00000000-0000-4000-8000-000000000111'
WORKER = pwd.getpwnam('nobody')
VALIDATOR = pwd.getpwnam('daemon')
ENV = {'LANG': 'C.UTF-8', 'PATH': '/usr/bin:/bin'}
HASH = '1' * 64
FRESH = '2' * 64
NATIVE = '3' * 64
WORK = """import importlib.util,sys,json
from pathlib import Path
p=Path(sys.argv[1])
s=importlib.util.spec_from_file_location('fixture_service',p.parent/'service.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
cfg=m.common.validate_configuration(m.common.document(p,maximum=16384))
w=m.Observer(cfg,None)
w.initialize()
"""


class Recovery(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        scratch = Path('/var/lib/pauk-observer-tests')
        r.parents(scratch)
        tmp = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.base.chmod(0o755)
        self.root = self.base/'machine'
        self.runtime = self.base/'runtime'
        self.live = self.root/r.DATABASE
        self.log = self.root/r.LOGS/'events.log'
        self.map = self.root/r.MAP/'accounts.json'
        self.config = {'purpose':'pauk-subscription-activity-v2', 'schema':1, 'tenant_id':TENANT,
                       'nonce':secrets.token_hex(24), 'port':19449, 'key_sha256':secrets.token_hex(32),
                       'data_directory':str(self.root/r.DATA), 'map_directory':str(self.root/r.MAP),
                       'log_directory':str(self.root/r.LOGS)}
        self.options = dict(staging=self.runtime, source_user=WORKER.pw_name, validator=VALIDATOR.pw_name)
        self.receiver = dict(snapshot_runtime=str(self.base/'receiver'), activity_source_user=WORKER.pw_name,
                             activity_validator=VALIDATOR.pw_name)
        for name in r.FILES:
            p = self.root/name
            for parent in reversed(p.parents):
                if not parent.exists():
                    parent.mkdir()
                    parent.chmod(0o755)
            if name in r.PROGRAMS:
                raw = (DIST/'observer'/p.name).read_bytes()
            elif name == r.CONFIG:
                raw = json.dumps(self.config).encode()
            elif name == r.INSTALLED:
                raw = (SUPPORT / p.name).read_bytes()
            else:
                raw = b'# synthetic installation\n'
            p.write_bytes(raw)
            p.chmod(0o600 if name in (r.ENV,r.INSTALLED) else 0o644)
        (self.root/'var/lib').mkdir(parents=True)
        for parent in (self.root/'var',self.root/'var/lib'):
            parent.chmod(0o755)
        r.fresh_directories(self.root, self.config, WORKER)
        self.publish()
        self.api = module(SUPPORT/'platform-backup-isolated-public.py')
        self.api.FILESYSTEM_ROOT = self.root
        self.api.STATUS = self.base/'status'
        self.api.ROOT = self.base/'managed'
        helper = module(SUPPORT/'observer_recovery.py')
        helper.add = partial(helper.add, **self.options)
        helper.verify_archive = partial(helper.verify_archive, **self.options)
        self.api.observer_module = lambda: helper
        self.api.database_source = lambda: {'fixture':True}
        self.api.database_module = lambda: SimpleNamespace(database_dump=self.dump)
        self.api.verify_database = lambda *a: ({k:0 for k in vault.COUNTS},{'fixture':True})
        self.started = int(time.time()) - 2400

    @staticmethod
    def dump(name, target):
        target.write_bytes(b'PostgreSQL is tested by the isolated native suite')
        return None

    def publish(self, fresh=False):
        accounts={'h:'+HASH:17}
        if fresh:
            accounts.update({'h:'+FRESH:18, 'n:'+NATIVE:19})
        mapper.publish(self.config, {'schema':1, 'tenant_id':TENANT, 'generated_at':time.time(),
                                    'purpose':mapper.common.MAP_PURPOSE, 'accounts':accounts}, WORKER.pw_gid)

    def event(self, origin='legacy', fingerprint=HASH, native='', age=0):
        with self.log.open('ab') as stream:
            stream.write((json.dumps({'t':self.started+age, 'h':fingerprint, 'n':native,
                                      'origin':origin})+'\n').encode())

    def worker(self, code, hold=False):
        cmd = ['/usr/bin/python3','-I','-B','-c',WORK+code,str(self.root/r.CONFIG)]
        opts = dict(env=ENV,user=WORKER.pw_uid,group=WORKER.pw_gid,extra_groups=[],cwd='/',
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,umask=0o027)
        child = subprocess.Popen(cmd,**opts)
        if hold:
            self.addCleanup(self.finish,child)
            self.assertTrue(select.select([child.stdout],[],[],10)[0])
            self.assertEqual(child.stdout.readline(),b'ready\n')
            return child
        out, err = child.communicate(timeout=10)
        self.assertEqual(child.returncode,0,err.decode())
        return json.loads(out)

    def finish(self,child):
        if child.poll() is None:
            out,err=child.communicate(b'end\n',timeout=10)
            self.assertEqual(child.returncode,0,err.decode())

    def take(self):
        self.manifest = self.api.create('control-plane',3)
        self.assertEqual(self.manifest['status'],'verified')
        self.checkpoint = self.api.ROOT/'control-plane'/self.manifest['id']
        self.packet = self.checkpoint/'configuration.tgz'
        self.report = self.manifest['components']['subscription_activity']
        raw = (self.checkpoint/'manifest.json').read_bytes()
        self.digest = r.checksum(raw)
        self.assertEqual(vault.manifest(raw,self.checkpoint.name),self.manifest)
        self.assertEqual(vault.verify_activity(self.receiver,self.packet,self.manifest),self.report['counts'])
        self.assertFalse(any(self.runtime.iterdir()))
        self.assertFalse(any((self.base/'receiver').iterdir()))

    def restore(self):
        return r.restore(self.checkpoint,self.digest,root=self.root,**self.options)

    def retire_source(self):
        for name in (r.DATA,r.MAP,r.LOGS):
            (self.root/name).rename(self.base/Path(name).name)

    def test_hot_wal_pending_rotated_events_unknowns_and_cold_restore(self):
        self.event(age=1)
        child=self.worker("""with w.connection() as active:
    active.execute('PRAGMA wal_autocheckpoint=0')
    active.execute('BEGIN')
    assert active.execute('SELECT count(*) FROM direct').fetchone()==(0,)
    w.collect_once()
    w.record(17,'current')
    w.record(18,'legacy')
    assert active.execute('SELECT count(*) FROM direct').fetchone()==(0,)
    print('ready',flush=True)
    sys.stdin.readline()
""",hold=True)
        self.assertGreater(Path(str(self.live)+'-wal').stat().st_size,0)
        self.log.rename(self.log.with_name('events.log.1'))
        r.new_root_file(self.log,b'',WORKER.pw_gid,0o640)
        self.event(age=10)
        self.event('current',FRESH,age=20)
        self.event('current',FRESH,NATIVE,age=30)
        self.event('current',FRESH,NATIVE,age=35)
        self.event('current',FRESH,NATIVE,age=35)
        before={p:r.checksum(p.read_bytes()) for p in (self.map,self.log,self.live,Path(str(self.live)+'-wal'))}
        self.take()
        self.assertEqual(before,{p:r.checksum(p.read_bytes()) for p in before})
        self.assertEqual(self.report['counts'],dict(identity=1,meta=1,direct=2,observations=3,offsets=0))
        with tarfile.open(self.packet) as archive:
            members=archive.getnames()
            self.assertFalse(any(p.startswith((r.MAP+'/',r.LOGS+'/')) or p.endswith(('-wal','-shm')) for p in members))
            self.assertTrue(all(members.count(n)==1 for n in r.REQUIRED))
        self.finish(child)
        self.publish(fresh=True)
        previous=self.worker('print(json.dumps(w.report()))')
        self.retire_source()
        self.assertEqual(self.restore()['counts'],self.report['counts'])
        self.assertFalse(self.map.exists())
        self.assertEqual(self.log.read_bytes(),b'')
        self.assertEqual((self.live.stat().st_uid,self.live.stat().st_gid,self.live.stat().st_mode&0o777),
                         (WORKER.pw_uid,WORKER.pw_gid,0o640))
        self.publish(fresh=True)
        new=self.worker('print(json.dumps(w.report()))')
        for field in ('accounts','started_at','tenant_id'):
            self.assertEqual(previous[field],new[field])
        self.assertEqual(set(new['accounts']),{'17','18','19'})
        self.assertEqual(set(new['accounts']['18']),{'current','legacy'})
        self.assertNotEqual(new['accounts']['17']['legacy']['first'],new['accounts']['17']['legacy']['last'])
        self.event('legacy',FRESH,age=50)
        self.assertIn('18',self.worker('print(json.dumps(w.report()))')['accounts'])

    def test_worker_reopened_log_and_snapshot_agree(self):
        self.worker('print(json.dumps(w.report()))')
        self.log.parent.chmod(0o751)
        os.chown(self.log,pwd.getpwnam('www-data').pw_uid,WORKER.pw_gid)
        self.event(age=40)
        before=self.worker('print(json.dumps(w.report()))')
        self.assertIn('17',before['accounts'])
        self.event(age=10)
        self.take()
        after=self.worker('print(json.dumps(w.report()))')
        self.assertNotEqual(before['accounts'],after['accounts'])
        self.retire_source()
        self.restore()
        self.publish()
        self.assertEqual(self.worker('print(json.dumps(w.report()))')['accounts'],after['accounts'])

    def test_another_log_writer_is_not_treated_as_nginx(self):
        self.worker('print(json.dumps(w.report()))')
        self.log.parent.chmod(0o751)
        os.chown(self.log,WORKER.pw_uid,WORKER.pw_gid)
        self.event()
        with self.assertRaises(ValueError):
            self.api.create('control-plane',3)
        self.assertFalse(list(self.api.ROOT.rglob('manifest.json')))

    def test_incomplete_event_does_not_produce_verified_checkpoint(self):
        self.worker('print(json.dumps(w.report()))')
        self.log.write_bytes(b'{"h":"')
        with self.assertRaises(ValueError):
            self.api.create('control-plane',3)
        self.assertFalse(list(self.api.ROOT.rglob('manifest.json')))
        self.assertFalse(any(self.runtime.iterdir()))
        self.log.write_bytes(b'')
        self.event()
        self.take()
        self.assertEqual(self.report['counts']['observations'],1)

    def test_existing_database_wrong_tenant_or_changed_checkpoint_never_overwritten(self):
        self.event()
        self.worker('print(json.dumps(w.report()))')
        self.take()
        previous=self.live.read_bytes()
        with self.assertRaises(ValueError):self.restore()
        self.assertEqual(self.live.read_bytes(),previous)
        self.retire_source()
        with self.assertRaises(ValueError):r.restore(self.checkpoint,'0'*64,root=self.root,**self.options)
        (self.root/r.CONFIG).write_text(json.dumps(dict(self.config,tenant_id='00000000-0000-4000-8000-000000000123')))
        with self.assertRaises(ValueError):self.restore()
        self.assertFalse(self.live.exists())
        (self.root/r.CONFIG).write_text(json.dumps(self.config))
        with self.packet.open('ab') as stream:stream.write(b'changed')
        with self.assertRaises(ValueError):self.restore()
        self.assertFalse(self.live.exists())

    def test_stale_map_never_reassigns_an_unprocessed_event(self):
        self.worker('print(json.dumps(w.report()))')
        self.event()
        value=json.loads(self.map.read_bytes())
        value['generated_at']-=1000
        value['accounts']['h:'+HASH]=888
        self.map.write_text(json.dumps(value))
        self.take()
        self.retire_source()
        self.restore()
        self.publish()
        accounts=self.worker('print(json.dumps(w.report()))')['accounts']
        self.assertEqual(set(accounts),{'17'})

    def test_validation_mismatch_and_absent_manifest(self):
        self.worker('print(json.dumps(w.report()))')
        self.take()
        for change in [dict(counts=dict(self.report['counts'],identity=2)),
                       dict(configuration_sha256='0'*64),dict(database_sha256='0'*64),
                       dict(tenant_id='00000000-0000-4000-8000-000000000222')]:
            broken=dict(self.manifest,components={'subscription_activity':dict(self.report,**change)})
            with self.assertRaises(ValueError):vault.verify_activity(self.receiver,self.packet,broken)
        with self.assertRaises(vault.native_companions.CompanionError):
            vault.verify_activity(self.receiver,self.packet,dict(self.manifest,components={}))
        with self.assertRaises(self.api.BackupError):
            self.api.verify_archive(self.packet,self.manifest['required_companion_members'])
        with self.assertRaises(ValueError):
            r.verify_archive(self.packet,self.report,self.manifest['required_companion_members'],
                             **dict(self.options,validator=WORKER.pw_name))

    def test_duplicate_snapshot_and_mixed_formats_are_rejected(self):
        self.worker('print(json.dumps(w.report()))')
        self.take()
        for member in [r.DATABASE,'var/lib/pauk-subscription-activity/accounts.json']:
            other=self.base/'other.tgz'
            with tarfile.open(self.packet) as src,tarfile.open(other,'w:gz') as dest:
                for m in src:
                    dest.addfile(m,src.extractfile(m) if m.isfile() else None)
                dest.addfile(tarfile.TarInfo(member))
            with self.assertRaises((ValueError,vault.native_companions.CompanionError)):
                vault.verify_activity(self.receiver,other,self.manifest)

    def test_no_observer_schema_two_archives_remain_supported(self):
        packet=self.base/'old.tgz'
        with tarfile.open(packet,'w:gz') as archive:
            archive.addfile(tarfile.TarInfo('etc/vpn-platform/web.env'))
        self.assertIsNone(vault.verify_activity(self.receiver,packet,{'components':{}}))
        self.api.verify_archive(packet)

    def test_existing_five_table_companion_still_verifies(self):
        # Exercise the former on-disk locations, including its separate map
        # hash and root-owned map stored next to the worker database.
        self.worker("print(json.dumps({'initialized':True}))")
        previous=vault.native_companions
        # A legacy archive contains the output of the historical backup
        # program in DELETE mode, never the active WAL-mode database file.
        exported=self.live.with_name('export.sqlite3')
        subprocess.run(['/usr/bin/python3','-I','-B','-c',previous.COPY_PROGRAM,str(self.live),str(exported)],
                       env=ENV,user=WORKER.pw_uid,group=WORKER.pw_gid,extra_groups=[],cwd='/',
                       capture_output=True,check=True,timeout=40)
        pkt=self.base/'legacy.tgz'
        with tarfile.open(pkt,'w:gz') as archive:
            for name,source in ((previous.DIRECTORY_MEMBER,self.live.parent),
                                (previous.DB_MEMBER,exported),(previous.MAP_MEMBER,self.map)):
                entry=archive.gettarinfo(str(source),name)
                if source==exported:entry.mode=0o640
                entry.gname=r.USER
                entry.uname='root' if source==self.map else r.USER
                if source.is_file():
                    with source.open('rb') as f:archive.addfile(entry,f)
                else:
                    archive.addfile(entry)
        counts=dict(meta=1,identity=1,observations=0,offsets=0,direct=0)
        report={'version':'0.1.5','directory_member':previous.DIRECTORY_MEMBER,
                'restore_user':r.USER,'restore_group':r.USER,'validation_user':r.CHECKER,
                'tenant_id':TENANT,'counts':counts,'directory_mode':0o750,
                'database_sha256':r.checksum(exported.read_bytes()),'map_sha256':r.checksum(self.map.read_bytes())}
        meta={'components':{'subscription_activity':report}}
        self.assertEqual(vault.verify_activity(self.receiver,pkt,meta),counts)
        report['map_sha256']='0'*64
        with self.assertRaises(previous.CompanionError):
            vault.verify_activity(self.receiver,pkt,meta)

    def test_missing_installed_file_prevents_snapshot(self):
        (self.root/r.ROTATE).unlink()
        with self.assertRaises((ValueError,FileNotFoundError)):self.api.create('control-plane',3)
        self.assertFalse(list(self.api.ROOT.rglob('manifest.json')))


if __name__ == '__main__':
    unittest.main(verbosity=2)
