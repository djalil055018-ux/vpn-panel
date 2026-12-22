#!/usr/bin/env python3
"""File-only interruption and legacy manifest fixtures. No live services or SQL."""
import base64
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tarfile
import types
import unittest

ROOT=Path(__file__).resolve().parents[1]
SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


safety=module('native_install_test_safety',ROOT/'tools/0113-update.py')
install=module('native_install_tested',SUPPORT/'native_backup_install.py')


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux root')
class IsolationTests(unittest.TestCase):
    def setUp(self):
        self.root=Path('/var/lib/pauk-native-backup-tests')/secrets.token_hex(12)
        self.root.mkdir(mode=0o700,parents=True)
        self.paths={'code':self.root/'program/platform-backup.py','state':self.root/'state.json',
                    'pending':self.root/'boundary/pending.json','lock':self.root/'backup.lock'}
        self.paths['code'].parent.mkdir(mode=0o700)
        safety.atomic_bytes(self.paths['code'],(SUPPORT/'platform-backup-boundary.py').read_bytes(),0o750)
        self.installer=install.Install(safety,SUPPORT,paths=self.paths)
        self.sentinel=self.root/'existing-clients-private';self.sentinel.write_bytes(b'existing clients and settings')

    def tearDown(self):
        install.checkpoint=lambda _:None
        assert self.root.resolve().parent==Path('/var/lib/pauk-native-backup-tests')
        shutil.rmtree(self.root)

    def test_install_repeat_preserves_owner_mode_and_unrelated_data(self):
        os.chown(self.paths['code'],0,65534)
        old=self.installer.record(self.paths['code'])
        self.assertFalse(self.installer.install()['already_installed'])
        self.assertTrue(self.installer.install()['already_installed'])
        now=self.installer.record(self.paths['code'])
        self.assertEqual({k:old[k] for k in ['uid','gid','mode']},{k:now[k] for k in ['uid','gid','mode']})
        observer=self.paths['code'].with_name(install.OBSERVER)
        self.assertEqual(observer.read_bytes(),(SUPPORT/install.OBSERVER).read_bytes())
        meta=self.installer.record(observer)
        self.assertEqual((meta['uid'],meta['gid'],meta['mode']),(0,0,0o600))
        self.assertEqual(len(self.installer.load()['files']),4)
        self.assertEqual(self.sentinel.read_bytes(),b'existing clients and settings')
        self.assertFalse(self.paths['pending'].exists())

    def companion_fixture(self):
        safety.atomic_bytes(self.paths['code'],(SUPPORT/'historical/platform-backup-companions.py').read_bytes(),0o750)
        path=self.paths['code'].with_name('backup_companions.py')
        safety.atomic_bytes(path,(SUPPORT/'historical/backup_companions-0.1.4.py').read_bytes(),0o640)
        os.chown(path,0,65534)
        return path

    def test_companion_upgrade_is_one_four_file_transaction(self):
        companion=self.companion_fixture();old=self.installer.record(companion)
        result=self.installer.install();self.assertEqual(result['variant'],'companions')
        state=self.installer.load();self.assertEqual(len(state['files']),4)
        self.assertFalse(self.paths['code'].with_name(install.OBSERVER).exists())
        self.assertEqual(companion.read_bytes(),(SUPPORT/'backup_companions.py').read_bytes())
        now=self.installer.record(companion)
        self.assertEqual({k:old[k] for k in ['uid','gid','mode']},{k:now[k] for k in ['uid','gid','mode']})
        self.assertTrue(self.installer.install()['already_installed'])

    def test_missing_or_unknown_companion_refuses_before_any_write(self):
        companion=self.companion_fixture();oldmain=self.paths['code'].read_bytes()
        for content in [None,b'# owner custom recovery inputs']:
            if content is None:companion.unlink()
            else:companion.write_bytes(content);companion.chmod(0o600)
            with self.assertRaises(RuntimeError):self.installer.install()
            self.assertEqual(self.paths['code'].read_bytes(),oldmain)
            self.assertFalse(self.paths['state'].exists());self.assertFalse(self.paths['pending'].exists())
            self.assertEqual(companion.read_bytes() if companion.exists() else None,content)

    def test_companion_interruption_restores_original_metadata_and_both_helpers(self):
        stages=['before-publish:backup_companions.py','file-new:backup_companions.py',
                'before-publish:platform-backup.py','programs-installed','marker-cleared']
        index=0
        for recovery in [False,True]:
            for stage in stages:
                with self.subTest(stage=stage,recovery=recovery):
                    if index:self.tearDown();self.setUp()
                    index+=1;companion=self.companion_fixture()
                    before={p:self.installer.read(p) for p in [self.paths['code'],companion]}
                    config=self.root/'fault.json'
                    safety.atomic_json(config,{'paths':{k:str(v) for k,v in self.paths.items()},'stage':stage})
                    child=subprocess.run(['python3',str(Path(__file__)),'--fault-worker',str(config)],
                                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
                    self.assertEqual(child.returncode,91)
                    if recovery:
                        self.installer.recover()
                        for path,value in before.items():self.assertEqual(self.installer.read(path),value)
                        for name in ['native_postgres_backup.py','postgres_reference.py']:
                            self.assertFalse(self.paths['code'].with_name(name).exists())
                    self.assertEqual(self.installer.install()['status'],'ready')
                    self.assertFalse(self.paths['pending'].exists())
                    self.assertEqual(self.sentinel.read_bytes(),b'existing clients and settings')

    def test_companion_recovery_refuses_unknown_edit_without_overwrite(self):
        companion=self.companion_fixture()
        def crash(stage):
            if stage=='programs-installed':raise SystemExit(91)
        install.checkpoint=crash
        with self.assertRaises(SystemExit):self.installer.install()
        install.checkpoint=lambda _:None
        companion.write_bytes(b'# later owner recovery rule')
        with self.assertRaises(RuntimeError):self.installer.recover()
        self.assertEqual(companion.read_bytes(),b'# later owner recovery rule')
        self.assertTrue(self.paths['pending'].exists())

    def test_companion_archive_requires_full_reference_dependency(self):
        m=module('companion_recovery_dependency',SUPPORT/'backup_companions.py')
        m.FILESYSTEM_ROOT=self.root/'mock-host';m.FILESYSTEM_ROOT.mkdir()
        names=dict(m.GROUPS)['panel_vault_sender']
        reference='usr/local/share/pauk-panel-vault/postgres_reference.py'
        self.assertIn(reference,names)
        for name in names:
            path=m.FILESYSTEM_ROOT/name;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(b'# synthetic protected recovery input');path.chmod(0o600)
        self.assertIn(m.FILESYSTEM_ROOT/reference,m.inputs())
        (m.FILESYSTEM_ROOT/reference).unlink()
        with self.assertRaises(m.CompanionError):m.inputs()

    def test_unknown_helper_and_dependency_are_preserved(self):
        original=self.paths['code'].read_bytes()
        self.paths['code'].write_bytes(b'# unknown owner helper')
        with self.assertRaises(RuntimeError):self.installer.install()
        self.assertEqual(self.paths['code'].read_bytes(),b'# unknown owner helper')
        self.paths['code'].write_bytes(original)
        dependency=self.paths['code'].with_name('postgres_reference.py');dependency.write_bytes(b'# other program');dependency.chmod(0o600)
        with self.assertRaises(RuntimeError):self.installer.install()
        self.assertEqual(dependency.read_bytes(),b'# other program')
        self.assertFalse(self.paths['state'].exists())

    def test_existing_observer_is_not_adopted_or_replaced(self):
        target=self.paths['code'].with_name(install.OBSERVER)
        original=self.paths['code'].read_bytes()
        for raw in [b'# owner helper',(SUPPORT/install.OBSERVER).read_bytes()]:
            safety.atomic_bytes(target,raw)
            with self.assertRaises(RuntimeError):self.installer.install()
            self.assertEqual(target.read_bytes(),raw)
            self.assertEqual(self.paths['code'].read_bytes(),original)
            self.assertFalse(self.paths['state'].exists())
            self.assertFalse(self.paths['pending'].exists())

    def test_foreign_marker_is_never_removed(self):
        safety.atomic_json(self.paths['pending'],{'operation':'another-owner-operation','revision':'b'*16})
        original=self.paths['pending'].read_bytes()
        with self.assertRaises(RuntimeError):self.installer.install()
        self.assertEqual(self.paths['pending'].read_bytes(),original)

    def test_unexpected_owner_edit_blocks_recovery(self):
        def crash(stage):
            if stage=='programs-installed':raise SystemExit(91)
        install.checkpoint=crash
        with self.assertRaises(SystemExit):self.installer.install()
        install.checkpoint=lambda _:None
        self.paths['code'].write_bytes(b'# owner edit after interruption')
        with self.assertRaises(RuntimeError):self.installer.recover()
        self.assertEqual(self.paths['code'].read_bytes(),b'# owner edit after interruption')
        self.assertTrue(self.paths['pending'].exists())

    def test_healthy_upgrade_cannot_be_recovered_over_itself(self):
        self.installer.install()
        before={p.name:p.read_bytes() for p in self.paths['code'].parent.glob('*.py')}
        with self.assertRaises(RuntimeError):self.installer.recover()
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.paths['code'].parent.glob('*.py')})

    def test_loaded_old_worker_defers_commit_with_marker_intact(self):
        def busy():raise RuntimeError('owned fixture still running')
        self.installer.quiesce=busy
        with self.assertRaises(RuntimeError):self.installer.install()
        self.assertEqual(self.installer.load()['phase'],'installed')
        self.assertTrue(self.paths['pending'].exists())
        self.installer.quiesce=lambda:None
        self.assertEqual(self.installer.install()['status'],'ready')

    def test_hard_interruption_resume_and_recover_then_retry(self):
        stages=['journal-prepared','marker-claimed','before-publish:postgres_reference.py',
                'before-publish:observer_recovery.py','file-new:observer_recovery.py',
                'file-new:native_postgres_backup.py','file-new:platform-backup.py',
                'programs-installed','before-commit','marker-cleared']
        index=0
        for recovery in [False,True]:
            for stage in stages:
                with self.subTest(stage=stage,recovery=recovery):
                    if index:self.tearDown();self.setUp()
                    index+=1
                    before=self.paths['code'].read_bytes()
                    config=self.root/'fault.json'
                    safety.atomic_json(config,{'paths':{k:str(v) for k,v in self.paths.items()},'stage':stage})
                    child=subprocess.run(['python3',str(Path(__file__)),'--fault-worker',str(config)],
                                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
                    self.assertEqual(child.returncode,91)
                    if recovery:
                        self.installer.recover()
                        self.assertEqual(self.paths['code'].read_bytes(),before)
                        self.assertFalse(self.paths['code'].with_name('postgres_reference.py').exists())
                        self.assertFalse(self.paths['code'].with_name(install.OBSERVER).exists())
                        self.assertEqual(self.installer.install()['status'],'ready')
                        self.assertEqual(len(list(self.root.glob('state.json.rolled-back-*'))),1)
                    else:self.assertEqual(self.installer.install()['status'],'ready')
                    self.assertEqual(self.sentinel.read_bytes(),b'existing clients and settings')
                    self.assertFalse(self.paths['pending'].exists())

    def test_release_fence_blocks_match_their_recorded_original_bytes(self):
        manifest=json.loads((SUPPORT/'native-backup-payloads.json').read_bytes())
        for variant,value in manifest['variants'].items():
            raw=(SUPPORT/value['path']).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),value['sha256'])
            block=raw[raw.index(b'# BEGIN ROOT-REVIEW-REQUIRED'):raw.index(b'# END ROOT-REVIEW-REQUIRED')]
            self.assertEqual(hashlib.sha256(block).hexdigest(),value['transaction_fence_sha256'])
            if variant=='companions':
                block=raw[raw.index(b'BACKHAUL_PRIVATE='):raw.index(b'# BEGIN ROOT-REVIEW-REQUIRED')]
                self.assertEqual(hashlib.sha256(block).hexdigest(),value['companion_fence_sha256'])
            self.assertNotIn(b'createdb',raw);self.assertNotIn(b'dropdb',raw);self.assertNotIn(b"docker('pg_restore",raw)

    def test_web_updater_requires_the_complete_ready_dependency_binding(self):
        self.installer.install()
        before=(safety.BACKUP_CODE,safety.PENDING,safety.NATIVE_BACKUP_STATE)
        try:
            safety.BACKUP_CODE=self.paths['code'];safety.PENDING=self.paths['pending'];safety.NATIVE_BACKUP_STATE=self.paths['state']
            self.assertTrue(safety.isolated_backup_ready(self.installer.record(self.paths['code'])['sha256']))
            dependency=self.paths['code'].with_name('postgres_reference.py');dependency.write_bytes(b'# unknown dependency edit')
            with self.assertRaises(RuntimeError):safety.isolated_backup_ready(self.installer.record(self.paths['code'])['sha256'])
            self.assertEqual(dependency.read_bytes(),b'# unknown dependency edit')
        finally:safety.BACKUP_CODE,safety.PENDING,safety.NATIVE_BACKUP_STATE=before

    def helper(self,variant):
        m=module('native_helper_test_'+variant,SUPPORT/('platform-backup-isolated-'+variant+'.py'))
        m.ROOT=self.root/'backups';m.STATUS=self.root/'status'
        m.database_source=lambda:{'image_id':'sha256:'+'a'*64,'postgres_uid':70,'postgres_gid':70}
        m.docker=lambda *a,**kw:(_ for _ in ()).throw(AssertionError('Source PostgreSQL must never receive restore/create/drop'))
        m.companion_module=lambda:types.SimpleNamespace(verify=lambda *args:None)
        tables={name:{'count':1,'rows_md5':'a'*32} for name in m.NATIVE_COUNTS.values()}
        def inspect(path,image,uid,gid,expected,policy):
            return {'restored':True,'tables':len(tables),'source_snapshot_matched':expected is not None,
                    'table_reference':tables,'network':'none','host_mounts':0,'postgres_image':image}
        m.database_module=lambda:types.SimpleNamespace(inspect_dump=inspect)
        return m,tables

    def archive_fixture(self,m,*,schema=2,status='verified',tables=None):
        path=m.ROOT/'control-plane'/('20261122T000000Z-'+secrets.token_hex(4));path.mkdir(mode=0o700,parents=True)
        (path/'database.dump').write_bytes(b'synthetic dump bytes')
        with tarfile.open(path/'configuration.tgz','w:gz'):pass
        value={'id':path.name,'schema_version':schema,'role':'control-plane','status':status,
               'created_at':'2026-11-22T00:00:00+00:00','size_bytes':1,
               'files':{name:{'sha256':m.checksum(path/name),'size_bytes':(path/name).stat().st_size} for name in ['database.dump','configuration.tgz']}}
        if tables is not None:value.update({'tables':tables,'table_reference_policy':2})
        m.atomic(path/'manifest.json',value)
        return path

    def test_old_verified_manifest_is_not_rewritten(self):
        for variant in ['public','companions']:
            m,_=self.helper(variant)
            for schema in [1,2]:
                path=self.archive_fixture(m,schema=schema)
                raw=(path/'manifest.json').read_bytes();m.verify(path)
                self.assertEqual((path/'manifest.json').read_bytes(),raw)
                self.assertTrue((path/'independent-verification.json').exists())

    def test_new_checkpoint_records_isolated_source_comparison(self):
        for variant in ['public','companions']:
            m,tables=self.helper(variant)
            path=self.archive_fixture(m,status='created',tables=tables)
            value=m.verify(path)
            self.assertTrue(value['postgres_restore']['source_snapshot_matched'])
            self.assertEqual(value['postgres_restore']['network'],'none')
            self.assertEqual(value['restored_counts'],{k:1 for k in m.NATIVE_COUNTS})

    def test_unknown_checkpoint_status_is_refused_without_rewrite(self):
        m,_=self.helper('public');path=self.archive_fixture(m,status='unknown')
        before=(path/'manifest.json').read_bytes()
        with self.assertRaises(m.BackupError):m.verify(path)
        self.assertEqual(before,(path/'manifest.json').read_bytes())

    def test_archive_headers_data_and_links_match_standard_tar(self):
        tree=self.root/'tree';tree.mkdir();(tree/'data').write_bytes(b'fixture payload')
        (tree/'directory').mkdir();(tree/'directory/value').write_text('nested')
        (tree/'link').symlink_to('data');os.link(tree/'data',tree/'hardlink')
        def contents(path):
            result=[]
            with tarfile.open(path,'r:gz') as archive:
                for info in archive:
                    content=archive.extractfile(info).read() if info.isfile() else None
                    result.append((info.name,info.type,info.size,info.uid,info.gid,info.mode,info.linkname,content))
            return result
        standard=self.root/'standard.tgz'
        with tarfile.open(standard,'w:gz',dereference=False) as archive:
            archive.add(tree,arcname='tree')
        for variant in ['public','companions']:
            m,_=self.helper(variant);candidate=self.root/(variant+'.tgz')
            with m.StreamingWriteTar.open(candidate,'w:gz',dereference=False) as archive:
                archive.add(tree,arcname='tree',filter=m.archive_member)
                self.assertEqual(len(archive.members),0)
            self.assertEqual(contents(standard),contents(candidate))
            m.verify_archive(candidate)

    def test_large_directory_does_not_cache_a_header_per_file(self):
        tree=self.root/'many-files';tree.mkdir()
        for number in range(1000):(tree/str(number)).write_bytes(b'x')
        for variant in ['public','companions']:
            m,_=self.helper(variant);candidate=self.root/(variant+'-many.tgz')
            with m.StreamingWriteTar.open(candidate,'w:gz',dereference=False) as archive:
                archive.add(tree,arcname='tree')
                self.assertEqual(len(archive.members),0)
            with tarfile.open(candidate,'r:gz') as archive:
                self.assertEqual(sum(member.isfile() for member in archive),1000)
            m.verify_archive(candidate)

    def test_configuration_change_during_archiving_prevents_the_database_dump(self):
        for variant in ['public','companions']:
            m,_=self.helper(variant)
            identities=iter([{'configuration':'before'},{'configuration':'after'}])
            m.database_source=lambda:next(identities)
            m.archive_paths=lambda role:[self.sentinel]
            m.managed_companion_snapshot_fingerprint=lambda:()
            m.companion_module=lambda:types.SimpleNamespace(fingerprint=lambda:(),inputs=lambda:[],
                snapshot=lambda:contextlib.nullcontext(None),add=lambda *args:None)
            def unexpected(*args,**kwargs):raise AssertionError('A changed archive must not reach SQL')
            m.database_module=lambda:types.SimpleNamespace(database_dump=unexpected)
            with self.assertRaisesRegex(m.BackupError,'configuration changed'):
                m.create('control-plane',2)
            self.assertFalse(any(m.ROOT.rglob('database.dump')))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--fault-worker':
        value=json.loads(Path(sys.argv[2]).read_bytes())
        def crash(stage):
            if stage==value['stage']:os._exit(91)
        install.checkpoint=crash
        install.Install(safety,SUPPORT,paths=value['paths']).install()
        raise SystemExit('Expected interruption was not reached')
    unittest.main(verbosity=2)
