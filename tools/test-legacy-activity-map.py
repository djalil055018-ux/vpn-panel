#!/usr/bin/env python3
"""Real other-UID symlink/race regression for the exact live map predecessor.

Docker/PG output is synthetic. Root filesystem publication and the attacking
UID's permissions/syscalls are real. No production path, socket or credential.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import time
import types
import unittest

ROOT=Path(__file__).resolve().parents[1]
SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


m=module('legacy_mapper_hotfix_tested',SUPPORT/'legacy_activity_map.py')
PREDECESSOR=SUPPORT/'historical/account_map-0.1.0.py'
OLD_SHA='624e906ac031cf7feb2f4329adf48a4209422b385458eb419632197b0b8fe0b9'
UID=GID=65534

ACTOR=r'''from pathlib import Path
import os,sys
action,state,protected=sys.argv[1:];state=Path(state);protected=Path(protected)
assert os.geteuid()!=0
if action in {'trap','destination'}:
 path=state/('accounts.json.tmp' if action=='trap' else 'accounts.json')
 try:path.unlink()
 except FileNotFoundError:pass
 path.symlink_to(protected/'map.json')
elif action=='swap':
 names=[p for p in state.iterdir() if p.name.startswith('.pauk-map-') and not p.name.endswith('.moved')]
 assert len(names)==1
 path=names[0];path.rename(path.with_name(path.name+'.moved'));path.symlink_to(protected,target_is_directory=True)
elif action=='private':
 names=[p for p in state.iterdir() if p.name.startswith('.pauk-map-')]
 assert len(names)==1
 try:(names[0]/'map.json').read_bytes()
 except PermissionError:print('denied')
 else:raise AssertionError('Private staged map was readable by the worker')
elif action=='read':
 import json
 v=json.loads((state/'accounts.json').read_bytes());print(len(v['accounts']))
else:raise AssertionError('Unknown fixture action')
'''


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux Root')
class PublicationTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o027)
        parent=Path('/var/lib/pauk-map-publisher-tests')
        if not parent.exists():parent.mkdir(mode=0o755);parent.chmod(0o755)
        self.base=parent/secrets.token_hex(12);self.base.mkdir(mode=0o755);self.base.chmod(0o755)
        self.state=self.base/'state';self.state.mkdir(mode=0o750);self.state.chmod(0o750);os.chown(self.state,UID,GID)
        self.protected=self.base/'protected';self.protected.mkdir(mode=0o700);self.protected.chmod(0o700)
        self.honeypot=self.protected/'map.json';self.honeypot.write_bytes(b'protected Root fixture data\n');self.honeypot.chmod(0o600)
        self.guard=(self.honeypot.read_bytes(),self.honeypot.stat().st_uid,self.honeypot.stat().st_gid,stat.S_IMODE(self.honeypot.stat().st_mode))
        self.value={'generated_at':time.time(),'tenant_id':'00000000-0000-4000-8000-000000000111','accounts':{'h:'+'a'*64:12,'n:'+'b'*64:13}}
        self.alias='fixture_alias_for_publication'
        self.source={'tenant':self.value['tenant_id'],'aliases':[[self.alias,12]],'native':[['b'*64,13]]}
        self.actor=self.base/'actor.py';self.actor.write_text(ACTOR);self.actor.chmod(0o644)
        self.original_checkpoint=m.publication_checkpoint

    def tearDown(self):
        m.publication_checkpoint=self.original_checkpoint
        assert self.base.resolve().parent==Path('/var/lib/pauk-map-publisher-tests')
        shutil.rmtree(self.base)

    def attack(self,action):
        value=subprocess.run(['/usr/bin/python3','-I','-B',str(self.actor),action,str(self.state),str(self.protected)],
            user=UID,group=GID,extra_groups=[],cwd='/',capture_output=True,timeout=5)
        self.assertEqual(value.returncode,0,'Owned other-UID fixture action failed; private diagnostics withheld')
        return value.stdout.strip()

    def preserved(self):
        info=self.honeypot.stat()
        self.assertEqual((self.honeypot.read_bytes(),info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)),self.guard)

    def publish(self):m.publish_mapping(self.state,self.value,reader_user='nobody')

    def assert_map(self):
        path=self.state/'accounts.json';info=path.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode));self.assertEqual((info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode),info.st_nlink),(0,GID,0o640,1))
        self.assertEqual(json.loads(path.read_bytes()),self.value)
        self.assertEqual(self.attack('read'),b'2')

    def test_actual_predecessor_reproduces_privileged_symlink_write_in_owned_fixture(self):
        self.assertEqual(hashlib.sha256(PREDECESSOR.read_bytes()).hexdigest(),OLD_SHA)
        old=module('exact_live_mapper_predecessor_fixture',PREDECESSOR)
        self.attack('trap')
        old.Path=lambda value:self.state if value=='/var/lib/pauk-subscription-activity' else Path(value)
        old.subprocess=types.SimpleNamespace(run=lambda *args,**kwargs:types.SimpleNamespace(returncode=0,stdout=json.dumps(self.source)))
        old.main()
        self.assertNotEqual(self.honeypot.read_bytes(),self.guard[0])
        self.assertEqual(self.honeypot.stat().st_gid,GID)

    def test_fixed_writer_replaces_destination_without_following_either_trap(self):
        self.attack('trap');self.attack('destination');self.publish()
        self.preserved();self.assert_map();self.assertTrue((self.state/'accounts.json.tmp').is_symlink())
        self.assertFalse(any(p.name.startswith('.pauk-map-') for p in self.state.iterdir()))

    def test_worker_cannot_read_private_payload_even_after_group_permission_is_set(self):
        observed=[]
        def checkpoint(phase):
            if phase=='payload-ready':observed.append(self.attack('private'))
        m.publication_checkpoint=checkpoint;self.publish()
        self.assertEqual(observed,[b'denied']);self.preserved();self.assert_map()

    def test_stage_path_swapped_by_other_uid_after_open_cannot_redirect_root_io(self):
        def checkpoint(phase):
            if phase=='stage-opened':self.attack('swap')
        m.publication_checkpoint=checkpoint;self.publish()
        self.preserved();self.assert_map()
        self.assertTrue(any(p.is_symlink() for p in self.state.iterdir() if p.name.startswith('.pauk-map-')))

    def test_stage_path_swapped_before_open_refuses_and_preserves_previous_map(self):
        self.publish();before=(self.state/'accounts.json').read_bytes()
        def checkpoint(phase):
            if phase=='stage-created':self.attack('swap')
        m.publication_checkpoint=checkpoint
        with self.assertRaises((OSError,RuntimeError)):self.publish()
        self.preserved();self.assertEqual((self.state/'accounts.json').read_bytes(),before)

    def test_destination_swapped_after_payload_ready_remains_a_leaf_replacement(self):
        def checkpoint(phase):
            if phase=='before-publish':self.attack('destination')
        m.publication_checkpoint=checkpoint;self.publish();self.preserved();self.assert_map()

    def test_error_before_publish_leaves_old_map_and_cleans_only_private_stage(self):
        self.publish();before=(self.state/'accounts.json').read_bytes()
        def checkpoint(phase):
            if phase=='payload-ready':raise RuntimeError('Owned injected prepublication failure')
        m.publication_checkpoint=checkpoint
        with self.assertRaises(RuntimeError):self.publish()
        self.assertEqual((self.state/'accounts.json').read_bytes(),before);self.preserved()
        self.assertFalse(any(p.name.startswith('.pauk-map-') for p in self.state.iterdir()))

    def test_error_after_atomic_publication_keeps_complete_readable_new_map(self):
        def checkpoint(phase):
            if phase=='published':raise RuntimeError('Owned injected postpublication failure')
        m.publication_checkpoint=checkpoint
        with self.assertRaises(RuntimeError):self.publish()
        self.assert_map();self.preserved()

    def test_foreign_owner_permissions_and_symlinked_state_are_refused(self):
        os.chown(self.state,0,0)
        with self.assertRaises(RuntimeError):self.publish()
        os.chown(self.state,UID,GID);self.state.chmod(0o777)
        with self.assertRaises(RuntimeError):self.publish()
        self.state.chmod(0o750);self.state.rename(self.base/'saved-state');self.state.symlink_to(self.protected,target_is_directory=True)
        with self.assertRaises(RuntimeError):self.publish()
        self.preserved()

    def test_main_retains_exact_sql_and_legacy_wire_shape(self):
        old=module('exact_mapper_sql_reference',PREDECESSOR);self.assertEqual(m.SQL,old.SQL)
        original_path,original_run,original_publish=m.Path,m.subprocess,m.publish_mapping
        try:
            m.Path=lambda value:self.state if value=='/var/lib/pauk-subscription-activity' else Path(value)
            m.subprocess=types.SimpleNamespace(run=lambda *args,**kwargs:types.SimpleNamespace(returncode=0,stdout=json.dumps(self.source)))
            m.publish_mapping=lambda directory,value:original_publish(directory,value,reader_user='nobody')
            m.main();info=json.loads((self.state/'accounts.json').read_bytes())
            self.assertEqual(set(info),{'generated_at','tenant_id','accounts'})
            self.assertEqual(info['tenant_id'],self.source['tenant'])
            self.assertEqual(info['accounts'],{'h:'+hashlib.sha256(self.alias.encode()).hexdigest():12,'n:'+'b'*64:13})
            self.preserved()
        finally:m.Path,m.subprocess,m.publish_mapping=original_path,original_run,original_publish


if __name__=='__main__':unittest.main(verbosity=2)
