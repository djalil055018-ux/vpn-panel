#!/usr/bin/env python3
"""Pairing ownership/recovery tests in a private temporary root filesystem."""
import importlib.util,json,os
from pathlib import Path
import tempfile,unittest
from types import SimpleNamespace
from unittest.mock import Mock

ROOT=Path(__file__).parents[1]
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=load('commerce_pair_test',ROOT/'distribution/0.12.113/support/commerce_pairing.py')
class Interrupted(RuntimeError):pass


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux root')
class PairingTests(unittest.TestCase):
 def setUp(self):
  self.safety=load('pairing_test_safety',ROOT/'tools/0113-update.py')
  self.temp=tempfile.TemporaryDirectory(prefix='pauk-pairing-',dir='/run')
  self.root=Path(self.temp.name);self.root.chmod(0o700)
  self.pending=self.root/'boundary/pending.json'
  self.run=Mock(return_value=b'');self.verify=Mock()
  safety=SimpleNamespace(read_file=self.safety.read_file,atomic_json=self.safety.atomic_json,
    atomic_bytes=self.safety.atomic_bytes,sha=self.safety.sha,fsync_dir=self.safety.fsync_dir,
    safe_parents=self.safety.safe_parents,no_pending=self.no_pending)
  self.worker=m.Pairing(safety,self.root/'state/setup.json',self.root/'config/bridge.env',
    self.root/'units/pair.conf',self.pending,self.run,self.verify)
  self.values={'CUSTOMER_COMMERCE_ORIGIN':'https://shop.example.com',
    'PAUK_STORE_DIRECTORY_KEY':'a'*64,'CUSTOMER_PORTAL_BRIDGE_SECRET':'b'*64}
  self.original=self.root/'config/web.env';self.original.parent.mkdir(mode=0o700)
  self.original.write_bytes(b'OWNER_PASSWORD_HASH=unchanged\nCUSTOM_TEXT=unicode $ #\n')
  self.original.chmod(0o600)

 def no_pending(self):
  if os.path.lexists(self.pending):raise RuntimeError('Pending operation')

 def tearDown(self):self.temp.cleanup()

 def test_repeat_preserves_original_settings_and_does_not_restart(self):
  before=self.original.read_bytes();self.assertTrue(self.worker.apply(self.values)['changed'])
  self.run.reset_mock();result=self.worker.apply(self.values)
  self.assertFalse(result['changed']);self.run.assert_not_called()
  self.assertEqual(self.original.read_bytes(),before);self.assertFalse(self.pending.exists())
  self.assertEqual(self.worker.env_path.stat().st_mode&0o777,0o600)

 def test_interruptions_recover_only_owned_files(self):
  for phase in ['marked','environment','dropin','reloaded','restarted','ready']:
   with self.subTest(phase=phase):
    before=self.original.read_bytes()
    self.worker.checkpoint=lambda p:(_ for _ in ()).throw(Interrupted()) if p==phase else None
    with self.assertRaises(Interrupted):self.worker.apply(self.values)
    self.assertTrue(self.pending.exists());self.worker.checkpoint=lambda p:None
    self.assertFalse(self.worker.recover()['database_restore'])
    self.assertEqual(self.original.read_bytes(),before)
    self.assertFalse(self.pending.exists());self.assertFalse(self.worker.env_path.exists())
    self.assertFalse(self.worker.dropin.exists());self.worker.state_path.unlink()

 def test_foreign_pending_marker_is_preserved(self):
  self.safety.atomic_json(self.pending,{'operation':'other','revision':'different'})
  with self.assertRaises(RuntimeError):self.worker.apply(self.values)
  self.assertEqual(json.loads(self.pending.read_bytes())['operation'],'other')
  self.assertFalse(self.worker.env_path.exists());self.run.assert_not_called()

 def test_foreign_existing_file_is_preserved(self):
  self.safety.atomic_bytes(self.worker.env_path,b'PRIVATE_SETTING=preserved\n')
  with self.assertRaises(RuntimeError):self.worker.apply(self.values)
  self.assertEqual(self.worker.env_path.read_bytes(),b'PRIVATE_SETTING=preserved\n')
  self.assertFalse(self.pending.exists());self.run.assert_not_called()

 def test_external_edit_during_pending_is_not_deleted_by_recovery(self):
  self.worker.checkpoint=lambda p:(_ for _ in ()).throw(Interrupted()) if p=='environment' else None
  with self.assertRaises(Interrupted):self.worker.apply(self.values)
  self.worker.env_path.write_bytes(b'EXTERNAL_EDIT=keep\n');self.worker.checkpoint=lambda p:None
  with self.assertRaises(RuntimeError):self.worker.recover()
  self.assertEqual(self.worker.env_path.read_bytes(),b'EXTERNAL_EDIT=keep\n')
  self.assertTrue(self.pending.exists());self.run.assert_not_called()

 def test_conflicting_store_does_not_replace_keys(self):
  self.worker.apply(self.values);before=self.worker.env_path.read_bytes();self.run.reset_mock()
  with self.assertRaises(RuntimeError):self.worker.apply(self.values|{'PAUK_STORE_DIRECTORY_KEY':'c'*64})
  self.assertEqual(self.worker.env_path.read_bytes(),before);self.run.assert_not_called()

 def test_planned_interruption_can_resume(self):
  self.worker.checkpoint=lambda p:(_ for _ in ()).throw(Interrupted()) if p=='planned' else None
  with self.assertRaises(Interrupted):self.worker.apply(self.values)
  self.assertFalse(self.pending.exists());self.assertFalse(self.worker.env_path.exists())
  self.worker.checkpoint=lambda p:None;self.assertTrue(self.worker.apply(self.values)['changed'])

 def test_retry_after_recovery_keeps_its_original_owned_keys(self):
  self.worker.checkpoint=lambda p:(_ for _ in ()).throw(Interrupted()) if p=='environment' else None
  with self.assertRaises(Interrupted):self.worker.apply(self.values)
  expected=self.worker.env_path.read_bytes();self.worker.checkpoint=lambda p:None
  self.worker.recover();self.worker.check(self.values)
  self.assertTrue(self.worker.apply(self.values)['changed'])
  self.assertEqual(self.worker.env_path.read_bytes(),expected)
  self.assertEqual(self.worker.state()['recoveries'],1)


if __name__=='__main__':unittest.main(verbosity=2)
