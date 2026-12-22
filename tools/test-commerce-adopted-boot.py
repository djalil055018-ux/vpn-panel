#!/usr/bin/env python3
"""Isolated root filesystem recovery tests; no Docker/systemd actions execute."""
import copy,importlib.util,json,os,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock,patch

root=Path(__file__).parents[1]
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
safety=load('boot_safety',root/'tools/0113-update.py')
m=load('adopted_boot_tested',root/'distribution/0.12.113/support/commerce_adopted_boot.py')


class Interruption(RuntimeError):pass


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux root')
class AdoptedStartupTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory(prefix='pauk-adopted-boot-test-',dir='/run')
  self.root=Path(self.temp.name);self.root.chmod(0o700)
  self.patches=[patch.object(m,'CODE_ROOT',self.root/'code'),patch.object(m,'STATE_ROOT',self.root/'state'),patch.object(m,'UNIT_ROOT',self.root/'units')]
  for p in self.patches:p.start()
  self.commands=Mock(return_value=b'')
  self.runtime=SimpleNamespace(capture=Mock(return_value={'nonce':'a'*48,'ownership':'adopted-bot'}),validate=Mock(),objects=Mock(return_value=[]))
  self.config=self.root/'host-backup.json';self.original=m.encoded({'configuration_paths':['/existing/path'],'retention':7})
  safety.atomic_bytes(self.config,self.original)
  self.source=self.root/'runtime-source.py';safety.atomic_bytes(self.source,b'# standalone runtime fixture\n')
  folder=self.root/'journal';folder.mkdir(mode=0o700)
  self.overlay=self.root/'overlay.json';safety.atomic_bytes(self.overlay,b'{}\n')
  self.j={'nonce':'a'*48,'journal':str(folder/'journal.json'),'context':{'project':'legacy-test','files':{}},
          'overlay':str(self.overlay),'backup':{'config':{'sha256':safety.sha(self.config),'uid':0,'gid':0,'mode':0o600}}}
  self.boot=m.Boot(safety,self.runtime,self.commands,self.config);self.phases=[]

 def tearDown(self):
  for p in reversed(self.patches):p.stop()
  self.temp.cleanup()

 def save(self,journal,phase):
  journal['phase']=phase;self.phases.append(phase);safety.atomic_json(Path(journal['journal']),journal)

 def prepare(self):self.boot.prepare(self.j,self.source,self.save)

 def test_prepare_does_not_change_original_backup_or_publish_unit(self):
  self.prepare()
  self.assertEqual(self.config.read_bytes(),self.original)
  self.assertFalse(Path(self.j['boot']['unit_path']).exists())
  self.assertEqual(self.phases,['boot_intent'])
  self.assertEqual(json.loads(Path(self.j['journal']).read_bytes())['boot'],self.j['boot'])

 def test_install_and_rollback_restore_backup_and_remove_only_owned_unit(self):
  self.prepare();self.boot.install(self.j,self.source,self.save)
  cfg=json.loads(self.config.read_bytes())
  self.assertEqual(cfg['retention'],7)
  self.assertIn(self.j['boot']['unit_path'],cfg['configuration_paths'])
  self.assertIn(self.j['boot']['code_path'],cfg['configuration_paths'])
  self.assertIn(self.j['boot']['plan_path'],cfg['configuration_paths'])
  self.boot.rollback(self.j)
  self.assertEqual(self.config.read_bytes(),self.original)
  self.assertFalse(Path(self.j['boot']['unit_path']).exists())
  self.assertTrue(Path(self.j['boot']['code_path']).exists())
  self.assertTrue(Path(self.j['boot']['plan_path']).exists())
  self.assertIn(('systemctl','disable','--now',self.j['boot']['unit']),[c.args for c in self.commands.call_args_list])
  self.assertFalse(any('pg_restore' in c.args or 'docker' in c.args for c in self.commands.call_args_list))

 def test_interruption_before_backup_write_is_recoverable(self):
  self.prepare()
  def stop(journal,phase):
   self.save(journal,phase)
   if phase=='boot_backup_intent':raise Interruption()
  with self.assertRaises(Interruption):self.boot.install(self.j,self.source,stop)
  self.assertEqual(self.config.read_bytes(),self.original)
  self.boot.rollback(self.j);self.assertEqual(self.config.read_bytes(),self.original)

 def test_a_foreign_unit_is_neither_overwritten_nor_deleted(self):
  self.prepare();path=Path(self.j['boot']['unit_path']);safety.atomic_bytes(path,b'foreign unit\n',0o644)
  with self.assertRaises(RuntimeError):self.boot.install(self.j,self.source,self.save)
  with self.assertRaises(RuntimeError):self.boot.rollback(self.j)
  self.assertEqual(path.read_bytes(),b'foreign unit\n')

 def test_external_backup_edits_are_not_overwritten_on_recovery(self):
  self.prepare();self.boot.install(self.j,self.source,self.save)
  external=m.encoded({'configuration_paths':['/operator/new/path'],'retention':30});safety.atomic_bytes(self.config,external)
  with self.assertRaises(RuntimeError):self.boot.rollback(self.j)
  self.assertEqual(self.config.read_bytes(),external)


if __name__=='__main__':unittest.main(verbosity=2)
