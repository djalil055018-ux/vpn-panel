#!/usr/bin/env python3
import hashlib,importlib.util,json,os,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).parents[1]
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=load('successor_tested',ROOT/'distribution/0.12.113/support/commerce_proxy_successor.py')
@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux root')
class SuccessorTests(unittest.TestCase):
 def setUp(self):
  self.safety=load('successor_safety',ROOT/'tools/0113-update.py')
  self.temp=tempfile.TemporaryDirectory(prefix='pauk-proxy-successor-',dir='/run');self.root=Path(self.temp.name);self.root.chmod(0o700)
  self.target=self.root/'nginx.conf';self.safety.atomic_bytes(self.target,b'# protected nginx fixture\n')
  info=self.target.stat();meta={'sha256':self.safety.sha(self.target),'uid':0,'gid':info.st_gid,'mode':0o600}
  self.j={'nonce':'a'*48,'candidate_image':'sha256:'+'b'*64,'proxy':{'kind':'caddy','path':'/existing/caddy'}}
  self.value={'schema':1,'operation':'pauk-caddy-to-nginx','nonce':'c'*48,'status':'complete','update_nonce':self.j['nonce'],
   'candidate_image':self.j['candidate_image'],'proxy':{'kind':'nginx','path':str(self.target),'after_sha256':meta['sha256'],'after':meta},'backup_config':dict(meta)}
  self.receipt=self.root/'receipt.json';self.publish()
 def publish(self):
  self.safety.atomic_json(self.receipt,self.value);self.j['proxy_successor']={'path':str(self.receipt),'sha256':self.safety.sha(self.receipt)}
 def tearDown(self):self.temp.cleanup()
 def test_old_journal_is_unchanged(self):
  del self.j['proxy_successor'];old=json.dumps(self.j,sort_keys=True)
  self.assertIsNone(m.binding(self.j,self.safety));self.assertEqual(json.dumps(self.j,sort_keys=True),old)
 def test_completed_receipt_binds_new_proxy_and_keeps_historical_proxy(self):
  self.assertEqual(m.binding(self.j,self.safety)['proxy']['kind'],'nginx');self.assertEqual(self.j['proxy']['kind'],'caddy')
 def test_changed_receipt_is_refused(self):
  self.receipt.write_bytes(self.receipt.read_bytes()+b' ')
  with self.assertRaises(RuntimeError):m.binding(self.j,self.safety)
 def test_foreign_or_unfinished_migration_is_refused(self):
  for key,value in [('status','pending'),('update_nonce','d'*48),('candidate_image','sha256:'+'e'*64)]:
   previous=self.value[key];self.value[key]=value;self.publish()
   with self.assertRaises(RuntimeError):m.binding(self.j,self.safety)
   self.value[key]=previous
 def test_external_nginx_change_is_preserved(self):
  self.target.write_bytes(b'# later owner configuration\n')
  with self.assertRaises(RuntimeError):m.binding(self.j,self.safety)
  self.assertEqual(self.target.read_bytes(),b'# later owner configuration\n')
if __name__=='__main__':unittest.main(verbosity=2)
