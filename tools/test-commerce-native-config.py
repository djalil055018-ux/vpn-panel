#!/usr/bin/env python3
import copy,importlib.util,unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path

path=Path(__file__).parents[1]/'distribution/0.12.113/support/commerce_native_config.py'
s=importlib.util.spec_from_file_location('native_config_tested',path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
NOW=datetime(2026,11,22,tzinfo=timezone.utc)


class NativeBundleTests(unittest.TestCase):
 def setUp(self):
  self.merchant={'BOT_NAME':'Мой $ магазин #','ADMIN_IDS':[12345]}
  self.bundle={'schema':1,'credential_id':'00000000-0000-4000-8000-000000000001','role':'operator',
   'expires_at':(NOW+timedelta(days=364)).isoformat(),
   'environment':{'VPN_PLATFORM_BASE_URL':'https://panel.example.com','SUBSCRIPTION_PUBLIC_URL':'https://sub.example.com',
    'VPN_PLATFORM_API_TOKEN':'vpt1_'+'a'*43,'VPN_PLATFORM_TENANT_ID':'00000000-0000-4000-8000-000000000002',
    'DEFAULT_SQUAD_UUIDS':['00000000-0000-4000-8000-000000000003']}}

 def test_scoped_bundle_merges_without_changing_merchant_values(self):
  old=copy.deepcopy(self.merchant);value=m.merge(self.merchant,self.bundle,NOW)
  self.assertEqual(self.merchant,old);self.assertEqual(value['BOT_NAME'],old['BOT_NAME'])
  self.assertEqual(value['ADMIN_IDS'],[12345]);self.assertEqual(value['VPN_PLATFORM_API_TOKEN'],'vpt1_'+'a'*43)

 def test_admin_viewer_reseller_or_unexpected_fields_are_rejected(self):
  for role in ['admin','reseller','viewer']:
   data=copy.deepcopy(self.bundle);data['role']=role
   with self.assertRaises(ValueError):m.merge(self.merchant,data,NOW)
  data=copy.deepcopy(self.bundle);data['environment']['CONTROL_PLANE_ADMIN_TOKEN']='private admin value'
  with self.assertRaises(ValueError):m.merge(self.merchant,data,NOW)
  data=copy.deepcopy(self.bundle);data['environment']['VPN_PLATFORM_API_TOKEN']='root-credential'
  with self.assertRaises(ValueError):m.merge(self.merchant,data,NOW)

 def test_conflicts_do_not_overwrite_existing_tenant_or_groups(self):
  for key,value in [('VPN_PLATFORM_BASE_URL','https://other.example.com'),('DEFAULT_SQUAD_UUIDS',['00000000-0000-4000-8000-000000000004'])]:
   merchant=self.merchant|{key:value};before=copy.deepcopy(merchant)
   with self.assertRaises(ValueError):m.merge(merchant,self.bundle,NOW)
   self.assertEqual(merchant,before)

 def test_equivalent_existing_group_formats_are_accepted(self):
  value=self.bundle['environment']['DEFAULT_SQUAD_UUIDS'][0]
  self.assertEqual(m.merge(self.merchant|{'DEFAULT_SQUAD_UUIDS':value},self.bundle,NOW)['DEFAULT_SQUAD_UUIDS'],[value])

 def test_expired_naive_and_invalid_expiry_are_rejected(self):
  for expiry in [NOW.isoformat(),'2027-01-01T12:00:00','invalid',None,(NOW+timedelta(days=400)).isoformat()]:
   data=copy.deepcopy(self.bundle);data['expires_at']=expiry
   with self.assertRaises(ValueError):m.merge(self.merchant,data,NOW)

 def test_credentials_cannot_be_redirected_to_an_http_or_userinfo_origin(self):
  for origin in ['http://panel.example.com','https://user:pass@panel.example.com','https://panel.example.com/path','https://panel.example.com?query=1']:
   data=copy.deepcopy(self.bundle);data['environment']['VPN_PLATFORM_BASE_URL']=origin
   with self.assertRaises(ValueError):m.merge(self.merchant,data,NOW)


if __name__=='__main__':unittest.main(verbosity=2)
