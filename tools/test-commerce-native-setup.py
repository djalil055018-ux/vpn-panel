#!/usr/bin/env python3
"""Operator issuance interruptions: private root filesystem, no remote traffic."""
from datetime import datetime, timezone
import importlib.util
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from uuid import uuid4

ROOT=Path(__file__).parents[1]


def load(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


m=load('native_setup_tested',ROOT/'distribution/0.12.113/support/commerce_native_setup.py')
native=load('native_bundle_tested',ROOT/'distribution/0.12.113/support/commerce_native_config.py')


class Interruption(RuntimeError):pass


class API:
    def __init__(self):
        self.tenant,self.plan=str(uuid4()),str(uuid4())
        self.tokens={};self.secrets={};self.revoked=[];self.configured=None

    def __call__(self, method, path, data=None, *, token=None):
        if path=='/api/v1/tenants':return {'tenants':[{'id':self.tenant}]}
        if path=='/api/v1/access-plans/'+self.plan:
            return {'id':self.plan,'tenant_id':self.tenant,'enabled':True}
        if path.endswith('/bot/native'):
            selected={'tenant_id':self.tenant,'access_plan_id':data['access_plan_id'],
                      'squad_id':data['access_plan_id'],'subscription_base':data['subscription_base']}
            if self.configured and self.configured!=selected:raise RuntimeError('Already configured')
            self.configured=selected;return selected
        if path.endswith('/api-tokens'):
            if method=='GET':return {'credentials':list(self.tokens.values())}
            identifier=str(uuid4());secret='vpt1_'+secrets.token_urlsafe(32)
            credential={'id':identifier,'tenant_id':self.tenant,'name':data['name'],'role':data['role'],
                        'expires_at':data['expires_at'],'revoked_at':None}
            self.tokens[identifier]=credential;self.secrets[secret]=identifier
            return {'credential':credential,'token':secret}
        if path.endswith('/revoke'):
            identifier=path.split('/')[-2];self.revoked.append(identifier)
            self.tokens[identifier]['revoked_at']=datetime.now(timezone.utc).isoformat()
            return self.tokens[identifier]
        if path=='/api/v1/tenant/me':
            c=self.tokens[self.secrets[token]]
            if c['revoked_at']:raise RuntimeError('Revoked')
            return {'tenant_id':self.tenant,'credential_id':c['id'],'role':c['role'],'expires_at':c['expires_at']}
        raise AssertionError('Unexpected native API action')


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux root')
class SetupTests(unittest.TestCase):
    def setUp(self):
        self.safety=load('native_setup_safety_test',ROOT/'tools/0113-update.py')
        self.temp=tempfile.TemporaryDirectory(prefix='pauk-native-setup-',dir='/run')
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.api=API();self.output=self.root/'export.json'
        self.worker=m.Setup(self.safety,native,self.api,self.root/'state',self.output)

    def tearDown(self):self.temp.cleanup()

    def issue(self):
        return self.worker.issue(self.api.tenant,self.api.plan,'https://panel.example.com','https://sub.example.com')

    def test_replay_keeps_exact_secret_and_unrelated_credentials(self):
        foreign=self.api('POST','/api/v1/tenants/'+self.api.tenant+'/api-tokens',
            {'name':'existing bot','role':'operator','expires_at':'2027-01-01T12:00:00Z'})['credential']['id']
        self.issue();raw=self.output.read_bytes();self.issue()
        self.assertEqual(self.output.read_bytes(),raw);self.assertEqual(len(self.api.tokens),2)
        self.assertFalse(self.api.revoked);self.assertIsNone(self.api.tokens[foreign]['revoked_at'])
        self.assertEqual(self.output.stat().st_mode&0o777,0o600)

    def test_lost_one_time_response_revokes_only_own_orphan(self):
        self.worker.checkpoint=lambda phase: (_ for _ in ()).throw(Interruption()) if phase=='issued_before_save' else None
        with self.assertRaises(Interruption):self.issue()
        orphan=next(iter(self.api.tokens));self.assertFalse(self.output.exists())
        self.worker.checkpoint=lambda phase:None;self.issue()
        self.assertEqual(self.api.revoked,[orphan]);self.assertEqual(len(self.api.tokens),2)
        self.assertEqual(sum(c['revoked_at'] is None for c in self.api.tokens.values()),1)

    def test_saved_credential_survives_interruption_without_reissue(self):
        for phase in ['planned','issue_intent','credential_saved','bundle_exported','ready']:
            with self.subTest(phase=phase):
                self.worker.checkpoint=lambda p: (_ for _ in ()).throw(Interruption()) if p==phase else None
                with self.assertRaises(Interruption):self.issue()
                self.worker.checkpoint=lambda p:None;self.issue()
                self.assertEqual(len(self.api.tokens),1);self.assertFalse(self.api.revoked)
                # New filesystem journal for the next independent interruption.
                self.output.unlink();self.worker.credential_path.unlink();self.worker.state_path.unlink()
                self.api=API();self.worker.api=self.api

    def test_changed_export_is_preserved_without_rotating_token(self):
        self.issue();self.output.write_bytes(b'owner changed this\n')
        with self.assertRaises(RuntimeError):self.issue()
        self.assertEqual(self.output.read_bytes(),b'owner changed this\n')
        self.assertEqual(len(self.api.tokens),1);self.assertFalse(self.api.revoked)

    def test_unowned_export_prevents_issuance(self):
        self.output.write_bytes(b'existing private configuration\n');self.output.chmod(0o600)
        with self.assertRaises(RuntimeError):self.issue()
        self.assertFalse(self.api.tokens);self.assertIsNone(self.api.configured)

    def test_other_plan_or_origin_does_not_change_recorded_configuration(self):
        self.issue();before=self.worker.state_path.read_bytes()
        with self.assertRaises(RuntimeError):
            self.worker.issue(self.api.tenant,self.api.plan,'https://other.example.com','https://sub.example.com')
        self.assertEqual(self.worker.state_path.read_bytes(),before);self.assertEqual(len(self.api.tokens),1)

    def test_foreign_tenant_plan_is_refused_before_write(self):
        old=self.api.__call__
        def foreign(method,path,data=None,**kwargs):
            value=old(method,path,data,**kwargs)
            if path.startswith('/api/v1/access-plans/'):value['tenant_id']=str(uuid4())
            return value
        self.worker.api=foreign
        with self.assertRaises(RuntimeError):self.issue()
        self.assertFalse(self.worker.state_path.exists());self.assertFalse(self.api.tokens)

    def test_imported_or_conflicting_profile_is_not_adopted(self):
        self.api.configured={'profile_kind':'imported'}
        with self.assertRaises(RuntimeError):self.issue()
        self.assertFalse(self.api.tokens);self.assertFalse(self.output.exists())
        self.assertEqual(self.api.configured,{'profile_kind':'imported'})

    def test_ownership_conflict_is_not_revoked(self):
        self.worker.checkpoint=lambda p: (_ for _ in ()).throw(Interruption()) if p=='issued_before_save' else None
        with self.assertRaises(Interruption):self.issue()
        identifier=next(iter(self.api.tokens));self.api.tokens[identifier]['role']='viewer'
        self.worker.checkpoint=lambda p:None
        with self.assertRaises(RuntimeError):self.issue()
        self.assertFalse(self.api.revoked);self.assertEqual(len(self.api.tokens),1)


if __name__=='__main__':unittest.main(verbosity=2)
