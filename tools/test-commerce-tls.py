#!/usr/bin/env python3
"""Offline shop certificate tests for the directory exchange and dependent receipts."""
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parent
fixtures = runpy.run_path(str(TOOLS/'test-panel-tls.py'))
IO, Stop, OLD, NEW = (fixtures[n] for n in ('IO','Stop','OLD','NEW'))
cli = runpy.run_path(str(TOOLS/'commerce-tls.py'))
tls, shop = cli['tls'], cli['renew']


@unittest.skipUnless(hasattr(os,'O_TMPFILE'), 'Linux required')
class ShopTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.io = IO()
        self.confirm = Mock()
        self.env = self.local(shop.ENV)
        self.live = self.env/'tls'
        self.live.mkdir(parents=True,mode=0o700)
        self.pending = self.local(shop.PENDING)
        self.install = self.local(shop.INSTALL)
        self.seller = self.env/'seller-links.json'
        self.vault = self.env/'vault-pair.json'
        self.install.parent.mkdir(parents=True)
        for path in (shop.ENABLED,shop.SITE):
            self.local(path).parent.mkdir(parents=True)
        self.local(shop.ENABLED).symlink_to(shop.SITE)
        self.io.publish(self.local(shop.SITE),b'shop',0o644)
        for name,value in zip(shop.FILES,OLD):
            self.io.publish(self.live/name,value,shop.MODES[name])
        for name in ('commerce.env','backup.json','runtime.json','seller-links.conf','panel-pairing.json',
                     'nginx-site.conf','nginx-proxy-headers.conf'):
            self.io.publish(self.env/name,('initial '+name).encode(),0o600)
        for path,data in self.expected(OLD).items():
            self.io.publish(path,data,0o600)
        self.pin = tls.identity(self.live)

    def expected(self, pair):
        merchant = dict(version='2.1.27',project='pauk-commerce',phase='ready',
                        tls_certificate=str(shop.ENV/'tls/certificate.pem'),tls_key=str(shop.ENV/'tls/private-key.pem'),
                        tls=dict(mode='supplied',certificate_sha256=tls.digest(pair[0]),private_key_sha256=tls.digest(pair[1])),
                        unchanged={'store':'sample','rate':50})
        raw = shop.pretty(merchant)
        h = tls.digest(raw)
        suffix = tls.digest(b'initial panel-pairing.json')+tls.digest(b'initial nginx-proxy-headers.conf')
        links = dict(role='commerce',purpose='pauk-seller-links-v1',previous=[],
                     binding_sha256=tls.digest(('pauk-seller-link-shop-v1:'+h+suffix).encode()))
        vault = dict(phase='ready',blueprint=dict(layout='commerce',peer='test',
                     source_files={str(shop.INSTALL):h,'another': 'kept'}))
        return {self.install:raw,self.seller:tls.encode(links),self.vault:tls.encode(vault)}

    def local(self, path):
        return self.root/str(path).lstrip('/')

    def make(self, stop=None):
        def checkpoint(name):
            if name==stop:
                raise Stop()
        f = shop.Receipts(self.io,tls,root=self.root)
        return shop.transaction(f,self.confirm,checkpoint=checkpoint)

    def cut(self, point):
        with self.assertRaises(Stop):
            self.make(point).apply(OLD,NEW)
        self.assertTrue(self.pending.exists())
        self.assertIn(self.make().pair(),(OLD,NEW))

    def verify(self, pair, omit=()):
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.make().pair(), pair)
        self.assertEqual(self.pin==tls.identity(self.live), pair==OLD)
        self.assertFalse(list(self.root.glob('.pauk-commerce-tls-*')))
        for path, data in self.expected(pair).items():
            if path in omit:
                self.assertFalse(path.exists())
            else:
                self.assertEqual(self.io.metadata(path),(data,0o600))

    def test_apply(self):
        self.make().apply(OLD,NEW)
        self.verify(NEW)
        self.confirm.assert_called_once_with(NEW)

    def test_failed_reload(self):
        self.io.host.reload.side_effect = [OSError(),None]
        with self.assertRaises(OSError):
            self.make().apply(OLD,NEW)
        self.verify(OLD)

    def test_failed_confirmation(self):
        self.confirm.side_effect = RuntimeError()
        with self.assertRaises(RuntimeError):
            self.make().apply(OLD,NEW)
        self.verify(OLD)

    def test_receipt_write_error(self):
        real = self.io.publish
        def fail(path,*args,**kw):
            if path==self.vault:
                raise OSError()
            real(path,*args,**kw)
        with patch.object(self.io,'publish',fail),self.assertRaises(OSError):
            self.make().apply(OLD,NEW)
        self.verify(OLD)

    def test_cold_recovery_does_not_call_app(self):
        self.cut('committed')
        self.confirm.reset_mock()
        self.make().recover()
        self.confirm.assert_not_called()
        self.verify(NEW)

    def test_edited_settings(self):
        self.cut('published-installation.json')
        merchant=json.loads(self.install.read_bytes())
        merchant['unchanged']['rate']=60
        self.install.write_bytes(shop.pretty(merchant))
        with self.assertRaises(ValueError):
            self.make().recover()
        self.assertEqual(json.loads(self.install.read_bytes()),merchant)
        self.assertTrue(self.pending.exists())

    def test_changed_binding(self):
        self.cut('published-seller-links.json')
        foreign = json.loads(self.seller.read_bytes())
        foreign['binding_sha256']='f'*64
        self.seller.write_bytes(tls.encode(foreign))
        with self.assertRaises(ValueError):
            self.make().recover()
        self.assertEqual(self.seller.read_bytes(),tls.encode(foreign))

    def test_changed_environment(self):
        self.cut('swapped')
        (self.env/'commerce.env').write_bytes(b'owner edit')
        with self.assertRaises(ValueError):
            self.make().recover()
        self.assertEqual((self.env/'commerce.env').read_bytes(),b'owner edit')

    def test_unsupported_acme(self):
        item=json.loads(self.install.read_bytes())
        item['tls']['mode']='acme'
        self.install.write_bytes(shop.pretty(item))
        with self.assertRaises(ValueError):
            self.make()

    def test_incomplete_vault(self):
        self.vault.unlink()
        self.local('/etc/pauk-panel-vault').mkdir()
        with self.assertRaises(ValueError):
            self.make()

    def test_stale_vault(self):
        self.vault.write_bytes(self.expected(NEW)[self.vault])
        with self.assertRaises(ValueError):
            self.make().apply(OLD,NEW)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.make().pair(),OLD)

    def test_foreign_pending(self):
        self.pending.parent.mkdir(mode=0o700)
        self.io.publish(self.pending,b'{"operation":"unrelated"}',0o600)
        with self.assertRaises(ValueError):
            self.make().recover()
        self.assertEqual(self.pending.read_bytes(),b'{"operation":"unrelated"}')

    def test_private_pending(self):
        self.cut('published-installation.json')
        raw=self.pending.read_bytes()
        for data in (*OLD,*NEW,b'initial commerce.env',b'unchanged',b'peer'):
            self.assertNotIn(data,raw)
        self.assertEqual(self.io.metadata(self.pending)[1],0o600)

    def test_only_one_changed_file(self):
        for pair in ((NEW[0],OLD[1]),(OLD[0],NEW[1])):
            self.make().apply(OLD,pair)
            self.assertEqual(self.make().pair(),pair)
            self.make().apply(pair,OLD)
            for path,data in self.expected(OLD).items():
                self.assertEqual(path.read_bytes(),data)


def variants(seller, vault):
    def test(self):
        omit=[]
        if not seller:
            self.seller.unlink()
            (self.env/'seller-links.conf').unlink()
            omit.append(self.seller)
        if not vault:
            self.vault.unlink()
            omit.append(self.vault)
        self.cut('reloaded')
        self.make().recover()
        self.verify(OLD,omit)
        self.make().apply(OLD,NEW)
        self.verify(NEW,omit)
    return test


def interruption(name,committed=False,rollback=False):
    def test(self):
        if rollback:
            self.cut('reloaded')
            with self.assertRaises(Stop):
                self.make(name).recover()
        else:
            self.cut(name)
        result=self.make().recover()
        self.assertEqual(result,'committed' if committed else 'rolled-back')
        self.verify(NEW if committed else OLD)
    return test


for sell,pair in [(True,False),(False,True),(False,False)]:
    setattr(ShopTests,'test_seller_%d_vault_%d'%(sell,pair),variants(sell,pair))
for i,stages in enumerate((
        ('marked','staged-certificate.pem','staged-private-key.pem','prepared','swapped','published-installation.json',
         'published-seller-links.json','published-vault-pair.json','reloaded','confirmed'),
        ('committed','removed-certificate.pem','removed-private-key.pem','retired'),
        ('reverted','restored-vault-pair.json','restored-seller-links.json','restored-installation.json'))):
    for stage in stages:
        setattr(ShopTests,'test_exit_'+stage.replace('-','_').replace('.','_'),interruption(stage,i==1,i==2))


if __name__=='__main__':
    unittest.main()
