#!/usr/bin/env python3
"""Exercise explicit receipt refresh and archive coverage with synthetic data only."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


def load(script):
    spec = importlib.util.spec_from_file_location('fixture', Path(__file__).with_name(script+'.py'))
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


activity = load('subscription-activity')
seller = load('seller-links')
NAME = 'etc/vpn-platform/observer-v2-receiver.json'
A, B = '1'*64, '2'*64


class Refresh(unittest.TestCase):
    def setUp(self):
        self.state = [A, None]
        self.doc = {'phase':'ready', 'binding_sha256':'5'*64, 'tenant':'tenant',
                    'backups':{'receiver_sha256':A}}
        self.worker = Mock()
        self.worker.receipt.return_value = self.doc
        self.worker.receiver.side_effect = lambda doc: tuple(self.state)
        self.worker.check_marker.return_value = False
        self.worker.apply.side_effect = lambda *a, **k: dict(status='ready', changed=False)

        def renew(doc, proof, raw):
            self.assertIs(doc, self.doc)
            self.assertEqual(raw, self.state[1])
            if proof['receiver_sha256'] == self.state[0]:
                return False
            self.state[:] = [proof['receiver_sha256'], b'fresh']
            return True

        self.worker.renew_receiver.side_effect = renew
        self.guard = Mock(PrerequisiteError=ValueError)
        self.guard.check.side_effect = lambda **kw: kw
        self.engine = Mock(Incompatible=KeyError)
        self.engine.Setup.return_value = self.worker
        self.safety = Mock()
        self.safety.lock.side_effect = lambda path: contextlib.nullcontext()
        self.finish = Mock(return_value={'recovery_copy':'after'})
        self.libs = {'observer_prerequisites': self.guard, 'observer_setup': self.engine,
                     'observer_host':Mock(HostError=OSError),
                     'seller_link_state':SimpleNamespace(wait_for_backup=lambda acquire:acquire())}

    def command(self, action, pin=None):
        args = SimpleNamespace(action=action, receiver_sha256=pin, legacy_history=None)
        with patch.multiple(activity, sources=lambda:{}, support=lambda name:self.libs.get(name,Mock()),
                            load=lambda path:self.safety, finish=self.finish):
            return activity.operation(args)

    def test_validate_only_then_publish_and_reuse(self):
        pending = self.command('check', B)
        self.assertTrue(pending['receiver_update_required'])
        self.assertIsNone(pending['recovery_copy'])
        self.worker.renew_receiver.assert_not_called()
        self.finish.assert_not_called()
        self.assertTrue(self.command('install', B)['receiver_updated'])
        self.assertFalse(self.command('install', B)['changed'])
        self.assertFalse(self.command('check')['changed'])
        self.guard.check.assert_called_with(receiver_sha256=B)
        self.assertEqual(self.doc['backups']['receiver_sha256'], A)

    def test_failed_validation_and_pending_installs_do_not_publish(self):
        self.worker.check_marker.return_value = True
        with self.assertRaises(RuntimeError):
            self.command('install', B)
        self.worker.check_marker.return_value = False
        self.guard.check.side_effect = ValueError('wrong verifier')
        with self.assertRaises(SystemExit):
            self.command('install', B)
        self.worker.renew_receiver.assert_not_called()
        self.assertEqual(self.state, [A, None])

    def test_failed_backup_is_retryable_without_changing_proof(self):
        self.finish.side_effect = [RuntimeError('busy'), {'recovery_copy':'after'}]
        with self.assertRaises(RuntimeError):
            self.command('install', B)
        self.assertEqual(self.state, [B, b'fresh'])
        self.assertEqual(self.command('install')['recovery_copy'], 'after')
        self.guard.check.assert_called_with(receiver_sha256=B)
        self.worker.renew_receiver.assert_called_once()

    def test_seller_check_uses_effective_confirmation(self):
        self.command('install', B)
        w = self.worker
        site = b'valid'
        self.doc.update(site_before='YQ==', site_mode=0o644, site_sha256='digest')
        w.check_site.return_value = site, 0o644
        w.nginx.render.return_value = site
        state = Mock()
        state.insertion.return_value = b'not-installed'
        state.digest.return_value = 'digest'
        with patch.object(seller,'support',side_effect=lambda name:self.libs.get(name,Mock())):
            seller.native_site(w,None,state,False)
            self.guard.check.assert_called_with(receiver_sha256=B)
            self.guard.check.reset_mock()
            seller.native_site(w,None,state,True)
            self.guard.check.assert_not_called()
        w.renew_receiver.assert_called_once()


class Coverage(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.job = Path(folder.name)/'sample'
        self.job.mkdir()
        self.health = Mock()
        self.worker = w = Mock()
        w.state = PurePosixPath('/state')
        w.nginx.RELAY = PurePosixPath('/relay')
        w.layout.ENV = PurePosixPath('/env')
        w.site = PurePosixPath('/site')
        w.layout.CONFIG = PurePosixPath('/config')
        w.rec.read.side_effect = lambda p,n:p.read_bytes()
        w.receiver.return_value = (B,b'pin2')
        w.metadata.side_effect = lambda p:(b'content',0o600)
        self.doc = dict(tenant='demo',version='0.2.0',ready_at='2026-03-01T10:01:00Z',files={'/config':['hash']})
        self.path = self.job/'configuration.tgz'
        self.record = {'components':{'subscription_activity':dict(
            tenant_id='demo', version='0.2.0', configuration_sha256='hash')}}
        w.rec.regular.side_effect = lambda path, limit:path.open('rb')
        self.health.local_backup.return_value = dict(id='sample',state='verified',created_at='2026-03-02T00:00:00Z',
            tables=107,size_bytes=10**6)

    def publish(self, **overrides):
        data = self.path.read_bytes()
        record = dict(size_bytes=len(data), sha256=activity.digest(data))
        record.update(overrides)
        self.record['files'] = {'configuration.tgz':record}
        raw = json.dumps(self.record).encode()
        (self.job/'manifest.json').write_bytes(raw)
        self.health.local_backup.return_value['manifest_sha256'] = activity.digest(raw)

    def verify(self):
        real = activity.os.path.lexists
        def available(path):
            if Path(path).name in ('seller-links.json', 'seller-links.conf'):
                return False
            return real(path)
        with patch.object(activity,'ARCHIVES',self.job.parent), patch.object(activity.os.path,'lexists',available):
            return activity.covered(self.health,self.worker,self.doc)

    def covered(self, *pins, mode=0o600, uid=0):
        with tarfile.open(self.job/'configuration.tgz','w:gz') as archive:
            items=[(name,b'content') for name in ['site','state','relay','env']]+[(NAME,value) for value in pins]
            for name,data in items:
                item=tarfile.TarInfo(name)
                item.size=len(data)
                item.mode=mode if name==NAME else 0o600
                item.uid=uid if name==NAME else 0
                archive.addfile(item,io.BytesIO(data))
        self.publish()
        return self.verify()

    def test_equal_length_change_with_identical_tar_members(self):
        self.covered(b'pin2')
        # A gzip timestamp change is valid and leaves the tar members untouched.
        b = bytearray(self.path.read_bytes())
        b[4] ^= 1
        self.path.write_bytes(b)
        with tarfile.open(self.path,'r:gz') as archive:
            self.assertEqual(archive.extractfile(NAME).read(), b'pin2')
        with self.assertRaises(RuntimeError):
            self.verify()

    def test_invalid_length_or_checksum_never_counts_as_coverage(self):
        self.covered(b'pin2')
        for change in (dict(size_bytes=self.path.stat().st_size+1),dict(size_bytes=True),
                       dict(sha256='a'*64),dict(sha256=''),dict(sha256=None)):
            with self.subTest(change=change):
                self.publish(**change)
                with self.assertRaises(RuntimeError):
                    self.verify()

    def test_unread_suffix_is_counted_even_on_stale_confirmation(self):
        for value in (b'pin1',b'pin2'):
            self.covered(value)
            with self.path.open('ab') as stream:
                stream.write(bytes(32000))
            self.publish()
            self.assertEqual(self.verify() is None, value==b'pin1')
            with self.path.open('r+b') as stream:
                stream.seek(-1,os.SEEK_END)
                stream.write(b'a')
            with self.assertRaises(RuntimeError):
                self.verify()

    def test_manifest_must_remain_the_same_through_archive_scan(self):
        self.covered(b'pin2')
        original = (self.job/'manifest.json').read_bytes()
        self.worker.rec.read.side_effect = [original, original+b' ']
        with self.assertRaises(RuntimeError):
            self.verify()

    def test_different_file_with_identical_bytes_is_not_the_verified_handle(self):
        self.covered(b'pin2')
        copy = self.job/'other.tgz'
        copy.write_bytes(self.path.read_bytes())
        self.worker.rec.regular.side_effect = lambda p, limit:copy.open('rb')
        with self.assertRaises(RuntimeError):
            self.verify()

    def test_single_archive_open_for_valid_copy(self):
        result = self.covered(b'pin2')
        self.assertEqual(result, {'local_tables':107,'recovery_copy':'sample'})
        self.worker.rec.regular.assert_called_once_with(self.path, 64 << 30)

    def test_new_and_superseded_confirmations_need_matching_copies(self):
        self.assertIsNone(self.covered())
        self.assertIsNone(self.covered(b'pin1'))
        self.assertEqual(self.covered(b'pin2')['local_tables'],107)
        self.worker.receiver.return_value = (A,None)
        self.assertIsNone(self.covered(b'pin1'))
        self.assertEqual(self.covered()['local_tables'],107)

    def test_invalid_archive_or_concurrent_change_fails_closed(self):
        for opts in [dict(mode=0o640),dict(uid=7)]:
            with self.assertRaises(RuntimeError):
                self.covered(b'pin2',**opts)
        with self.assertRaises(RuntimeError):
            self.covered(b'pin2',b'pin2')
        self.worker.receiver.side_effect = [(A,None),(B,b'pin2')]
        with self.assertRaises(RuntimeError):
            self.covered(b'pin2')


if __name__ == '__main__':
    unittest.main()
