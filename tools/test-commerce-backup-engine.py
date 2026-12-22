#!/usr/bin/env python3
"""Configuration/archive boundaries only; no SQL, Docker or live service calls."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import tarfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('backup_engine_tested',ROOT/'distribution/0.12.113/support/commerce_backup_engine.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux root')
class EngineTests(unittest.TestCase):
    def setUp(self):
        self.root=Path('/var/lib/pauk-commerce-backup-engine-tests')/secrets.token_hex(12)
        self.root.mkdir(mode=0o700,parents=True)
        self.env=self.root/'environment';self.env.mkdir(mode=0o700)
        self.secret=self.env/'commerce.env';self.secret.write_bytes(b'SYNTHETIC_SECRET=preserve $ #\n');self.secret.chmod(0o600)
        self.plan=self.root/'runtime.json';self.plan.write_text('{}');self.plan.chmod(0o600)
        self.program=self.root/'runtime.py';self.program.write_bytes(b'# fixture');self.program.chmod(0o700)
        self.cfg={'configuration_paths':[str(self.env)],'certificate_links':[],
                  'runtime_plan':str(self.plan),'runtime_program':str(self.program)}
        self.saved=(m.MAX_FILES,m.MAX_BYTES,m.CERTIFICATE_ARCHIVE)

    def tearDown(self):
        m.MAX_FILES,m.MAX_BYTES,m.CERTIFICATE_ARCHIVE=self.saved
        assert self.root.resolve().parent==Path('/var/lib/pauk-commerce-backup-engine-tests')
        shutil.rmtree(self.root)

    def collect(self):return m.collect(self.cfg,{'files':{}})

    def test_captured_bytes_survive_later_source_change_without_writing_source(self):
        files,dirs,links=self.collect()
        original=files[str(self.secret)][0]
        self.secret.write_bytes(b'new owner configuration')
        output=self.root/'configuration.tgz'
        records=m.archive(output,self.cfg,{'configuration_directories':dirs,'certificate_links':links},files)
        with tarfile.open(output,'r:gz') as archive:
            self.assertEqual(archive.extractfile(str(self.secret).lstrip('/')).read(),original)
        self.assertEqual(self.secret.read_bytes(),b'new owner configuration')
        self.assertEqual(records[str(self.secret).lstrip('/')]['mode'],0o600)

    def test_non_certificate_symlink_is_not_followed(self):
        (self.env/'linked-key').symlink_to(self.secret)
        with self.assertRaises(RuntimeError):self.collect()
        self.assertEqual(self.secret.read_bytes(),b'SYNTHETIC_SECRET=preserve $ #\n')

    def test_fifo_does_not_block_collection(self):
        os.mkfifo(self.env/'fifo')
        before=time.monotonic()
        with self.assertRaises(RuntimeError):self.collect()
        self.assertLess(time.monotonic()-before,1)

    def test_hardlinks_are_refused(self):
        os.link(self.secret,self.env/'second-name')
        with self.assertRaises(RuntimeError):self.collect()

    def test_unprotected_file_and_directory_are_refused(self):
        self.secret.chmod(0o666)
        with self.assertRaises(RuntimeError):self.collect()
        self.secret.chmod(0o600);self.env.chmod(0o777)
        with self.assertRaises(RuntimeError):self.collect()

    def test_size_and_entry_limits_are_enforced(self):
        m.MAX_BYTES=2
        with self.assertRaises(RuntimeError):self.collect()
        m.MAX_BYTES=self.saved[1];m.MAX_FILES=1
        with self.assertRaises(RuntimeError):self.collect()

    def certificate_link(self,target='../../archive/pauk-commerce/fullchain1.pem'):
        archive=self.root/'letsencrypt/archive/pauk-commerce';archive.mkdir(mode=0o700,parents=True)
        cert=archive/'fullchain1.pem';cert.write_bytes(b'synthetic certificate bytes');cert.chmod(0o644)
        live=self.root/'letsencrypt/live/pauk-commerce';live.mkdir(mode=0o700,parents=True)
        link=live/'fullchain.pem';link.symlink_to(target)
        self.cfg['certificate_links']=[str(link)];self.cfg['configuration_paths']+=[str(link)]
        m.CERTIFICATE_ARCHIVE=archive
        return cert,link

    def test_certbot_link_and_actual_bytes_are_both_archived(self):
        cert,link=self.certificate_link()
        files,dirs,links=self.collect()
        self.assertIn(str(cert),files);self.assertIn(str(link),links)
        output=self.root/'certificate-config.tgz'
        m.archive(output,self.cfg,{'configuration_directories':dirs,'certificate_links':links},files)
        with tarfile.open(output,'r:gz') as archive:
            member=archive.getmember(str(link).lstrip('/'))
            self.assertTrue(member.issym());self.assertEqual(member.linkname,'../../archive/pauk-commerce/fullchain1.pem')
            self.assertEqual(archive.extractfile(str(cert).lstrip('/')).read(),b'synthetic certificate bytes')

    def test_certificate_link_cannot_escape_lineage(self):
        self.certificate_link('/etc/passwd')
        with self.assertRaises(RuntimeError):self.collect()

    def test_missing_managed_certificate_link_is_not_silently_omitted(self):
        self.cfg['certificate_links']=[str(self.env/'absent.pem')]
        with self.assertRaises(RuntimeError):self.collect()


if __name__=='__main__':unittest.main(verbosity=2)
