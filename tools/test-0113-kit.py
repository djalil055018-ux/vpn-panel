#!/usr/bin/env python3
"""Offline tests for the directory, Git index and commit checks."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

app = runpy.run_path(str(Path(__file__).with_name('check-0113-kit.py')))
D = app['DIST']


class KitTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root/'file.py'
        self.path.write_bytes(b'print(4)\n')
        self.spec = ('sample.json','0.12.113','',None,1)
        self.digest = app['sha'](self.path.read_bytes())
        self.inventory = {'file.py':self.digest}

    def fixture(self):
        base = self.root/D
        base.mkdir(parents=True)
        doc = base/'sample.json'
        (base/'entry.py').write_bytes(self.path.read_bytes())
        doc.write_text(json.dumps({'version':'0.12.113','files':{D+'entry.py':self.digest}}),encoding='utf-8')
        return doc

    def test_candidate(self):
        package = app['kit'](app['ROOT'])
        for name in ('tools/commerce-tls.py','tools/panel-tls.py','tools/0113-install.py',
                     D+'PANEL-TLS.md',D+'COMMERCE-TLS.md',D+'SELLER-CABINETS.md',
                     D+'support/commerce_renew.py',D+'support/panel_tls.py'):
            self.assertIn(name,package)
        self.assertFalse(any('__pycache__' in name or name.endswith('.pyc') for name in package))

    def test_manifest_digest(self):
        doc = self.fixture()
        self.assertEqual(len(app['manifest'](self.root,self.spec)),2)
        (doc.parent/'entry.py').write_bytes(b'print(5)\n')
        with self.assertRaises(ValueError):
            app['manifest'](self.root,self.spec)

    def test_missing(self):
        doc = self.fixture()
        (doc.parent/'entry.py').unlink()
        with self.assertRaises(ValueError):
            app['manifest'](self.root,self.spec)

    def test_duplicate(self):
        doc = self.fixture()
        doc.write_text('{"files":{},"files":{},"version":"0.12.113"}',encoding='utf-8')
        with self.assertRaisesRegex(ValueError,'Duplicate'):
            app['manifest'](self.root,self.spec)

    def test_bad_version(self):
        self.fixture()
        with self.assertRaises(ValueError):
            app['manifest'](self.root,('sample.json','0.12.103','',None,1))

    def test_git_object_formats(self):
        raw = self.path.read_bytes()
        for algorithm in ('sha1','sha256'):
            oid = hashlib.new(algorithm,b'blob 9\0'+raw).hexdigest()
            for index in (True,False):
                line = '100644 '+(oid+' 0' if index else 'blob '+oid)+'\tfile.py\0'
                records = app['git_records'](line.encode(),index)
                self.assertEqual(app['compare'](self.root,self.inventory,records,algorithm),([],[]))

    def test_link_does_not_count_as_file(self):
        record = app['git_records'](b'120000 blob abc\tfile.py\0',False)
        self.assertEqual(app['compare'](self.root,self.inventory,record,'sha1'),(['file.py'],[]))

    def test_merge_conflict(self):
        with self.assertRaises(ValueError):
            app['git_records'](b'100644 abc 2\tfile.py\0',True)

    def test_different(self):
        self.assertEqual(app['compare'](self.root,self.inventory,{'file.py':'0'*40},'sha1'),([],['file.py']))

    @unittest.skipUnless(shutil.which('git'),'Git is not installed')
    def test_local_git_delivery(self):
        # The calling repository may use a temporary index and object directory.
        clean = {k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
        clean.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
        patcher = patch.dict(os.environ, clean, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        def git(*args):
            return subprocess.run(['git','-C',str(self.root),*args],check=True,capture_output=True,timeout=30).stdout
        def compare(index):
            return app['git_check'](self.root,self.inventory,index)
        git('init','--quiet')
        git('config','core.autocrlf','false')
        self.assertEqual(compare(True),(['file.py'],[]))
        git('add','--','file.py')
        self.assertEqual(compare(True),([],[]))
        tree = git('write-tree').decode().strip()
        commit = git('-c','user.name=PAUK test','-c','user.email=test@pauk.example',
                     'commit-tree',tree,'-m','Synthetic file').decode().strip()
        git('update-ref','HEAD',commit)
        self.assertEqual(compare(False),([],[]))
        self.path.write_bytes(b'print(6)\n')
        git('add','--','file.py')
        self.path.write_bytes(b'print(4)\n')
        self.assertEqual(compare(True),([],['file.py']))
        self.assertEqual(compare(False),([],[]))


if __name__ == '__main__':
    unittest.main()
