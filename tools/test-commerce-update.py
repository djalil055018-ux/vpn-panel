#!/usr/bin/env python3
"""Linux root filesystem tests; Docker and service operations are mocked."""
import importlib.util,json,os,stat,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('commerce_update_tested',Path(__file__).with_name('commerce-update.py'))
u=importlib.util.module_from_spec(spec);spec.loader.exec_module(u)


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux root')
class UpdateBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='pauk-commerce-update-test-',dir='/run')
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.patches=[patch.object(u,'PENDING',self.root/'maintenance/pending.json'),
                      patch.object(u,'LOG_DIR',self.root/'logs'),patch.object(u,'PRIVATE_VALUES',{'fixture-secret-value'})]
        for p in self.patches:p.start()

    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        self.temp.cleanup()

    def test_old_foreign_marker_never_expires_or_disappears(self):
        foreign={'operation':'other-operation','nonce':'foreign'}
        u.safety.atomic_json(u.PENDING,foreign);os.utime(u.PENDING,(1,1))
        with self.assertRaises(RuntimeError):u.no_pending()
        self.assertEqual(json.loads(u.PENDING.read_bytes()),foreign)

    def test_only_exact_own_marker_can_be_cleared(self):
        journal={'nonce':'a'*48,'journal':str(self.root/'journal.json')}
        own={'operation':u.OPERATION,**journal}
        u.safety.atomic_json(u.PENDING,own)
        with self.assertRaises(RuntimeError):u.clear_marker({**journal,'nonce':'b'*48})
        self.assertTrue(u.PENDING.exists())
        u.clear_marker(journal);self.assertFalse(u.PENDING.exists())

    def test_a_symlink_marker_is_still_pending(self):
        target=self.root/'foreign';target.write_bytes(b'foreign transaction')
        u.PENDING.parent.mkdir(mode=0o700);u.PENDING.symlink_to(target)
        with self.assertRaises(RuntimeError):u.no_pending()
        self.assertEqual(target.read_bytes(),b'foreign transaction')

    def test_command_errors_are_redacted_private_and_bounded(self):
        u.command_failure('docker',1,b'failed fixture-secret-value')
        path=u.LOG_DIR/'commands.log'
        self.assertNotIn(b'fixture-secret-value',path.read_bytes())
        self.assertIn(b'[private value]',path.read_bytes())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE(u.LOG_DIR.stat().st_mode),0o700)
        with path.open('wb') as f:f.truncate(8*1024*1024)
        u.command_failure('docker',1,b'another error')
        self.assertEqual(path.stat().st_size,8*1024*1024)

    def test_actual_legacy_failure_reports_the_protected_log_location(self):
        with patch.object(u.legacy,'FAILURE_HANDLER',u.command_failure):
            with self.assertRaises(RuntimeError) as caught:
                u.legacy.run('/usr/bin/python3','-c',
                    'import sys;sys.stderr.write("fixture-secret-value");sys.exit(5)')
        self.assertIn(str(u.LOG_DIR/'commands.log'),str(caught.exception))
        self.assertNotIn('fixture-secret-value',str(caught.exception))
        self.assertNotIn(b'fixture-secret-value',(u.LOG_DIR/'commands.log').read_bytes())

    def test_log_does_not_follow_symlinks_or_accept_hardlinks(self):
        u.LOG_DIR.mkdir(mode=0o700);path=u.LOG_DIR/'commands.log'
        outside=self.root/'outside';outside.write_bytes(b'keep');outside.chmod(0o600)
        path.symlink_to(outside)
        with self.assertRaises(OSError):u.command_failure('docker',1,b'private')
        self.assertEqual(outside.read_bytes(),b'keep');path.unlink()
        os.link(outside,path)
        with self.assertRaises(RuntimeError):u.command_failure('docker',1,b'private')
        self.assertEqual(outside.read_bytes(),b'keep')

    def test_fifo_log_is_rejected_without_blocking(self):
        u.LOG_DIR.mkdir(mode=0o700);os.mkfifo(u.LOG_DIR/'commands.log',0o600)
        start=time.monotonic()
        with self.assertRaises(OSError):u.command_failure('docker',1,b'private')
        self.assertLess(time.monotonic()-start,1)

    def test_failed_proxy_validation_can_restore_original_bytes(self):
        path=self.root/'proxy.conf';old=b'original root proxy\n';new=b'candidate proxy\n'
        u.safety.atomic_bytes(path,old,0o644)
        folder=self.root/'journal';folder.mkdir(mode=0o700)
        u.safety.atomic_bytes(folder/'proxy-original',old);u.safety.atomic_bytes(folder/'proxy-new',new)
        journal={'journal':str(folder/'journal.json'),'proxy':{'path':str(path),'kind':'nginx','gid':0,
                 'before':u.legacy.file_record(path,u.safety),'after_sha256':u.safety.sha(folder/'proxy-new')}}
        with patch.object(u,'run',side_effect=RuntimeError('injected nginx syntax rejection')):
            with self.assertRaises(RuntimeError):u.proxy_replace(journal,True)
        self.assertEqual(path.read_bytes(),new)
        with patch.object(u,'run',return_value=b'') as commands:u.proxy_replace(journal,False)
        self.assertEqual(path.read_bytes(),old)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o644)
        self.assertEqual([c.args for c in commands.call_args_list],[('nginx','-t'),('systemctl','reload','nginx.service')])


if __name__=='__main__':unittest.main(verbosity=2)
