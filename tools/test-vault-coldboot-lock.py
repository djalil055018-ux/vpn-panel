#!/usr/bin/env python3
"""Actual Linux Root lock/inode tests for recovery before the first backup."""
import importlib.util
import os
from pathlib import Path
import secrets
import shutil
import stat
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('vault_coldboot_lock_tested',ROOT/'distribution/0.12.113/support/vault_pair.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux Root')
class LockTests(unittest.TestCase):
    def setUp(self):
        self.base=Path('/var/lib/pauk-vault-lock-tests')/secrets.token_hex(12)
        self.base.mkdir(mode=0o700,parents=True)
        for name in ['run/lock','var/lib/pauk-bot-backups']:
            (self.base/name).mkdir(mode=0o700,parents=True)
        self.path=self.base/'run/lock/vpn-platform-backup.lock'

    def tearDown(self):
        assert self.base.resolve().parent==Path('/var/lib/pauk-vault-lock-tests')
        shutil.rmtree(self.base)

    def test_native_recreates_lost_runtime_lock_after_boot_and_retains_inode(self):
        os.chmod(self.path.parent,0o1777)
        fd=m.backup_lock('native',self.base)
        try:
            info=os.fstat(fd)
            self.assertEqual((info.st_uid,info.st_nlink,stat.S_IMODE(info.st_mode)),(0,1,0o600))
            self.assertTrue(stat.S_ISREG(info.st_mode))
        finally:os.close(fd)
        original=self.path.stat().st_ino
        self.path.write_bytes(b'existing guard bytes\n')
        fd=m.backup_lock('native',self.base);os.close(fd)
        self.assertEqual(self.path.stat().st_ino,original)
        self.assertEqual(self.path.read_bytes(),b'existing guard bytes\n')

    def test_held_source_lock_is_not_bypassed_or_replaced(self):
        fd=m.backup_lock('native',self.base)
        try:
            inode=self.path.stat().st_ino
            with self.assertRaises(BlockingIOError):m.backup_lock('native',self.base)
            self.assertEqual(self.path.stat().st_ino,inode)
        finally:os.close(fd)

    def test_missing_persistent_commerce_lock_is_preserved_as_an_error(self):
        path=self.base/'var/lib/pauk-bot-backups/.lock'
        with self.assertRaises(FileNotFoundError):m.backup_lock('commerce',self.base)
        self.assertFalse(path.exists())
        path.write_bytes(b'commerce guard\n');path.chmod(0o600)
        fd=m.backup_lock('commerce',self.base);os.close(fd)
        self.assertEqual(path.read_bytes(),b'commerce guard\n')

    def test_symlink_hardlink_fifo_and_writable_lock_are_refused(self):
        target=self.base/'target';target.write_bytes(b'untouched');target.chmod(0o600)
        self.path.symlink_to(target)
        with self.assertRaises(OSError):m.backup_lock('native',self.base)
        self.path.unlink();os.link(target,self.path)
        with self.assertRaises(ValueError):m.backup_lock('native',self.base)
        self.path.unlink();os.mkfifo(self.path,0o600)
        with self.assertRaises(ValueError):m.backup_lock('native',self.base)
        self.path.unlink();self.path.write_bytes(b'foreign');self.path.chmod(0o666)
        with self.assertRaises(ValueError):m.backup_lock('native',self.base)
        self.assertEqual(target.read_bytes(),b'untouched')

    def test_unsafe_parent_and_symlink_parent_are_refused(self):
        self.path.parent.chmod(0o777)
        with self.assertRaises(ValueError):m.backup_lock('native',self.base)
        self.assertFalse(self.path.exists())
        self.path.parent.chmod(0o700);self.path.parent.rmdir()
        other=self.base/'other';other.mkdir(mode=0o700);self.path.parent.symlink_to(other,target_is_directory=True)
        with self.assertRaises(ValueError):m.backup_lock('native',self.base)
        self.assertFalse((other/self.path.name).exists())


if __name__=='__main__':unittest.main(verbosity=2)
