"""Real ownership/data/recovery tests on an isolated Linux root filesystem."""
import hashlib
import importlib.util
import os
from pathlib import Path
import secrets
import shutil
import stat
import unittest

source = Path(__file__).parents[1] / "distribution/0.12.113/support/commerce_volume.py"
spec=importlib.util.spec_from_file_location("volume",source)
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)


@unittest.skipUnless(hasattr(os,"geteuid") and os.geteuid()==0,"Requires isolated Linux root")
class VolumeTests(unittest.TestCase):
    def setUp(self):
        self.base=Path('/var/lib/pauk-volume-tests')/secrets.token_hex(10)
        self.docker=self.base/'docker'
        self.root=self.docker/'volumes/fixture-backups/_data'
        self.root.mkdir(mode=0o700,parents=True)
        self.root.chmod(0o700)
        self.file=self.root/'original.dump';self.file.write_bytes(b'private fixture backup\0'*1024);self.file.chmod(0o600)
        self.reference=hashlib.sha256(self.file.read_bytes()).hexdigest()
        self.record={'Name':'fixture-backups','Driver':'local','Options':None,'Mountpoint':str(self.root)}

    def tearDown(self):
        self.assertEqual(self.base.parent,Path('/var/lib/pauk-volume-tests'))
        shutil.rmtree(self.base)

    def test_normal_migration_and_rollback_preserve_data(self):
        self.assertEqual(v.verified_volume(self.record,self.docker),self.root)
        with v.Volume(self.root) as volume:
            plan=volume.plan();volume.apply(plan)
            self.assertEqual(self.root.stat().st_uid,10001)
            self.assertEqual(self.file.stat().st_uid,10001)
            self.assertEqual(stat.S_IMODE(self.file.stat().st_mode),0o600)
            self.assertEqual(hashlib.sha256(self.file.read_bytes()).hexdigest(),self.reference)
            volume.rollback(plan)
        self.assertEqual(self.root.stat().st_uid,0)
        self.assertEqual(self.file.stat().st_uid,0)
        self.assertEqual(hashlib.sha256(self.file.read_bytes()).hexdigest(),self.reference)

    def test_recover_partial_metadata_change(self):
        with v.Volume(self.root) as volume:
            plan=volume.plan();os.chown(self.file,10001,10001)
            volume.rollback(plan)
        self.assertEqual(self.file.stat().st_uid,0)
        self.assertEqual(hashlib.sha256(self.file.read_bytes()).hexdigest(),self.reference)

    def test_new_candidate_backup_survives_rollback(self):
        with v.Volume(self.root) as volume:
            plan=volume.plan();volume.apply(plan)
            added=self.root/'new.dump';added.write_bytes(b'new candidate archive');added.chmod(0o600);os.chown(added,10001,10001)
            result=volume.rollback(plan)
        self.assertEqual(result['retained_new_files'],1)
        self.assertEqual(added.read_bytes(),b'new candidate archive')
        self.assertEqual(added.stat().st_uid,0)

    def test_normal_retention_is_not_undone(self):
        with v.Volume(self.root) as volume:
            plan=volume.plan();volume.apply(plan);self.file.unlink()
            result=volume.rollback(plan)
        self.assertEqual(result['missing_old_files'],1)
        self.assertFalse(self.file.exists())

    def test_changed_original_bytes_are_never_rewritten(self):
        with v.Volume(self.root) as volume:
            plan=volume.plan();volume.apply(plan);self.file.write_bytes(b'changed archive')
            with self.assertRaisesRegex(RuntimeError,'original backup changed'):volume.rollback(plan)
        self.assertEqual(self.file.read_bytes(),b'changed archive')

    def test_preplan_change_aborts_before_chown(self):
        with v.Volume(self.root) as volume:
            plan=volume.plan();self.file.write_bytes(b'changed after journal')
            with self.assertRaisesRegex(RuntimeError,'changed after'):volume.apply(plan)
        self.assertEqual(self.file.stat().st_uid,0)
        self.assertEqual(self.root.stat().st_uid,0)

    def test_fifo_symlink_hardlink_rejected_without_following(self):
        extra=self.root/'unsafe'
        for kind in ['fifo','symlink','hardlink']:
            if kind=='fifo':os.mkfifo(extra,0o600)
            elif kind=='symlink':extra.symlink_to(self.file)
            else:os.link(self.file,extra)
            with v.Volume(self.root) as volume:
                with self.assertRaises(RuntimeError):volume.plan()
            self.assertEqual(self.file.stat().st_uid,0);extra.unlink()

    def test_foreign_owner_exposed_mode_and_wrong_root_rejected(self):
        self.file.chmod(0o644)
        with v.Volume(self.root) as volume:
            with self.assertRaises(RuntimeError):volume.plan()
        self.file.chmod(0o600);os.chown(self.file,12345,12345)
        with v.Volume(self.root) as volume:
            with self.assertRaises(RuntimeError):volume.plan()
        for change in [{'Mountpoint':'/'},{'Driver':'nfs'},{'Options':{'device':'/etc'}},{'Name':'../escape'}]:
            with self.assertRaises(RuntimeError):v.verified_volume(self.record|change,self.docker)

    def test_replaced_volume_inode_is_rejected(self):
        with v.Volume(self.root) as volume:
            plan=volume.plan();self.root.rename(self.root.with_name('old'))
            self.root.mkdir(mode=0o700)
            with self.assertRaises(RuntimeError):volume.apply(plan)

    def test_nested_directories_and_added_directories(self):
        nested=self.root/'nested';nested.mkdir(mode=0o700)
        file=nested/'nested.dump';file.write_bytes(b'nested');file.chmod(0o600)
        with v.Volume(self.root) as volume:
            plan=volume.plan();volume.apply(plan)
            added=self.root/'added';added.mkdir(mode=0o700);os.chown(added,10001,10001)
            output=added/'latest.dump';output.write_bytes(b'latest');output.chmod(0o600);os.chown(output,10001,10001)
            volume.rollback(plan)
        self.assertEqual(file.stat().st_uid,0)
        self.assertEqual(output.read_bytes(),b'latest')
        self.assertEqual(output.stat().st_uid,0)


if __name__=='__main__':unittest.main(verbosity=2)
