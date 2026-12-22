#!/usr/bin/env python3
"""Verify the recovery contract for existing panel, seller and node layouts."""
import base64
import importlib.util
import os
from pathlib import Path
import pwd
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SUPPORT = Path(__file__).resolve().parents[1] / 'distribution/0.12.113/support'
TENANT = '00000000-0000-4000-8000-000000000001'
NATIVE = 'var/lib/vpn-platform/commerce-native/' + TENANT
PAIR = 'var/lib/vpn-platform/commerce-pairing/setup.json'


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('public_archive', SUPPORT/'platform-backup-isolated-public.py')
        self.backup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.backup)
        scratch = tempfile.TemporaryDirectory(dir='/var/lib/pauk-native-backup-tests')
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)/'machine'
        self.root.mkdir()
        self.backup.FILESYSTEM_ROOT = self.root
        self.packet = self.root.parent/'config.tgz'

    def file(self, name, data=b'configuration'):
        path = self.root/name
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o600)
        return path

    def link(self, name, target):
        path = self.root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(target)
        return path

    def verify(self, role='control-plane'):
        names = self.backup.write_configuration(self.packet, role)
        self.backup.verify_archive(self.packet, names)
        return names

    def companions(self):
        def module(name):
            spec = importlib.util.spec_from_file_location(name, SUPPORT/(name+'.py'))
            value = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(value)
            value.FILESYSTEM_ROOT = self.root
            return value

        def dump(name, target):
            target.write_bytes(b'fixture')
            return {}

        b = module('platform-backup-isolated-companions')
        c = module('backup_companions')
        b.companion_module = lambda: c
        b.ROOT = self.root.parent/'managed'
        b.STATUS = self.root.parent/'status'
        b.database_source = lambda: {}
        b.database_module = lambda: SimpleNamespace(database_dump=dump)
        b.verify_database = lambda *args: ({}, {})
        b.managed_companion_snapshot_fingerprint = lambda: ()
        b.archive_paths = lambda role: []
        return b, c

    def test_companion_round_trip_populated_and_cleared_notice(self):
        b, c = self.companions()
        account = pwd.getpwnam('nobody')
        self.assertNotEqual(account.pw_uid, 0)
        self.file(b.EXPORTER, b'export').chmod(0o644)
        self.file(b.REVISION, b'{}')
        self.file(b.WEB_NOTICE_UNIT)
        temp = b.NOTICE+'.pending'
        self.file(temp)
        folder = self.root/b.NOTICE_DIR
        folder.chmod(0o755)
        os.chown(folder, account.pw_uid, account.pw_gid)
        required = {b.NOTICE, b.NOTICE_DIR, b.EXPORTER, b.REVISION}
        for data in (b'base64:'+base64.b64encode('Сообщение 🔔'.encode()), b''):
            notice = self.file(b.NOTICE, data)
            notice.chmod(0o644)
            os.chown(notice, account.pw_uid, account.pw_gid)
            with patch.object(pwd, 'getpwnam', return_value=account):
                result = b.create('control-plane', 2)
            packet = b.ROOT/'control-plane'/result['id']/'configuration.tgz'
            self.assertEqual(result['status'], 'verified')
            self.assertCountEqual(result['required_companion_members'], required)
            with tarfile.open(packet) as archive:
                self.assertCountEqual(archive.getnames(), required)
                self.assertNotIn(temp, archive.getnames())
                for name in required:
                    info = archive.getmember(name)
                    original = (self.root/name).stat()
                    self.assertEqual((info.uid, info.gid, info.mode),
                                     (original.st_uid, original.st_gid, original.st_mode & 0o777))
                    if name != b.NOTICE_DIR:
                        self.assertEqual(archive.extractfile(name).read(), (self.root/name).read_bytes())
            with self.assertRaises(c.CompanionError):
                c.verify(packet, None, [*required, 'missing'])

    def test_companion_requires_installed_export_and_notice(self):
        b, _ = self.companions()
        with tarfile.open(self.packet, 'w:gz') as archive:
            self.assertEqual(b.add_panel_inputs(archive), [])
            self.file(b.EXPORT_HELPER)
            with self.assertRaises(b.BackupError):
                b.add_panel_inputs(archive)
            self.file(b.EXPORTER)
            self.file(b.WEB_NOTICE_UNIT)
            with self.assertRaises((b.BackupError, OSError, KeyError)):
                b.add_panel_inputs(archive)

    def test_companion_rejects_replaced_export_and_public_revision(self):
        b, _ = self.companions()
        self.link(b.EXPORTER, self.file('other'))
        with tarfile.open(self.packet, 'w:gz') as archive:
            with self.assertRaises(b.BackupError):
                b.add_panel_inputs(archive)
            (self.root/b.EXPORTER).unlink()
            self.file(b.REVISION).chmod(0o644)
            with self.assertRaises(b.BackupError):
                b.add_panel_inputs(archive)

    def test_operator_and_pairing_journals_without_exports_or_siblings(self):
        keep = [NATIVE+'/setup.json', NATIVE+'/operator.json', PAIR,
                'var/lib/vpn-platform/native-backup-revision.json']
        omit = [NATIVE+'/setup.json.pending', NATIVE+'/external-export.json',
                'var/lib/vpn-platform/commerce-native/foreign/setup.json',
                'var/lib/vpn-platform/commerce-pairing/setup-old.json']
        for name in keep + omit:
            self.file(name, os.urandom(40))
        self.assertTrue(set(keep).issubset(self.verify()))
        with tarfile.open(self.packet) as archive:
            for name in keep:
                self.assertEqual(archive.getnames().count(name), 1)
                self.assertEqual(archive.getmember(name).mode, 0o600)
                self.assertEqual(archive.extractfile(name).read(), (self.root/name).read_bytes())
            self.assertFalse(set(omit).intersection(archive.getnames()))

    def test_preserve_manual_pause_and_enabled_units(self):
        root = 'etc/systemd/system/'
        active, paused = 'pauk-ingress-delete.socket', 'pauk-remnawave-quota-reset.timer'
        for name in [active, paused]:
            self.file(root+name)
        link = root+'sockets.target.wants/'+active
        self.link(link, '../'+active)
        self.file(root+active+'.d/override.conf')
        self.file(root+'pauk-other.service')
        self.verify()
        with tarfile.open(self.packet) as archive:
            self.assertEqual(archive.getmember(link).linkname, '../'+active)
            self.assertIn(root+active+'.d/override.conf', archive.getnames())
            self.assertIn(root+paused, archive.getnames())
            self.assertNotIn(root+'timers.target.wants/'+paused, archive.getnames())
            self.assertNotIn(root+'pauk-other.service', archive.getnames())

    def test_missing_installed_helpers_prevent_verified_status(self):
        self.file('var/lib/vpn-platform/pauk-0.12.103.json')
        with self.assertRaises((self.backup.BackupError, OSError, KeyError)):
            self.verify()

    def test_unrelated_sites_and_boot_links_excluded(self):
        self.file('etc/nginx/sites-available/pauk-commerce')
        self.link('etc/nginx/sites-enabled/pauk-commerce','../sites-available/pauk-commerce')
        self.file('etc/nginx/sites-available/vpn-platform')
        self.link('etc/nginx/sites-enabled/vpn-platform','/etc/nginx/sites-available/vpn-platform')
        self.file('etc/systemd/system/pauk-backup-lab.service')
        self.assertEqual(set(self.verify()), {'etc/nginx/sites-available/vpn-platform',
                                              'etc/nginx/sites-enabled/vpn-platform'})

    def test_no_incomplete_or_duplicate_site(self):
        name = 'etc/nginx/sites-available/pauk-platform'
        original = self.file(name)
        for count in (0, 2):
            with tarfile.open(self.packet, 'w:gz') as archive:
                for _ in range(count):
                    archive.add(original, arcname=name)
            with self.assertRaises(self.backup.BackupError):
                self.backup.verify_archive(self.packet, [name])

    def test_old_manifest_with_empty_required_list_still_verifies(self):
        self.file('etc/vpn-platform/web.env')
        required = self.verify()
        self.assertIn('etc/vpn-platform', required)
        self.backup.verify_archive(self.packet)
        self.backup.verify_archive(self.packet, [])

    def test_node_archive_stays_independent_of_panel(self):
        self.file('var/lib/vpn-platform/agent/state.json')
        self.file('etc/nginx/sites-available/pauk-platform')
        self.file(PAIR)
        self.file('var/lib/vpn-platform/pauk-0.12.103.json')
        self.assertEqual(self.verify('node'), [])
        with tarfile.open(self.packet) as archive:
            self.assertIn('var/lib/vpn-platform/agent/state.json', archive.getnames())
            self.assertNotIn(PAIR, archive.getnames())
            self.assertNotIn('etc/nginx/sites-available/pauk-platform', archive.getnames())


if __name__ == '__main__':
    unittest.main(verbosity=2)
