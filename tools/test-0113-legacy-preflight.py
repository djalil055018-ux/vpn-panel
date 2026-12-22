#!/usr/bin/env python3
"""Check upgrade eligibility on a disposable Linux filesystem with synthetic data."""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

LINUX = os.name == 'posix' and Path('/proc/self/fd').is_dir()


@unittest.skipUnless(LINUX and getattr(os, 'geteuid', lambda: -1)() == 0,
                     'requires disposable Linux root fixture')
class PublicLayout(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('updater_fixture', Path(__file__).with_name('0113-update.py'))
        m = self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        tmp = tempfile.TemporaryDirectory(dir='/var/lib', prefix='pauk-public-check-')
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        m.PKG = base/'pkg'
        m.LIVE = m.PKG/'web/standalone'
        m.LIVE.mkdir(parents=True)
        self.parent = m.LIVE.parent
        self.parent.chmod(0o755)
        self.account = SimpleNamespace(pw_uid=22002, pw_gid=22002)
        os.chown(self.parent, self.account.pw_uid, self.account.pw_gid)
        m.pwd = SimpleNamespace(getpwnam=lambda _: self.account)
        m.PUBLIC_RECEIPT = base/'pauk-0.12.103.json'
        m.PUBLIC_RECEIPT.write_text('{"web":"0.12.103","control_plane":"0.1.178"}')
        m.LIFECYCLE = base/'lifecycle-state.json'
        m.LIFECYCLE.write_text('{}')
        m.BOUNDARY = base/'boundary'
        m.PENDING = m.BOUNDARY/'pending.json'
        m.BACKUP_CODE = base/'backup.py'
        m.BACKUP_CODE.write_text('# synthetic backup')
        m.APPROVED_BACKUP_HASHES = {m.sha(m.BACKUP_CODE)}
        m.STATE = base/'releases/web-0.12.113.json'
        m.STATE.parent.mkdir()
        self.owner_record = m.STATE.parent/'web-directory-hardening.json'
        m.ENV = base/'etc'
        m.ENV.mkdir()
        m.WEB_SERVICE_FILE = base/'web.service'
        m.WEB_DROPINS = base/'web.service.d'
        binary = m.PKG/'bin/control-plane'
        binary.parent.mkdir()
        binary.write_bytes(b'controller fixture')
        m.CONTROLLER_SHA = m.sha(binary)
        self.package = m.LIVE/'package.json'
        self.package.write_text('{"version":"0.12.103"}')
        (m.LIVE/'main.js').write_bytes(b'fixture')
        cache = m.LIVE/'.next/cache'
        cache.mkdir(parents=True)
        os.chown(cache, self.account.pw_uid, self.account.pw_gid)
        self.cwd = Path.cwd()
        m.lock = lambda _: contextlib.nullcontext()
        m.source_database_identity = lambda: {'database':'test'}
        m.run = self.service
        m.response = self.response
        self.database = Mock()
        self.database.stock_database.return_value = 'test'
        self.pg = m.load_module("backup_fixture", m.DIST / "support/native_postgres_backup.py")
        self.tables = json.dumps(sorted(self.pg.REQUIRED_TABLES) + ['public.optional']).encode()
        def catalogue(db, sql):
            if 'pg_extension' in sql:
                return b''
            if 'pg_largeobject_metadata' in sql:
                return b'0'
            self.assertIn('FROM pg_catalog.pg_tables', sql)
            self.assertIn("schemaname = 'public'", sql)
            self.assertIn("format('%I.%I', schemaname, tablename)", sql)
            return self.tables
        self.database.psql.side_effect = catalogue
        m.load_module = Mock(side_effect=lambda name, path: {
            'native_database': self.database, 'native_backup': self.pg,
        }[name])
        m.release_manifest = Mock(return_value='test')
        self.original_update = m.update
        m.update = Mock()
        m.ensure_backup_boundary = Mock()
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def service(self, *args, **kwargs):
        self.assertEqual(self.cwd, Path.cwd())
        self.assertIn(args[:2], [('systemctl','is-active'),('nginx','-t')])

    def response(self, port, path):
        self.assertEqual(self.cwd, Path.cwd())
        self.assertIn((port, path), ((3000, '/login'), (8080, '/healthz')))
        return 200, {}, b'{"version":"0.1.178"}'

    def snapshot(self):
        s = self.parent.stat()
        return (s.st_ino, s.st_uid, s.st_gid, s.st_mode, s.st_ctime_ns,
                self.m.PUBLIC_RECEIPT.read_bytes(), self.package.read_bytes(),
                tuple(self.m.STATE.parent.iterdir()))

    def test_preflight_then_normalize(self):
        before = self.snapshot()
        a = self.m.check(preflight=True)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(self.m.check(preflight=True), a)
        self.assertEqual(before, self.snapshot())
        self.m.secure_public_web_parent()
        self.assertEqual(self.parent.stat().st_uid, 0)
        self.assertEqual(self.parent.stat().st_gid, self.account.pw_gid)
        self.assertEqual(self.m.check(), a)
        receipt = self.owner_record.read_bytes()
        self.assertEqual(json.loads(receipt)['previous_uid'], self.account.pw_uid)
        self.m.secure_public_web_parent()
        self.assertEqual(self.owner_record.read_bytes(), receipt)
        self.assertEqual(self.m.check(preflight=True), a)

    def run_cli(self, *args):
        mask = os.umask(0o077)
        try:
            with patch.object(sys, 'argv', ['0113-update.py', *args]):
                self.m.main()
        finally:
            os.umask(mask)

    def test_check_and_apply_run_same_catalogue_reads(self):
        before = self.snapshot()
        self.run_cli('--check')
        self.assertEqual(self.snapshot(), before)
        reads = list(self.database.psql.call_args_list)
        self.assertEqual(len(reads), 3)
        self.assertIn('FROM pg_extension', reads[0].args[1])
        self.assertIn('FROM pg_largeobject_metadata', reads[1].args[1])
        self.assertIn('FROM pg_catalog.pg_tables', reads[2].args[1])
        self.assertTrue(all(c.args[0]=='test' and c.args[1].startswith('SELECT ') for c in reads))
        self.m.update.assert_not_called()
        self.m.ensure_backup_boundary.assert_not_called()
        self.database.psql.reset_mock()
        self.run_cli()
        self.assertEqual(reads, self.database.psql.call_args_list)
        self.assertEqual(self.parent.stat().st_uid, 0)
        self.m.update.assert_called_once()
        self.m.ensure_backup_boundary.assert_called_once()

    def test_rejected_catalogue_never_changes_owner(self):
        for result in ((b'extra', b'0'), (b'', b'1')):
            for flags in ([], ['--check']):
                with self.subTest(result=result, flags=flags):
                    self.database.psql.side_effect = result
                    before = self.snapshot()
                    with self.assertRaises(RuntimeError):
                        self.run_cli(*flags)
                    self.assertEqual(before, self.snapshot())
        self.m.ensure_backup_boundary.assert_not_called()
        self.m.update.assert_not_called()

    def test_missing_tables_rejected_before_change(self):
        self.assertIn('public.vpn_clients', self.pg.REQUIRED_TABLES)
        for missing in sorted(self.pg.REQUIRED_TABLES):
            remaining = sorted(self.pg.REQUIRED_TABLES - {missing})
            remaining.extend(['other.' + missing.split('.')[1], 'public."' + missing + '"'])
            for flags in ([], ['--check']):
                with self.subTest(missing=missing, flags=flags):
                    self.database.psql.side_effect = (b'', b'0', json.dumps(remaining).encode())
                    before = self.snapshot()
                    with self.assertRaisesRegex(RuntimeError,'Required controller tables') as error:
                        self.run_cli(*flags)
                    self.assertIn(missing, str(error.exception))
                    self.assertEqual(before, self.snapshot())
        self.m.ensure_backup_boundary.assert_not_called()
        self.m.update.assert_not_called()

    def test_incomplete_table_catalogue(self):
        for data in (b'', b'null', b'{}', b'[1]', b'[]', b'bad-json', b'\xff'):
            with self.subTest(data=data):
                self.database.psql.side_effect = (b'', b'0', data)
                before = self.snapshot()
                with self.assertRaises(RuntimeError):
                    self.run_cli()
                self.assertEqual(before, self.snapshot())
        self.m.ensure_backup_boundary.assert_not_called()
        self.m.update.assert_not_called()

    def test_database_must_still_match(self):
        before = self.snapshot()
        self.database.stock_database.return_value = 'changed'
        with self.assertRaisesRegex(RuntimeError,'database changed'):
            self.run_cli()
        self.assertEqual(before, self.snapshot())
        self.database.psql.assert_not_called()
        self.m.update.assert_not_called()

    def test_failed_catalogue_command(self):
        before = self.snapshot()
        self.database.psql.side_effect = subprocess.CalledProcessError(1, ['psql'])
        with self.assertRaisesRegex(RuntimeError,'snapshot requirements'):
            self.run_cli()
        self.assertEqual(self.snapshot(), before)
        self.m.update.assert_not_called()

    def test_missing_database_tool(self):
        before = self.snapshot()
        with patch.object(self.m, 'ROOT', self.m.PKG), self.assertRaisesRegex(RuntimeError,'0103-database'):
            self.run_cli()
        self.assertEqual(before, self.snapshot())
        self.m.load_module.assert_not_called()
        self.m.update.assert_not_called()

    def test_unknown_backup_helper(self):
        self.m.BACKUP_CODE.write_text('# different')
        before = self.snapshot()
        with patch.object(self.m, 'isolated_backup_ready', return_value=False), self.assertRaisesRegex(RuntimeError,'Unknown native backup'):
            self.run_cli()
        self.assertEqual(self.snapshot(), before)
        self.m.update.assert_not_called()

    def test_unavailable_source_stops_before_change(self):
        before = self.snapshot()
        self.m.release_manifest.side_effect = RuntimeError('wrong release')
        with self.assertRaisesRegex(RuntimeError,'wrong release'):
            self.run_cli()
        self.assertEqual(self.snapshot(), before)
        self.m.update.assert_not_called()

    def test_recheck_after_build(self):
        self.check_after_build((b'', b'1'), 'Large-object')

    def test_recheck_tables_after_build(self):
        self.check_after_build((b'', b'0', b'[]'), 'Required controller tables')

    def check_after_build(self, after, error):
        # Redirect all staging paths into this test's private directory.
        m = self.m
        m.BACKUPS = m.PKG/'backups'
        m.update = self.original_update
        m.build = Mock(return_value=m.PKG/'candidate')
        m.prepare_web = Mock(return_value='staged')
        self.database.psql.side_effect = (b'', b'0', self.tables, *after)
        def path(value):
            if value == '/opt':
                return m.PKG
            return Path(value)
        with patch.object(m, 'Path', path), self.assertRaisesRegex(RuntimeError, error):
            self.run_cli()
        self.assertEqual(self.database.psql.call_count, 3 + len(after))
        m.build.assert_called_once()
        self.assertFalse(m.BACKUPS.exists())
        self.assertFalse(m.PENDING.exists())
        self.assertEqual(self.package.read_text(), '{"version":"0.12.103"}')

    def test_normal_path_requires_normalization(self):
        with self.assertRaises(RuntimeError):
            self.m.check()
        self.assertFalse(self.owner_record.exists())

    def test_existing_root_layout(self):
        os.chown(self.parent, 0, self.account.pw_gid)
        self.m.PUBLIC_RECEIPT.unlink()
        self.assertEqual(self.m.check(preflight=True), self.m.check())
        self.assertFalse(self.owner_record.exists())

    def test_version_disagreement(self):
        self.package.write_text('{"version":"0.12.113"}')
        before = self.snapshot()
        with self.assertRaises(RuntimeError):
            self.m.check(preflight=True)
        with self.assertRaises(RuntimeError):
            self.m.secure_public_web_parent()
        self.assertEqual(before, self.snapshot())

    def test_receipt_must_match(self):
        for data in ('[]','{"web":"0.12.103"}','{"web":"0.12.112","control_plane":"0.1.178"}'):
            self.m.PUBLIC_RECEIPT.write_text(data)
            before = self.snapshot()
            with self.subTest(data=data), self.assertRaises(RuntimeError):
                self.m.check(preflight=True)
            self.assertEqual(self.snapshot(), before)

    def test_owner_and_mode_must_match(self):
        for uid, gid, mode in ((22003,22002,0o755),(22002,22003,0o755),(22002,22002,0o750)):
            os.chown(self.parent, uid, gid)
            self.parent.chmod(mode)
            before = self.snapshot()
            with self.subTest(uid=uid, gid=gid, mode=mode), self.assertRaises(RuntimeError):
                self.m.check(preflight=True)
            self.assertEqual(self.snapshot(), before)

    def test_package_failure_restores_cwd_and_closes_descriptors(self):
        self.package.write_bytes(b'broken json')
        before = self.snapshot()
        open_files = len(os.listdir('/proc/self/fd'))
        for _ in range(3):
            with self.assertRaises(ValueError):
                self.m.check(preflight=True)
            self.assertEqual(Path.cwd(), self.cwd)
            self.assertEqual(len(os.listdir('/proc/self/fd')), open_files)
        self.assertEqual(self.snapshot(), before)

    def test_standalone_must_belong_to_root(self):
        os.chown(self.m.LIVE, self.account.pw_uid, self.account.pw_gid)
        before = self.snapshot()
        with self.assertRaises(RuntimeError):
            self.m.check(preflight=True)
        self.assertEqual(self.snapshot(), before)

    def test_pending_marker(self):
        self.m.BOUNDARY.mkdir(mode=0o700)
        self.m.PENDING.write_text('{}')
        with self.assertRaisesRegex(RuntimeError,'Unresolved web transaction'):
            self.m.check(preflight=True)
        self.assertTrue(self.m.PENDING.exists())

    def test_change_during_check(self):
        def changed():
            self.parent.chmod(0o750)
            return {'database':'test'}
        with patch.object(self.m, 'source_database_identity', changed), self.assertRaises(RuntimeError):
            self.m.check(preflight=True)
        self.assertFalse(self.owner_record.exists())
        self.assertEqual(Path.cwd(), self.cwd)


if __name__ == '__main__':
    unittest.main()
