#!/usr/bin/env python3
"""Power-loss recovery and hostile filesystem fixtures; no real services/DB."""
import importlib.util
import contextlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import unittest
from urllib.parse import quote

spec = importlib.util.spec_from_file_location("web_update", Path(__file__).with_name("0113-update.py"))
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("Requires an isolated Linux root fixture")
        self.root = Path("/var/lib/pauk-web-updater-tests") / secrets.token_hex(10)
        self.root.mkdir(parents=True, mode=0o700)
        self.saved = {name: getattr(u, name) for name in (
            "PKG", "LIVE", "ENV", "STATE", "BOUNDARY", "PENDING", "BACKUPS", "BACKUP_CODE",
            "WEB_SERVICE_FILE", "WEB_DROPINS", "SOURCE_PROC_ROOT", "run", "ready")}
        u.PKG = self.root / "pkg"
        u.LIVE = u.PKG / "web/standalone"
        u.ENV = self.root / "etc"
        u.STATE = self.root / "releases/web.json"
        u.BOUNDARY = self.root / "boundary"
        u.PENDING = u.BOUNDARY / "pending.json"
        u.BACKUPS = self.root / "backups"
        u.BACKUP_CODE = self.root / "backup.py"
        u.WEB_SERVICE_FILE = self.root / "web.service"
        u.WEB_DROPINS = self.root / "web.service.d"
        u.SOURCE_PROC_ROOT = self.root / "proc"
        u.ENV.mkdir(mode=0o700)
        (u.ENV / "web.env").write_text("FIXTURE_SECRET=preserve-this-value\n")
        (u.ENV / "web.env").chmod(0o600)
        u.BACKUP_CODE.write_text("# preserved native backup interlock\n")
        self.old = self.web(u.LIVE, "0.12.103")
        self.revision = secrets.token_hex(8)
        self.stage, self.previous, self.failed, self.journal_path = u.paths(self.revision)
        self.new = self.web(self.stage, "0.12.113")
        self.restart_count = 0

        def run(*args, **_):
            self.assertEqual(args, ("systemctl", "restart", u.WEB_UNIT))
            self.restart_count += 1

        def ready(version, **_):
            self.assertEqual(u.version(u.LIVE), version)

        u.run, u.ready = run, ready
        self.journal = {"operation": u.OPERATION, "revision": self.revision, "phase": "prepared",
                        "old": {"web": "0.12.103", "runtime_sha256": self.old,
                                "config_sha256": u.configuration_hash()},
                        "new_sha256": self.new, "old_state": None}
        u.atomic_json(self.journal_path, self.journal)
        u.BOUNDARY.mkdir(mode=0o700)
        u.atomic_json(u.PENDING, {"operation": u.OPERATION, "revision": self.revision})

    def tearDown(self):
        if not hasattr(self, "root"):
            return
        for name, value in self.saved.items():
            setattr(u, name, value)
        self.assertTrue(self.root.parent == Path("/var/lib/pauk-web-updater-tests"))
        shutil.rmtree(self.root)

    def web(self, target, version):
        target.mkdir(mode=0o750, parents=True)
        (target / "package.json").write_text(json.dumps({"version": version}))
        (target / "server.js").write_text("fixture web " + version)
        for item in target.iterdir():
            item.chmod(0o640)
        return u.tree_hash(target)

    def assert_restored(self):
        self.assertEqual(u.tree_hash(u.LIVE), self.old)
        self.assertFalse(os.path.lexists(u.PENDING))
        self.assertEqual((u.ENV / "web.env").read_text(), "FIXTURE_SECRET=preserve-this-value\n")
        self.assertEqual(json.loads(u.read_file(self.journal_path))["phase"], "rolled_back")

    def test_power_loss_before_first_rename(self):
        u.recovery()
        self.assert_restored()
        self.assertEqual(self.restart_count, 1)

    def test_power_loss_between_renames(self):
        u.LIVE.rename(self.previous)
        u.recovery()
        self.assert_restored()

    def test_power_loss_after_switch(self):
        u.LIVE.rename(self.previous)
        self.stage.rename(u.LIVE)
        u.recovery()
        self.assert_restored()
        self.assertEqual(u.tree_hash(self.failed), self.new)

    def test_power_loss_after_success_record_restores_prior_record(self):
        prior = {"revision": "older", "runtime_sha256": self.old}
        self.journal["old_state"] = prior
        u.atomic_json(self.journal_path, self.journal)
        u.LIVE.rename(self.previous)
        self.stage.rename(u.LIVE)
        u.atomic_json(u.STATE, {"revision": self.revision, "runtime_sha256": self.new})
        u.recovery()
        self.assert_restored()
        self.assertEqual(json.loads(u.read_file(u.STATE)), prior)

    def test_modified_candidate_is_not_overwritten(self):
        u.LIVE.rename(self.previous)
        self.stage.rename(u.LIVE)
        (u.LIVE / "server.js").write_text("outside change")
        with self.assertRaisesRegex(RuntimeError, "inputs changed"):
            u.recovery()
        self.assertEqual((u.LIVE / "server.js").read_text(), "outside change")
        self.assertTrue(u.PENDING.exists())
        self.assertEqual(self.restart_count, 0)

    def test_modified_previous_is_not_restored(self):
        u.LIVE.rename(self.previous)
        (self.previous / "server.js").write_text("outside change")
        with self.assertRaisesRegex(RuntimeError, "inputs changed"):
            u.recovery()
        self.assertFalse(u.LIVE.exists())
        self.assertTrue(u.PENDING.exists())

    def test_foreign_marker_is_never_deleted(self):
        u.atomic_json(u.PENDING, {"operation": "other", "revision": self.revision})
        with self.assertRaisesRegex(RuntimeError, "another operation"):
            u.recovery()
        self.assertTrue(u.PENDING.exists())

    def test_stale_marker_still_blocks(self):
        os.utime(u.PENDING, (1, 1))
        with self.assertRaisesRegex(RuntimeError, "Unresolved"):
            u.no_pending()
        self.assertTrue(u.PENDING.exists())

    def test_marker_symlink_fifo_hardlink_rejected_without_following(self):
        u.PENDING.unlink()
        for kind in ("symlink", "fifo", "hardlink"):
            if kind == "symlink":
                u.PENDING.symlink_to(u.ENV / "web.env")
            elif kind == "fifo":
                os.mkfifo(u.PENDING, 0o600)
            else:
                os.link(u.ENV / "web.env", u.PENDING)
            with self.assertRaises((OSError, RuntimeError)):
                u.recovery()
            self.assertTrue(os.path.lexists(u.PENDING))
            u.PENDING.unlink()
        self.assertEqual(self.restart_count, 0)

    def test_runtime_cache_changes_do_not_hide_immutable_changes(self):
        cache = u.LIVE / ".next/cache"
        cache.mkdir(parents=True)
        (cache / "entry").write_text("runtime-only")
        cache.chmod(0o777)
        self.assertEqual(u.tree_hash(u.LIVE), self.old)
        (u.LIVE / "server.js").write_text("different code")
        self.assertNotEqual(u.tree_hash(u.LIVE), self.old)

    def test_configuration_change_retains_boundary_after_file_rollback(self):
        u.LIVE.rename(self.previous)
        self.stage.rename(u.LIVE)
        (u.ENV / "web.env").write_text("FIXTURE_SECRET=new-value\n")
        with self.assertRaisesRegex(RuntimeError, "Configuration changed"):
            u.recovery()
        self.assertEqual(u.tree_hash(u.LIVE), self.old)
        self.assertEqual((u.ENV / "web.env").read_text(), "FIXTURE_SECRET=new-value\n")
        self.assertTrue(u.PENDING.exists())

    def test_backup_commands_defer_without_overwriting_last_good_status(self):
        helper = Path(__file__).resolve().parents[1] / "distribution/0.12.113/support/platform-backup-boundary.py"
        spec = importlib.util.spec_from_file_location("fixture_backup", helper)
        backup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(backup)
        # The production fence checks fixed protected ancestors first. Map
        # those directory probes into this fixture instead of creating native
        # panel directories on the test runner's host.
        real_path = backup.Path
        fixed_ancestors = {name: self.root for name in ("/var", "/var/lib", "/var/lib/vpn-platform")}
        backup.Path = lambda name: fixed_ancestors.get(str(name), real_path(name))
        backup.PENDING_WEB_TRANSACTION = u.PENDING
        backup.LOCK = self.root / "native.lock"
        backup.ROOT = self.root / "native-backups"
        backup.STATUS = self.root / "status"
        def deny_external(*_args, **_kwargs):
            self.fail("A deferred backup fixture must never reach PostgreSQL or network reporting")
        backup.create = backup.verify = backup.report_node = deny_external
        backup.STATUS.mkdir()
        good = backup.STATUS / "control-plane-backup.json"
        good.write_text('{"status":"verified","id":"last-good"}')
        saved_argv = backup.sys.argv
        try:
            for command, code in (("create", 75), ("verify", 75), ("failed", 0)):
                backup.sys.argv = ["backup", "control-plane", command]
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(backup.main(), code)
                self.assertEqual(json.loads(output.getvalue())["reason"], "pending_web_write_boundary")
                self.assertEqual(json.loads(good.read_text()), {"status":"verified","id":"last-good"})
        finally:
            backup.sys.argv = saved_argv

    def database_fixture(self, host="127.0.0.1", password="fixture:pw@with space"):
        secret = "fixture:pw@with space"
        uri = f"postgres://fixture:{quote(password, safe='')}@{host}:5432/fixture"
        path = u.ENV / "control-plane.env"
        path.write_text('DATABASE_URL="' + uri + '"\n')
        path.chmod(0o600)
        native = {"Id": "fixture-container", "Image": "fixture-image", "State": {"Running": True, "StartedAt":"fixture-start"},
                  "Config": {"Env": ["POSTGRES_USER=fixture", "POSTGRES_DB=fixture", "POSTGRES_PASSWORD=" + secret]},
                  "HostConfig": {"NetworkMode":"bridge", "PortBindings": {"5432/tcp": [{"HostIp":"127.0.0.1","HostPort":"5432"}]}}}
        process = u.SOURCE_PROC_ROOT / "123"
        process.mkdir(parents=True,exist_ok=True)
        (process / "environ").write_bytes(("DATABASE_URL=" + uri + "\0").encode())

        def run(*args, **options):
            if args == ("docker", "inspect", "vpn-platform-postgres"):
                return json.dumps([native]).encode()
            if args in (("docker", "exec", "vpn-platform-postgres", "id", "-u", "postgres"),
                        ("docker", "exec", "vpn-platform-postgres", "id", "-g", "postgres")):
                return b"70\n"
            if args == ("systemctl", "show", "vpn-platform-control-plane.service", "-p", "MainPID", "--value"):
                return b"123\n"
            if args[:6] == ("docker", "exec", "-i", "vpn-platform-postgres", "sh", "-ec"):
                if 'pauk-source-proof' in args and options.get('input') != (secret + '\n').encode():
                    raise RuntimeError('Controller credential does not match the fixture database')
                return b'{"database":"fixture","oid":12345,"started":1000}'
            self.fail("Unexpected command; this fixture must not access SQL or a real Docker service")

        u.run = run
        return secret

    def test_backup_source_must_match_controller_including_encoded_credentials(self):
        secret = self.database_fixture()
        identity = u.source_database_identity()
        self.assertEqual(identity, {"container_id":"fixture-container","image_id":"fixture-image","database":"fixture"})
        self.assertNotIn(secret, json.dumps(identity))
        self.assertNotIn("DATABASE_URL", json.dumps(identity))

    def test_different_controller_database_is_rejected(self):
        for host, password in (("192.0.2.1", "fixture:pw@with space"), ("127.0.0.1", "wrong")):
            self.database_fixture(host, password)
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                u.source_database_identity()


if __name__ == "__main__":
    unittest.main(verbosity=2)
