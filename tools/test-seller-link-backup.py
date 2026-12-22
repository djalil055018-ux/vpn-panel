"""In-memory checks for seller link coverage in both local backup formats."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import importlib.util
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import tarfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock


SOURCE = Path(__file__).resolve().parents[1] / 'distribution/0.12.113/support/seller_link_backup.py'
SPEC = importlib.util.spec_from_file_location('fixture_seller_backup', SOURCE)
backup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backup)
ROLES = ('native', 'commerce')
RECEIPT = PurePosixPath('/etc/vpn-platform/observer-v2-receiver.json')


class Snapshot:
    def __init__(self, role, enabled=True, *, receiver=False):
        native = role == 'native'
        self.host = 'panel' if native else 'bot'
        self.size = 'size_bytes' if native else 'size'
        ident = '20261122T031534Z-' + ('a'*8 if native else 'b'*12)
        self.report = dict(state='verified', id=ident, tables=2,
                           created_at=datetime.now(timezone.utc).isoformat())
        self.collector = SimpleNamespace(LOCAL_ROOTS={self.host: Path('fixtures') / self.host},
                                         local_backup=Mock(return_value=self.report))
        self.folder = self.collector.LOCAL_ROOTS[self.host] / ident
        env = PurePosixPath('/etc/vpn-platform' if native else '/etc/pauk-commerce')
        site = PurePosixPath('/etc/nginx/sites-available') / ('pauk-platform' if native else 'pauk-commerce')
        self.private, self.state = env/'seller-links.conf', env/'seller-links.json'
        content = b'site with include' if enabled else b'original site'
        self.expected = {site: (content, 0o644), self.private: (b'include', 0o600) if enabled else None,
                         self.state: (b'{}', 0o600) if enabled else None}
        self.saved = site if native else env/'nginx-site.conf'
        if not native:
            self.expected[self.saved] = (content, 0o600)
        extras = (('commerce-bridge.env', 'observer-v2-install.json', 'observer-v2/nginx-relay.conf') if native
                  else ('nginx-proxy-headers.conf', 'panel-pairing.json', 'commerce.env'))
        self.live = {env/name: (name.encode(), 0o600) for name in extras}
        if native and receiver:
            self.live[RECEIPT] = (b'{"receiver_sha256":"' + b'a'*64 + b'"}\n', 0o600)
        self.entries = {k: v for k, v in self.expected.items() if v and (k != site or native)}
        self.entries.update(self.live)
        self.links = SimpleNamespace(role=role, env=env, site=site, actual=self.live.get, assert_files=Mock())
        self.rec = SimpleNamespace(parents=Mock(), read=Mock(), regular=Mock())
        self.io = SimpleNamespace(rec=self.rec, metadata=Mock(side_effect=lambda path, *, mode: self.live[path]))
        self.proof = dict(restored=True, source_snapshot_matched=True, network='none', host_mounts=0, tables=2)
        self.doc = dict(schema_version=2, table_reference_policy=2, status='verified', id=ident,
                        tables={'one': {}, 'two': {}}, postgres_restore=self.proof)
        self.pack()

    def pack(self, *, uid=0, duplicate=False):
        stream = BytesIO()
        with tarfile.open(fileobj=stream, mode='w:gz') as archive:
            members = list(self.entries.items()) + [(PurePosixPath('/etc/other.conf'), (b'extra', 0o600))]
            for path, (data, mode) in members + members[:int(duplicate)]:
                item = tarfile.TarInfo(path.relative_to('/').as_posix())
                item.size, item.mode, item.uid = len(data), mode, uid
                archive.addfile(item, BytesIO(data))
        self.archive = stream.getvalue()
        self.config = {self.size: len(self.archive), 'sha256': sha256(self.archive).hexdigest()}
        self.doc['files'] = {'configuration.tgz': self.config}

    def check(self, *, changed_manifest=False, changed_after=False):
        raw = json.dumps(self.doc).encode()
        self.report['manifest_sha256'] = sha256(raw).hexdigest()
        self.rec.read.side_effect = [raw + b' ' * changed_manifest, raw + b' ' * changed_after]
        self.rec.regular.return_value = BytesIO(self.archive)
        return backup.covered(self.io, self.collector, self.links, self.expected)


class Coverage(unittest.TestCase):
    def test_exact_configuration_before_enable_or_disable(self):
        for role in ROLES:
            for enabled in (False, True):
                with self.subTest(role=role, enabled=enabled):
                    snap = Snapshot(role, enabled)
                    result = snap.check()
                    self.assertEqual(result, dict(recovery_copy=snap.report['id'], local_tables=2,
                        manifest_sha256=snap.report['manifest_sha256'], covered_files=6 if enabled else 4,
                        independent_copy_verified=False))
                    snap.collector.local_backup.assert_called_once_with(snap.host)
                    snap.rec.parents.assert_called_once_with(snap.folder)
                    snap.rec.regular.assert_called_once_with(snap.folder/'configuration.tgz', 64 << 30)
                    snap.rec.read.assert_called_with(snap.folder/'manifest.json', 2 << 20)
                    checked = dict(snap.expected)
                    if role == 'native':
                        checked[RECEIPT] = None
                    snap.links.assert_files.assert_called_once_with(checked)
                    if role == 'commerce':
                        self.assertNotIn(snap.links.site, snap.entries)
                        for path in snap.live:
                            snap.io.metadata.assert_any_call(path, mode=0o600)

    def test_each_managed_member_must_match(self):
        for role in ROLES:
            snap = Snapshot(role, receiver=True)
            for path, (data, mode) in list(snap.entries.items()):
                for replace in (None, (b'!' * len(data), mode), (data, 0o640)):
                    with self.subTest(role=role, path=path, replace=replace):
                        if replace is None:
                            del snap.entries[path]
                        else:
                            snap.entries[path] = replace
                        snap.pack()
                        self.assertIsNone(snap.check())
                        snap.entries[path] = data, mode

    def test_native_receiver_receipt_is_optional_but_must_track_rebinding(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                snap = Snapshot('native', enabled, receiver=True)
                self.assertEqual(snap.check()['covered_files'], 7 if enabled else 5)
                self.assertNotIn(RECEIPT, snap.expected)
                checked = dict(snap.expected)
                checked[RECEIPT] = snap.live[RECEIPT]
                snap.links.assert_files.assert_called_once_with(checked)
                raw, mode = snap.live[RECEIPT]
                snap.live[RECEIPT] = (raw.replace(b'a'*64, b'b'*64), mode)
                self.assertIsNone(snap.check())
                del snap.live[RECEIPT]
                self.assertIsNone(snap.check())
                del snap.entries[RECEIPT]
                snap.pack()
                self.assertEqual(snap.check()['covered_files'], 6 if enabled else 4)

    def test_native_receiver_receipt_must_be_private_even_if_modes_match(self):
        snap = Snapshot('native', receiver=True)
        snap.entries[RECEIPT] = snap.live[RECEIPT] = (snap.live[RECEIPT][0], 0o640)
        snap.pack()
        with self.assertRaises(ValueError):
            snap.check()

    def test_stale_copy_cannot_cover_disabling_or_reenabling(self):
        for role in ROLES:
            active, off = Snapshot(role), Snapshot(role, False)
            active.archive, off.archive = off.archive, active.archive
            active.doc, off.doc = off.doc, active.doc
            self.assertIsNone(active.check())
            self.assertIsNone(off.check())
            for path in (off.state, off.private):
                off.entries[path] = active.expected[path]
                off.pack()
                self.assertIsNone(off.check())
                del off.entries[path]

    def test_commerce_needs_its_private_template_even_if_site_was_saved(self):
        snap = Snapshot('commerce')
        del snap.entries[snap.saved]
        snap.entries[snap.links.site] = snap.expected[snap.links.site]
        snap.pack()
        self.assertIsNone(snap.check())

    def test_native_copy_must_not_reintroduce_removed_observer_files(self):
        snap = Snapshot('native')
        for name in ('observer-v2-install.json', 'observer-v2/nginx-relay.conf'):
            del snap.live[snap.links.env/name]
        self.assertIsNone(snap.check())
        for name in ('observer-v2-install.json', 'observer-v2/nginx-relay.conf'):
            del snap.entries[snap.links.env/name]
        snap.pack()
        self.assertEqual(snap.check()['covered_files'], 4)

    def test_age_and_verification_gate_precede_disk_access(self):
        for role in ROLES:
            for age, state in ((37, 'verified'), (-1, 'verified'), (0, 'pending')):
                snap = Snapshot(role)
                stamp = (datetime.now(timezone.utc) - timedelta(hours=age)).isoformat()
                snap.report.update(state=state, created_at=stamp.replace('+00:00', 'Z'))
                self.assertIsNone(snap.check())
                snap.rec.read.assert_not_called()
                snap.rec.regular.assert_not_called()

    def test_unconfirmed_restore_or_wrong_policy(self):
        for role in ROLES:
            for field, value in (('restored', False), ('source_snapshot_matched', False), ('tables', 1),
                                 ('network', 'bridge'), ('host_mounts', 1), ('schema_version', 1),
                                 ('table_reference_policy', 1), ('status', 'created'), ('id', 'other')):
                with self.subTest(role=role, field=field), self.assertRaises(ValueError):
                    snap = Snapshot(role)
                    (snap.proof if field in snap.proof else snap.doc)[field] = value
                    snap.check()

    def test_archive_identity_and_live_recheck(self):
        for role in ROLES:
            for case in ('uid', 'duplicate', 'size', 'digest', 'manifest', 'reread', 'live'):
                with self.subTest(role=role, case=case), self.assertRaises(ValueError):
                    snap = Snapshot(role)
                    if case == 'uid':
                        snap.pack(uid=123)
                    elif case == 'duplicate':
                        snap.pack(duplicate=True)
                    elif case == 'size':
                        snap.config[snap.size] += 1
                    elif case == 'digest':
                        snap.config['sha256'] = '0' * 64
                    elif case == 'live':
                        snap.links.assert_files.side_effect = ValueError('site changed')
                    snap.check(changed_manifest=case == 'manifest', changed_after=case == 'reread')


if __name__ == '__main__':
    unittest.main()
