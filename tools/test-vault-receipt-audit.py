#!/usr/bin/env python3
"""Offline receipt/retention regressions for both 0.12.113 vault receivers.

Run with -I -B. All files and users are synthetic. Signature checking uses
an exact predetermined header, not a key or a subprocess. Linux root runs
the installed file ownership and publication helpers. The portable harness
substitutes just the POSIX permissions and flags unavailable on Windows.
"""
from __future__ import annotations

import base64
import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

HOME = Path(__file__).resolve().parent
REPO = HOME.parent
SENTINEL = 'synthetic-private-value-do-not-emit'
NATIVE = {
    'tenants': 'public.tenants', 'nodes': 'public.nodes', 'clients': 'public.vpn_clients',
    'services': 'public.vpn_services', 'plans': 'public.vpn_access_plans',
    'certificates': 'public.node_certificates', 'desired_states': 'public.desired_states',
}


def wire(value):
    return json.dumps(value, sort_keys=True).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, raw, mode=0o600):
    path.write_bytes(raw)
    path.chmod(mode)


def role_modules(role):
    directory = REPO / 'distribution' / '0.12.113' / 'backup' / ('vault-' + role)
    stubs = {name: types.ModuleType(name) for name in ('fcntl', 'resource', 'grp', 'pwd')} if os.name == 'nt' else {}
    def load(name):
        spec = importlib.util.spec_from_file_location('fixture_' + role + '_' + name, directory / (name + '.py'))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    # The two roles use different wire formats under the same module names.
    with patch.dict(sys.modules, stubs), patch.object(sys, 'path', sys.path.copy()):
        for name in ('common', 'native', 'native_companions', 'pg_check', 'vault_health',
                     'postgres_reference', 'vault_transport', 'observer_recovery'):
            sys.modules.pop(name, None)
        seal, receive = load('seal'), load('receive')
        if seal.NAMESPACE != 'pauk-' + role + '-vault-v1' or seal.ID_RE is not receive.ID_RE:
            raise RuntimeError('Unexpected receiver module')
        return seal, receive


def snapshot(directory):
    return {p.name: (digest(p.read_bytes()), p.stat().st_mode) for p in directory.iterdir()}


class Cases:
    @classmethod
    def setUpClass(cls):
        cls.seal, cls.receive = role_modules(cls.role)

    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory(
            prefix='pauk-audit-', dir='/var/lib' if os.name == 'posix' and os.geteuid() == 0 else None))).resolve()
        self.cfg = {'upload_user': 'synthetic-uploader', 'check_user': 'synthetic-checker'}
        for name in ('sealed', 'status', 'runtime'):
            path = self.root / name
            path.mkdir(mode=0o700)
            self.cfg[name] = str(path)
        self.headers = {}
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        stack.enter_context(patch.object(subprocess, 'Popen', side_effect=AssertionError('No subprocess in fixture')))
        stack.enter_context(patch.object(self.seal.pwd, 'getpwnam', create=True,
                                         return_value=types.SimpleNamespace(pw_gid=0, pw_uid=10001)))
        def check_signature(config, header):
            if config != self.cfg or self.headers.get(header['id']) != header:
                raise ValueError('Synthetic signature mismatch')
        stack.enter_context(patch.object(self.seal, 'verify_header', side_effect=check_signature))
        if os.name == 'nt' or os.geteuid() != 0:
            self.portable_io(stack)
        self.target = self.issue(0, age=2)
        self.other = self.issue(1, age=1)
        self.other_before = self.read_pair(self.other)

    def portable_io(self, stack):
        if os.name == 'nt':
            for key in ('O_CLOEXEC', 'O_NOFOLLOW', 'O_NONBLOCK'):
                stack.enter_context(patch.object(os, key, getattr(os, key, 0), create=True))
            stack.enter_context(patch.object(os, 'fchmod', create=True))
            stack.enter_context(patch.object(self.seal, 'dir_sync'))
        stack.enter_context(patch.object(os, 'fchown', create=True))
        stack.enter_context(patch.object(self.receive, 'root_metadata',
                                         side_effect=lambda p: self.receive.decode_json(p.read_bytes())))
        if os.name != 'nt':
            # Real file descriptors still enforce length, regular files and nlink.
            original = self.seal.small.__globals__['open_file']
            def owner(path, uid, **kw):
                return original(path, os.geteuid() if uid == 0 else uid, **kw)
            stack.enter_context(patch.dict(self.seal.small.__globals__, open_file=owner))
            stack.enter_context(patch.object(self.seal, 'open_file', owner))
        # Map only synthetic paths to private, root-owned entries.
        original_stat = type(self.root).stat
        root = self.root
        def private_stat(path, *args, **kw):
            info = original_stat(path, *args, **kw)
            if path.is_relative_to(root):
                fields = list(info)
                fields[stat.ST_UID] = 0
                fields[stat.ST_MODE] &= ~0o022
                return os.stat_result(fields)
            return info
        stack.enter_context(patch.object(type(self.root), 'stat', private_stat))

    def status_path(self, identifier):
        return self.root / 'status' / (identifier + '.json')

    def saved(self, identifier):
        return self.root / 'sealed' / identifier

    def read_pair(self, identifier):
        return self.status_path(identifier).read_bytes(), snapshot(self.saved(identifier))

    def status(self, identifier):
        try:
            value = self.receive.status(self.cfg, identifier)
        except (ValueError, KeyError, OSError):
            self.fail('Audited receipt is unreadable by the receiver')
        self.assertEqual(value['id'], identifier)
        self.assertNotIn(SENTINEL.encode(), wire(value))
        return value

    def issue(self, index, age):
        panel = self.role == 'panel'
        stamp = self.now - timedelta(days=age)
        identifier = stamp.strftime('%Y%m%dT%H%M%SZ-') + format(index, '08x' if panel else '012x')
        directory = self.saved(identifier)
        directory.mkdir(mode=0o700)
        payload = (identifier.encode() + b':fixture') * 48
        tables = {name: {'count': 1, 'rows_md5': digest(name.encode())[:32]}
                  for name in (NATIVE.values() if panel else ('public.telegram_users', 'public.vpn_accounts', 'public.orders'))}
        image_hash = digest(b'pg-fixture')
        image = {'image': 'sha256:' + image_hash, 'file': 'images/' + image_hash + '/image.tar',
                 'size': 2048, 'sha256': digest(b'image bytes')}
        base = dict(restored=True, tables=len(tables), source_snapshot_matched=True, network='none',
                    host_mounts=0, postgres_image=image['image'], table_reference_policy=2)
        report = dict(base, encryption_authenticated=True, source_signature_verified=True)
        manifest = dict(schema_version=2, table_reference_policy=2, id=identifier, status='verified',
                        created_at=stamp.isoformat(), tables=tables, files={
                            key: {'size_bytes' if panel else 'size': 100, 'sha256': digest(key.encode())}
                            for key in ('configuration.tgz', 'database.dump')})
        if panel:
            counts = {key: 1 for key in NATIVE}
            manifest.update(role='control-plane', restored_counts=counts)
            report.update(native_schema_version=2, native_counts=counts, activity_counts=None, archive_files_verified=3)
        else:
            manifest.update(postgres_restore=base, images=[image], configuration_members={})
            report.update(payloads_verified=3)
        record = dict(id=identifier, size=len(payload), sha256=digest(payload), manifest_sha256=digest(wire(manifest)))
        if panel:
            ref = dict(schema_version=2, table_reference_policy=2, id=identifier, role='control-plane',
                       native_manifest_sha256=record['manifest_sha256'], tables=tables, restored_counts=counts,
                       postgres_image=image['image'], images=[image], postgres_uid=70, postgres_gid=70,
                       activity_counts=None)
            record['reference_sha256'] = digest(wire(ref))
            write(directory / 'reference.json', wire(ref))
        sig = b'-----BEGIN SSH SIGNATURE-----\nZml4dHVyZQ==\n-----END SSH SIGNATURE-----\n'
        header = dict(record, version=1, signature_b64=base64.b64encode(sig).decode())
        self.headers[identifier] = self.seal.header_check(header)
        record.update(status='verified', verified_at=stamp.isoformat(), tables=len(tables),
                      encrypted=True, signature_verified=True, source_snapshot_matched=True)
        write(directory / 'header.json', wire(header))
        write(directory / 'payload.gpg', payload)
        write(directory / 'manifest.json', wire(manifest))
        write(directory / 'restore-verification.json', wire(report))
        write(directory / 'verification.json', wire(record))
        write(self.status_path(identifier), wire(record), 0o640)
        return identifier

    def audit(self):
        value = self.seal.audit(self.cfg)
        self.assertNotIn(SENTINEL.encode(), wire(value))
        self.assertEqual(self.read_pair(self.other), self.other_before)
        return value

    def reject(self):
        self.audit()
        self.assertNotEqual(self.status(self.target)['status'], 'verified')
        self.audit()
        self.assertNotEqual(self.status(self.target)['status'], 'verified')

    def test_existing_receipts(self):
        before = self.read_pair(self.target)
        report = self.audit()
        self.assertEqual((report['checked'], report['damaged']), (2, 0))
        self.assertEqual(self.read_pair(self.target), before)
        self.assertEqual(self.status(self.target), json.loads(before[0]))

    def detach(self):
        saved = self.saved(self.target)
        outside = self.root / 'offline-fixture'
        self.assertEqual(saved.resolve().parent, self.root / 'sealed')
        self.assertEqual(outside.resolve().parent, self.root)
        saved.rename(outside)
        return outside

    def test_archive_directory_missing(self):
        self.detach()
        self.reject()
        self.assertFalse(self.saved(self.target).exists())

    def test_directory_link_preserves_target(self):
        outside = self.detach()
        before = snapshot(outside)
        path = self.saved(self.target)
        try:
            path.symlink_to(outside, target_is_directory=True)
        except OSError as error:
            if os.name != 'nt' or getattr(error, 'winerror', None) != 1314:
                raise
            # Ordinary Windows users cannot create links. Model the link's
            # lstat type in a real directory with a complete matching record.
            outside.rename(path)
            outside = path
            original = type(path).lstat
            def synthetic_link(p):
                result = original(p)
                if p != path:
                    return result
                fields = list(result)
                fields[stat.ST_MODE] = stat.S_IFLNK | 0o777
                return os.stat_result(fields)
            with patch.object(type(path), 'lstat', synthetic_link):
                self.reject()
        else:
            self.reject()
        self.assertEqual(snapshot(outside), before)

    def test_lost_header(self):
        (self.saved(self.target) / 'header.json').unlink()
        self.reject()

    def test_header_digest_drift(self):
        path = self.saved(self.target) / 'header.json'
        write(path, wire(dict(json.loads(path.read_bytes()), sha256=digest(b'other payload'))))
        self.reject()

    def test_header_signature_drift(self):
        path = self.saved(self.target) / 'header.json'
        signature = b'-----BEGIN SSH SIGNATURE-----\nZGlmZmVyZW50\n-----END SSH SIGNATURE-----\n'
        header = dict(json.loads(path.read_bytes()), signature_b64=base64.b64encode(signature).decode())
        self.seal.header_check(header)
        write(path, wire(header))
        self.reject()

    def test_lost_restore_report(self):
        (self.saved(self.target) / 'restore-verification.json').unlink()
        self.reject()

    def test_failed_restore_report(self):
        path = self.saved(self.target) / 'restore-verification.json'
        write(path, wire(dict(json.loads(path.read_bytes()), restored=False)))
        self.reject()

    def test_restore_table_disagreement(self):
        path = self.saved(self.target) / 'restore-verification.json'
        write(path, wire(dict(json.loads(path.read_bytes()), tables=99)))
        self.reject()

    def test_unparseable_restore_report(self):
        write(self.saved(self.target) / 'restore-verification.json', ('{' + SENTINEL).encode())
        self.reject()

    def test_changed_payload(self):
        path = self.saved(self.target) / 'payload.gpg'
        write(path, b'x' * path.stat().st_size)
        self.reject()

    def test_malformed_private_verification(self):
        write(self.saved(self.target) / 'verification.json', ('{' + SENTINEL).encode())
        self.reject()

    def test_wrong_private_id_cannot_publish_over_another_receipt(self):
        path = self.saved(self.target) / 'verification.json'
        write(path, wire(dict(json.loads(path.read_bytes()), id=self.other)))
        self.reject()

    def test_mismatched_public_receipt(self):
        path = self.status_path(self.target)
        before = json.loads(path.read_bytes())
        write(path, wire(dict(before, manifest_sha256=digest(b'wrong'), tables=500)), 0o640)
        self.audit()
        result = self.status(self.target)
        if result['status'] == 'verified':
            self.assertEqual(result, before)

    def test_missing_public_receipt(self):
        self.status_path(self.target).unlink()
        before = snapshot(self.saved(self.target))
        self.audit()
        self.assertEqual(snapshot(self.saved(self.target)), before)
        result = self.status(self.target)
        if result['status'] == 'verified':
            self.assertEqual(result, json.loads((self.saved(self.target) / 'verification.json').read_bytes()))

    def test_malformed_public_receipt(self):
        path = self.status_path(self.target)
        before = json.loads(path.read_bytes())
        write(path, ('{' + SENTINEL).encode(), 0o640)
        self.audit()
        result = self.status(self.target)
        if result['status'] == 'verified':
            self.assertEqual(result, before)

    def incoming_fd(self, stack, job):
        """Use actual directory descriptors on Linux, only emulate dir_fd on Windows."""
        seal = self.seal
        if os.name == 'posix':
            seal.pwd.getpwnam.return_value = types.SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid())
            parent = os.open(job.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, parent)
            return parent
        parent, directory = object(), object()
        private_os = types.SimpleNamespace(**vars(os))
        private_os.O_DIRECTORY = 0
        def enter(name, flags, *args, **kwargs):
            if kwargs.get('dir_fd') is not parent:
                return os.open(name, flags, *args, **kwargs)
            self.assertEqual(name, job.name)
            return directory
        private_os.open = enter
        owner = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=10001, st_ino=789)
        private_os.fstat = lambda fd: owner if fd is directory else os.fstat(fd)
        private_os.close = lambda fd: None if fd is directory else os.close(fd)
        private_os.rename = lambda *a, **k: os.rename(*a, **k)
        private_os.replace = lambda *a, **k: os.replace(*a, **k)
        stack.enter_context(patch.object(seal, 'os', private_os))
        def redirected(fn):
            def read(name, uid, *args, **kwargs):
                if kwargs.get('dir_fd') is directory:
                    self.assertIn(name, ('header.json', 'payload.gpg'))
                    self.assertEqual(uid, 10001)
                    del kwargs['dir_fd']
                    return fn(job / name, 0, *args, **kwargs)
                return fn(name, uid, *args, **kwargs)
            return read
        for attribute in ('small', 'open_file'):
            stack.enter_context(patch.object(seal, attribute, redirected(getattr(seal, attribute))))
        stack.enter_context(patch.object(seal, 'remove_incoming'))
        return parent

    def replacement(self, fault=None):
        final = self.saved(self.target)
        work = self.root / 'work'
        work.mkdir(mode=0o700)
        job = self.root / 'incoming' / (self.target + '.ready')
        job.mkdir(mode=0o700, parents=True)
        self.cfg.update(work=str(work), incoming=str(job.parent), min_free_bytes=0,
                        max_sealed_bytes=1 if fault == 'capacity' else 1 << 20, max_daily_bytes=1 << 20)
        source = {p.name: p.read_bytes() for p in final.iterdir()}
        for name in ('header.json', 'payload.gpg'):
            write(job / name, source[name])
        write(final / 'payload.gpg', b'DAMAGED')
        original = snapshot(final)
        self.audit()
        self.assertNotEqual(self.status(self.target)['status'], 'verified')
        trace = []
        def check(config, header, staging):
            self.assertEqual(header, self.headers[self.target])
            self.assertEqual((staging / 'payload.gpg').read_bytes(), source['payload.gpg'])
            trace.append('intact' if final.is_dir() and snapshot(final) == original else 'displaced')
            if fault == 'restore':
                raise ValueError(SENTINEL)
            for name in ('manifest.json', 'reference.json'):
                if name in source:
                    write(staging / name, source[name])
            return json.loads(source['manifest.json']), json.loads(source['restore-verification.json'])
        def refuse_publish(fn):
            def rename(src, dst, *args, **kwargs):
                if Path(src).parent == work and Path(dst) == final:
                    trace.append('publish')
                    raise OSError('synthetic final rename failure')
                return fn(src, dst, *args, **kwargs)
            return rename
        with contextlib.ExitStack() as stack:
            parent = self.incoming_fd(stack, job)
            stack.enter_context(patch.object(self.seal, 'decrypt_and_check', side_effect=check))
            if fault == 'rename':
                for name in ('rename', 'replace'):
                    stack.enter_context(patch.object(os, name, refuse_publish(getattr(os, name))))
            self.seal.verify_header.reset_mock()
            if fault is None:
                result = self.seal.seal_one(self.cfg, parent, job.name)
            else:
                with self.assertRaises((ValueError, RuntimeError, OSError)):
                    self.seal.seal_one(self.cfg, parent, job.name)
            self.seal.verify_header.assert_any_call(self.cfg, self.headers[self.target])
        self.assertEqual(self.read_pair(self.other), self.other_before)
        self.assertEqual(list(work.iterdir()), [])
        self.assertEqual(trace, {'capacity': [], 'restore': ['intact'], 'rename': ['intact', 'publish'],
                                 None: ['intact']}[fault])
        others = [p for p in final.parent.iterdir() if p.name not in (self.target, self.other)]
        if fault is None:
            self.assertEqual(result['status'], 'verified')
            self.assertEqual(self.status(self.target), result)
            self.assertEqual((final / 'payload.gpg').read_bytes(), source['payload.gpg'])
            self.assertEqual(len(others), 1)
            self.assertEqual(snapshot(others[0]), original)
            self.audit()
            self.assertEqual(self.status(self.target), result)
        else:
            self.assertTrue(final.is_dir())
            self.assertEqual(snapshot(final), original)
            self.assertEqual(others, [])
            self.assertNotEqual(self.status(self.target)['status'], 'verified')

    def test_quota_refusal_keeps_original_directory(self):
        self.replacement('capacity')

    def test_failed_independent_restore_keeps_original_directory(self):
        self.replacement('restore')

    def test_failed_final_rename_recovers_original_directory(self):
        self.replacement('rename')

    def test_authenticated_replacement_preserves_old_copy_in_quarantine(self):
        self.replacement()

    def test_expired_record_without_archive_stays_expired(self):
        self.detach()
        path = self.status_path(self.target)
        record = json.loads(path.read_bytes())
        expired = dict(id=self.target, status='expired', manifest_sha256=record['manifest_sha256'])
        write(path, wire(expired), 0o640)
        self.audit()
        self.assertEqual(self.status(self.target), expired)

    def test_prune_expires_only_oldest_eligible_archive(self):
        extra = [self.issue(i, age=i+1) for i in range(2, 8)]
        retained = {k: self.read_pair(k) for k in [self.target, self.other, *extra[:-1]]}
        self.audit()
        self.seal.prune(self.cfg)
        self.audit()
        self.assertEqual(self.status(extra[-1])['status'], 'expired')
        self.assertFalse(self.saved(extra[-1]).exists())
        self.assertEqual(retained, {k: self.read_pair(k) for k in retained})


class BotAudit(Cases, unittest.TestCase):
    role = 'bot'


class PanelAudit(Cases, unittest.TestCase):
    role = 'panel'

    def test_lost_reference(self):
        (self.saved(self.target) / 'reference.json').unlink()
        self.reject()


if __name__ == '__main__':
    unittest.main()
