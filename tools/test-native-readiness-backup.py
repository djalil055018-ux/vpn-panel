#!/usr/bin/env python3
"""Offline regression tests for the two native panel recovery archive formats."""
import hashlib
import io
import os
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT / 'distribution/0.12.113/support'


def module(name):
    stubs = {key: ModuleType(key) for key in ('grp', 'pwd', 'fcntl')} if os.name == 'nt' else {}
    with patch.dict(sys.modules, stubs):
        return SimpleNamespace(**runpy.run_path(str(SUPPORT / (name + '.py'))))


def installed_files():
    # Build the expected bytes independently of either archive verifier.
    boot = module('native_boot')
    setup = boot.Install(SimpleNamespace(read_file=Path.read_bytes), root=ROOT)
    return {path.relative_to(ROOT).as_posix(): data for path, data in setup.files.items()}


FILES = installed_files()
PARENTS = sorted({name if name.endswith('.service') else name.rsplit('/', 1)[0] for name in FILES})
PUBLIC = module('platform-backup-isolated-public')
COMPANIONS = module('platform-backup-isolated-companions')
VALIDATORS = {'public': PUBLIC, 'companions': COMPANIONS}


class NativeReadinessBackupTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix='pauk-readiness-')
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.archive = self.root / 'configuration.tgz'

    def write(self, files, *, change=None, duplicate=None, **metadata):
        with tarfile.open(self.archive, 'w:gz') as archive:
            for name in PARENTS:
                if not name.endswith('.service'):
                    directory = tarfile.TarInfo(name)
                    directory.type = tarfile.DIRTYPE
                    directory.mode = 0o755
                    archive.addfile(directory)
            entries = list(files.items())
            if duplicate:
                entries.append((duplicate, files[duplicate]))
            for name, data in entries:
                member = tarfile.TarInfo(name)
                member.mode = 0o644
                if name == change:
                    for key, value in metadata.items():
                        setattr(member, key, value)
                if member.isfile():
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
                else:
                    archive.addfile(member)

    def rejected(self, *, panel=True):
        # No required member list here. An archive that predates a new
        # manifest must still fail if only part of the guard is present.
        for label, validator in VALIDATORS.items():
            with self.subTest(validator=label), self.assertRaises(validator.BackupError):
                validator.verify_archive(self.archive, panel=panel)

    def test_exact_published_bytes_and_receipt(self):
        self.assertEqual(len(FILES), 6)
        pins = {name: (len(data), hashlib.sha256(data).hexdigest()) for name, data in FILES.items()}
        for label, validator in VALIDATORS.items():
            with self.subTest(validator=label):
                self.assertEqual(validator.READINESS_FILES, pins)

    def test_installed_members_none_or_complete(self):
        for validator in VALIDATORS.values():
            self.assertEqual(set(validator.required_readiness(self.root)), set())
        for name, data in FILES.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        for validator in VALIDATORS.values():
            self.assertCountEqual(validator.required_readiness(self.root), FILES.keys())

    def test_partial_disk_install_fails_before_backup(self):
        for name in FILES:
            for keep_one in (True, False):
                for key, data in FILES.items():
                    path = self.root / key
                    if (key == name) == keep_one:
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(data)
                    else:
                        path.unlink(missing_ok=True)
                for label, validator in VALIDATORS.items():
                    with self.subTest(name=name, keep_one=keep_one, validator=label):
                        with self.assertRaises(validator.BackupError):
                            validator.required_readiness(self.root)

    def test_legacy_panel_with_no_guard(self):
        self.write({'etc/vpn-platform/panel.env': b'example'})
        PUBLIC.verify_archive(self.archive, ['etc/vpn-platform/panel.env'])
        COMPANIONS.verify_archive(self.archive)

    def test_complete_panel_with_or_without_explicit_member_list(self):
        self.write(FILES)
        PUBLIC.verify_archive(self.archive)
        PUBLIC.verify_archive(self.archive, PARENTS)
        PUBLIC.verify_archive(self.archive, sorted(FILES))
        COMPANIONS.verify_archive(self.archive)

    def test_any_missing_file_fails_in_both_default_panel_verifiers(self):
        for name in FILES:
            with self.subTest(name=name):
                self.write({key: data for key, data in FILES.items() if key != name})
                for label, validator in VALIDATORS.items():
                    with self.subTest(validator=label), self.assertRaises(validator.BackupError):
                        validator.verify_archive(self.archive)
                with self.assertRaises(PUBLIC.BackupError):
                    PUBLIC.verify_archive(self.archive, PARENTS)

    def test_one_file_alone_never_counts_as_legacy(self):
        for name, data in FILES.items():
            with self.subTest(name=name):
                self.write({name: data})
                self.rejected()

    def test_changed_bytes_and_wrong_length(self):
        for name, data in FILES.items():
            for damaged in (bytes([data[0] ^ 1]) + data[1:], data[:-1], data + b'\n'):
                with self.subTest(name=name, length=len(damaged)):
                    self.write({**FILES, name: damaged})
                    self.rejected()

    def test_identical_duplicate_is_ambiguous(self):
        for name in FILES:
            with self.subTest(name=name):
                self.write(FILES, duplicate=name)
                self.rejected()

    def test_modes_and_numeric_owner(self):
        for name in FILES:
            for attrs in (dict(mode=0o600), dict(mode=0o664), dict(mode=0o4644),
                          dict(uid=1001), dict(gid=1001)):
                with self.subTest(name=name, attrs=attrs):
                    self.write(FILES, change=name, **attrs)
                    self.rejected()

    def test_symlink_hardlink_and_directory_cannot_replace_a_file(self):
        for name in FILES:
            target = next(key for key in FILES if key != name)
            for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE):
                with self.subTest(name=name, kind=kind):
                    self.write(FILES, change=name, type=kind, linkname=target)
                    self.rejected()

    def test_node_skips_panel_policy_but_still_checks_archive_paths(self):
        self.write({next(iter(FILES)): b'node-specific data'})
        self.rejected()
        for validator in VALIDATORS.values():
            validator.verify_archive(self.archive, panel=False)
        self.write({'../outside': b'unsafe'})
        self.rejected(panel=False)


if __name__ == '__main__':
    unittest.main(verbosity=2)
