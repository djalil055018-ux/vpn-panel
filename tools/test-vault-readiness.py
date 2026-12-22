#!/usr/bin/env python3
"""Exercise the vault's panel archive verifier using only synthetic local tar files."""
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
from unittest.mock import Mock, patch

DIST = Path(__file__).resolve().parents[1] / 'distribution/0.12.113'
SUPPORT = DIST / 'support'


def load(path):
    stubs = {name: ModuleType(name) for name in ('grp', 'pwd', 'fcntl')} if os.name == 'nt' else {}
    with patch.dict(sys.modules, stubs):
        return SimpleNamespace(**runpy.run_path(str(path)))


def installed_files():
    boot = load(SUPPORT / 'native_boot.py')
    install = boot.Install(SimpleNamespace(read_file=Path.read_bytes), root=DIST)
    return {path.relative_to(DIST).as_posix(): data for path, data in install.files.items()}


vault = load(DIST / 'backup/vault-panel/native_companions.py')
FILES = installed_files()
UNIT = next(name for name in FILES if name.endswith('.service'))
PARENTS = sorted({name.rsplit('/', 1)[0] for name in FILES if name != UNIT})
LEGACY = 'etc/vpn-platform/panel.env'


class VaultReadinessTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix='pauk-vault-readiness-')
        self.addCleanup(scratch.cleanup)
        self.archive = Path(scratch.name) / 'configuration.tgz'

    def write(self, files, *, extra=(), change=None, **metadata):
        with tarfile.open(self.archive, 'w:gz') as archive:
            for name in PARENTS:
                directory = tarfile.TarInfo(name)
                directory.type = tarfile.DIRTYPE
                directory.mode = 0o755
                archive.addfile(directory)
            entries = [(LEGACY, b'fixture'), *files.items(), *extra]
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

    def rejected(self, required=()):
        with self.assertRaises(vault.CompanionError):
            vault.verify(self.archive, None, required)

    def test_pins_match_installer_and_public_panel(self):
        public = load(SUPPORT / 'platform-backup-isolated-public.py')
        self.assertEqual(len(FILES), 6)
        self.assertEqual(public.READINESS_FILES,
                         {name: (len(data), hashlib.sha256(data).hexdigest()) for name, data in FILES.items()})
        self.write(FILES)
        self.assertIsNone(vault.verify(self.archive, None))

    def test_older_panel_without_guard(self):
        self.write({})
        self.assertIsNone(vault.verify(self.archive, None))
        self.assertIsNone(vault.verify(self.archive, None, [LEGACY]))
        self.rejected([UNIT])
        self.rejected(sorted(FILES))

    def test_complete_bundle_legacy_and_current_manifests(self):
        self.write(FILES)
        # M28 public manifests named the unit and directories only.
        for required in ([], (LEGACY,), [UNIT], [UNIT, *PARENTS], tuple(FILES),
                         [LEGACY, *PARENTS, *sorted(FILES)]):
            with self.subTest(required=required):
                self.assertIsNone(vault.verify(self.archive, None, required))

    def test_each_omission_including_undeclared_files(self):
        for name in FILES:
            with self.subTest(name=name):
                self.write({key: data for key, data in FILES.items() if key != name})
                self.rejected()
                self.rejected([UNIT, *PARENTS])
                self.rejected(sorted(FILES))

    def test_one_file_alone_is_not_legacy(self):
        for name, data in FILES.items():
            with self.subTest(name=name):
                self.write({name: data})
                self.rejected()

    def test_same_size_corruption_short_and_long_payloads(self):
        for name, data in FILES.items():
            for damaged in (bytes([data[0] ^ 1]) + data[1:], data[:-1], data + b'\n'):
                with self.subTest(name=name, length=len(damaged)):
                    self.write({**FILES, name: damaged})
                    self.rejected()

    def test_duplicate_bundle_member_or_declared_ordinary_file(self):
        for name, data in FILES.items():
            with self.subTest(name=name):
                self.write(FILES, extra=[(name, data)])
                self.rejected()
        self.write(FILES, extra=[(LEGACY, b'fixture')])
        self.rejected([LEGACY])

    def test_member_types(self):
        for name in FILES:
            for kind in (tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
                with self.subTest(name=name, kind=kind):
                    self.write(FILES, change=name, type=kind, linkname=LEGACY)
                    self.rejected()
        self.write(FILES, change=UNIT, type=tarfile.AREGTYPE)
        self.assertIsNone(vault.verify(self.archive, None))

    def test_member_owner_group_and_permissions(self):
        for name in FILES:
            for attrs in (dict(uid=1001), dict(gid=1001), dict(mode=0o600),
                          dict(mode=0o664), dict(mode=0o4644)):
                with self.subTest(name=name, attrs=attrs):
                    self.write(FILES, change=name, **attrs)
                    self.rejected()

    def test_invalid_missing_or_duplicate_requirements(self):
        self.write(FILES)
        for required in (None, '', LEGACY, {LEGACY: True}, [None], [1], [['nested']], [''],
                         [LEGACY, LEGACY], [UNIT, UNIT], ['etc/missing'], ['/' + LEGACY],
                         ['./' + LEGACY], ['etc/../panel.env'], ['etc//vpn-platform/panel.env']):
            with self.subTest(required=required):
                self.rejected(required)

    def test_partial_declarations_even_when_all_bytes_are_present(self):
        self.write(FILES)
        for name in FILES:
            with self.subTest(name=name):
                self.rejected([key for key in FILES if key != name])
                if name != UNIT:
                    self.rejected([LEGACY, name])
                    self.rejected([UNIT, name])

    def test_unsafe_paths_and_alternate_spellings_do_not_hide_duplicates(self):
        for alias in ('../outside', '/' + UNIT, './' + UNIT,
                      UNIT.replace('/', '//', 1), UNIT.replace('/', '/./', 1)):
            with self.subTest(alias=alias):
                self.write(FILES, extra=[(alias, FILES[UNIT])])
                self.rejected()

    def test_portable_observer_only_runs_after_bundle_validation(self):
        # Exercise the observer branch without loading the database checker
        # or touching service accounts, staging directories or real snapshots.
        report = {'version': '0.2.0'}
        observer = {vault.V2_CONFIG: b'{}', vault.V2_DATABASE: b'fixture'}
        check = Mock(return_value={'count': 1})
        spec = SimpleNamespace(loader=SimpleNamespace(exec_module=lambda mod: None))
        with patch.object(vault.importlib.util, 'spec_from_file_location', return_value=spec), \
             patch.object(vault.importlib.util, 'module_from_spec',
                          return_value=SimpleNamespace(verify_archive=check)):
            self.write({**observer, UNIT: FILES[UNIT]})
            with self.assertRaises(vault.CompanionError):
                vault.verify(self.archive, report)
            check.assert_not_called()
            self.write({**observer, **FILES})
            self.assertEqual(vault.verify(self.archive, report, [UNIT]), {'count': 1})
            check.assert_called_once_with(self.archive, report, [UNIT], staging=vault.STAGING_PARENT,
                                          validator=vault.VALIDATOR_USER, source_user=vault.SNAPSHOT_USER)


if __name__ == '__main__':
    unittest.main(verbosity=2)
