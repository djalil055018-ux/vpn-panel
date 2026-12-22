#!/usr/bin/env python3
"""Offline regressions for the combined PAUK installation and upgrade preflight."""
import contextlib
import hashlib
import io
import json
import re
from pathlib import Path
import runpy
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parent
KIT = SimpleNamespace(**runpy.run_path(str(TOOLS/'check-0113-kit.py')))
APP = runpy.run_path(str(TOOLS/'0113-install.py'))['main'].__globals__


class InputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        cls.full = KIT.install_inputs(KIT.ROOT, foundation=True)
        for name in cls.full:
            dest = cls.root/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(KIT.ROOT/name, dest)

    def inputs(self, foundation=True):
        return KIT.install_inputs(self.root, foundation=foundation)

    @contextlib.contextmanager
    def altered(self, name, data):
        file = self.root/name
        saved = file.read_bytes() if file.exists() else None
        try:
            if data is None:
                file.unlink()
            else:
                file.write_bytes(data)
            yield
        finally:
            if saved is not None:
                file.write_bytes(saved)
            else:
                file.unlink()

    def test_published_base(self):
        manifest = json.loads((self.root/KIT.INSTALL_MAP).read_bytes())
        self.assertEqual(len(manifest['foundation']), 290)
        self.assertEqual(len(manifest['common']), 24)
        self.assertEqual(self.full, self.inputs())
        self.assertEqual(set(self.inputs(False)), set(manifest['common']) | {KIT.INSTALL_MAP})
        for prefix, doc, parts in (
            ('checkpoints/pauk-0.12.103/', 'controller-checkpoint-manifest.json', 'controller-checkpoint-*.tgz.part-*'),
            ('distribution/0.12.103/', 'assets-manifest.json', 'node-assets-*.tgz.part-*'),
        ):
            base = self.root/prefix
            info = json.loads((base/doc).read_bytes())
            h = hashlib.sha256()
            for item in sorted(base.glob(parts)):
                h.update(item.read_bytes())
            self.assertEqual(h.hexdigest(), info['archive_sha256'])

    def test_missing_legacy_dependencies(self):
        for name in ('checkpoints/pauk-0.12.103/web/package-lock.json',
                     'distribution/0.12.103/pre-data.sql', 'distribution/0.12.103/post-data.sql',
                     'distribution/0.12.103/node-assets-0.12.103.tgz.part-006',
                     'checkpoints/pauk-0.12.103/controller-checkpoint-0.1.178.tgz.part-03',
                     'checkpoints/pauk-0.12.103/support/systemd/pauk-remnawave-quota-reset.timer'):
            with self.subTest(name=name), self.altered(name, None):
                with self.assertRaisesRegex(ValueError, 'Missing file') as failure:
                    self.inputs()
                self.assertIn(name, str(failure.exception))
                self.inputs(False)

    def test_damaged_asset(self):
        name = 'distribution/0.12.103/node-assets-0.12.103.tgz.part-002'
        with self.altered(name, b'partial'):
            with self.assertRaisesRegex(ValueError, 'Incorrect installer file'):
                self.inputs()

    def test_unexpected_inputs(self):
        for name in ('distribution/0.12.103/node-assets-0.12.103.tgz.part-100',
                     'distribution/0.12.103/node-tools/test',
                     'checkpoints/pauk-0.12.103/support/systemd/extra.service',
                     'checkpoints/pauk-0.12.103/web/unexpected.js'):
            with self.subTest(name=name), self.altered(name, b'unexpected'):
                with self.assertRaisesRegex(ValueError, 'Unexpected installer input'):
                    self.inputs()

    def test_shared_inputs(self):
        for name in ('tools/remnawave/build-web.py', 'tools/backup-health.py', 'tools/0103-database.py',
                     'distribution/0.12.113/support/native-backup-payloads.json',
                     'distribution/0.12.113/support/backup_health_recover.py'):
            with self.subTest(name=name), self.altered(name, b'partial'):
                for route in (False, True):
                    with self.assertRaisesRegex(ValueError, 'Incorrect installer file'):
                        self.inputs(route)

    def test_missing_database_helper_stops_both_paths(self):
        with self.altered('tools/0103-database.py', None):
            for route in (False, True):
                with self.subTest(foundation=route), self.assertRaisesRegex(ValueError, 'tools/0103-database'):
                    self.inputs(route)

    def test_damaged_inventory(self):
        with self.altered(KIT.INSTALL_MAP, b'{}'):
            with self.assertRaisesRegex(ValueError, 'Wrong installation manifest'):
                self.inputs()


class BootstrapSourceTests(unittest.TestCase):
    def test_release_template_matches_bootstrap(self):
        body = (KIT.ROOT/'install.sh').read_text('utf-8')
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            tools, dist = root/'tools', root/'dist'
            tools.mkdir()
            dist.mkdir()
            for f in ('install.sh.in','render-installer.py'):
                shutil.copyfile(TOOLS/f, tools/f)
            manifest = {
                'distribution':'0.1.155',
                'core_sha256':APP['BOOTSTRAP_RELEASE'],
                'node_assets_sha256':re.search(r'NODE_ASSETS_SHA256="([a-f0-9]{64})"', body)[1],
                'node_assets':json.loads((KIT.ROOT/'node-assets.json').read_bytes()),
            }
            (dist/'release.json').write_text(json.dumps(manifest),encoding='utf-8')
            render = runpy.run_path(str(tools/'render-installer.py'))['render']
            self.assertEqual(render(dist).read_text('utf-8'), body)
            self.assertEqual((dist/'install.sh').read_text('utf-8'), body)


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.safety = Mock(CONTROLLER_SHA='current')
        self.safety.read_file.return_value = b'{}'
        self.safety.lock.return_value = contextlib.nullcontext()
        self.safety.sha.return_value = 'current'
        self.boot = Mock()
        self.startup = self.boot.Install.return_value
        self.kit = Mock()
        self.system = Mock()
        self.system.geteuid.return_value = 0
        self.system.path.lexists.return_value = True
        self.process = Mock()
        self.process.run.return_value.returncode = 0
        self.requirements = Mock()
        self.argv = ['install']
        self.console = io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.console))
        self.enterContext(patch.dict(APP, {
            'os': self.system, 'subprocess': self.process, 'sys': SimpleNamespace(argv=self.argv),
            'fresh_requirements': self.requirements,
            'module': lambda name, path: {'install_safety':self.safety, 'install_kit':self.kit, 'install_boot':self.boot}[name],
        }))

    def invoke(self, *args):
        self.argv[1:] = args
        APP['main']()
        return [call.args[0] for call in self.process.run.call_args_list]

    def test_check_new(self):
        self.system.path.lexists.return_value = False
        self.assertEqual(self.invoke('--check'), [])
        self.kit.install_inputs.assert_called_once_with(KIT.ROOT, foundation=True)
        self.requirements.assert_called_once()
        self.safety.sha.assert_not_called()
        self.assertIn('fresh', self.console.getvalue())

    def test_check_old(self):
        self.safety.sha.return_value = 'old'
        self.assertEqual(self.invoke('--check'), [('python3', '-B', str(TOOLS/'0103-upgrade.py'), '--check')])
        self.kit.install_inputs.assert_called_once_with(KIT.ROOT, foundation=True)

    def test_check_current(self):
        self.assertEqual(self.invoke('--check'), [('python3', '-B', str(TOOLS/'0113-update.py'), '--check')])
        self.kit.install_inputs.assert_called_once_with(KIT.ROOT, foundation=False)
        self.requirements.assert_not_called()
        self.startup.run.assert_called_once_with(apply=False)

    def test_remove_standalone(self):
        for changed, message in [(False, 'not installed'), (True, 'Removed startup wait')]:
            self.startup.remove.return_value = changed
            self.assertEqual(self.invoke('--remove-job-wait'), [])
            self.kit.install_inputs.assert_called_once_with(KIT.ROOT, foundation=False)
            self.startup.remove.assert_called_once_with()
            self.startup.run.assert_not_called()
            self.assertIn(message, self.console.getvalue())
            self.startup.reset_mock()
            self.kit.reset_mock()

    def test_remove_only_after_manifest_checks(self):
        self.kit.install_inputs.side_effect = ValueError('incomplete')
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.invoke('--remove-job-wait')
        self.boot.Install.assert_not_called()
        self.process.run.assert_not_called()

    def test_remove_standalone_arguments(self):
        for extra in ('--check', '--help', '--domain', '--remove-job-wait'):
            with self.subTest(extra=extra), self.assertRaises(RuntimeError):
                self.invoke('--remove-job-wait', extra)
        self.boot.Install.assert_not_called()
        self.process.run.assert_not_called()

    def test_custom_jobs_preserved_before_web_update(self):
        self.startup.run.side_effect = RuntimeError('custom worker')
        with self.assertRaisesRegex(RuntimeError, 'custom worker'):
            self.invoke()
        self.startup.run.assert_called_once_with(apply=False)
        self.process.run.assert_not_called()

    def test_late_setup_failure_not_reported_as_success(self):
        self.startup.run.side_effect = [False, RuntimeError('reload')]
        with self.assertRaisesRegex(RuntimeError, 'reload'):
            self.invoke()
        self.process.run.assert_called_once()
        self.assertNotIn('is ready', self.console.getvalue())

    def test_incomplete_kit_stops_actual_bootstrap(self):
        self.system.path.lexists.return_value = False
        self.kit.install_inputs.side_effect = ValueError('incomplete')
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.invoke('--domain', 'panel.example.com')
        self.process.run.assert_not_called()

    def test_health_files_before_upgrade(self):
        for name in ('backup_health.py', 'backup_health_recover.py', 'native_boot.py', 'native_boot_probe.py'):
            def read(path, *args):
                if path.name == name:
                    raise RuntimeError('invalid ownership')
                return b'{}'
            self.safety.read_file.side_effect = read
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError,'Cannot use'):
                self.invoke()
            self.process.run.assert_not_called()

    def test_pending_marker_stops_preflight(self):
        self.safety.no_pending.side_effect = RuntimeError('pending')
        with self.assertRaisesRegex(RuntimeError,'pending'):
            self.invoke('--check')
        self.process.run.assert_not_called()

    def test_incompatible_result(self):
        self.process.run.return_value.returncode = 1
        with self.assertRaisesRegex(RuntimeError, '0113-update.py failed'):
            self.invoke('--check')
        self.assertNotIn('passed', self.console.getvalue())
        self.process.run.assert_called_once()

    def test_check_cannot_start_install_by_mixing_arguments(self):
        for args in (('--check','--domain','panel.example.org'), ('--help','--check'), ('--check','--check')):
            with self.subTest(args=args), self.assertRaises(RuntimeError):
                self.invoke(*args)
        self.process.run.assert_not_called()

    def test_existing_settings(self):
        with self.assertRaisesRegex(RuntimeError, 'saved settings'):
            self.invoke('--domain','panel.example.org')
        self.process.run.assert_not_called()

    def interrupted(self):
        saved = dict(format=1, release_version='0.1.150', site_pending=True,
                     release_sha256=APP['BOOTSTRAP_RELEASE'])
        state = dict(managed=True, version='0.1.150', mode='install',
                     bundle_sha256=APP['BOOTSTRAP_RELEASE'])
        paths = {APP['BOOTSTRAP'], APP['STATE'], APP['CONTROLLER']}
        self.system.path.lexists.side_effect = lambda name: name in paths
        self.safety.sha.return_value = APP['BOOTSTRAP_CONTROLLER']
        self.safety.read_file.side_effect = lambda name, *args: json.dumps(
            saved if name == APP['BOOTSTRAP'] else state).encode()
        return saved, state, paths

    def test_interrupted_site_resumes_before_migration(self):
        options = ('--domain','panel.example.org','--email','owner@example.org','--behind-proxy')
        saved, state, paths = self.interrupted()
        def finish(argv, **kwargs):
            if argv[0] == 'bash' and argv[1] == str(KIT.ROOT/'install.sh'):
                saved.pop('site_pending')
                paths.update({APP['STATE'], APP['CONTROLLER']})
            return SimpleNamespace(returncode=0)
        self.process.run.side_effect = finish
        for installed in (True, False):
            if not installed:
                paths.difference_update({APP['STATE'], APP['CONTROLLER']})
                saved['site_pending'] = True
            self.process.reset_mock()
            calls = self.invoke(*options)
            self.assertEqual(calls[:3], [
                ('bash',str(KIT.ROOT/'install.sh'),*options),
                ('python3',str(TOOLS/'0103-upgrade.py'),'--check'),
                ('bash',str(KIT.ROOT/'install-0.12.103.sh'))])
            self.assertEqual(len(calls), 6)

    def test_interrupted_site_requires_original_options(self):
        self.interrupted()
        for options in ((), ('--check',)):
            with self.assertRaisesRegex(RuntimeError,'Partial bootstrap'):
                self.invoke(*options)
        self.process.run.assert_not_called()

    def test_interrupted_site_never_overwrites_later_release(self):
        saved, state, paths = self.interrupted()
        for target, key, value in ((saved,'release_sha256','changed'), (state,'mode','upgrade'),
                                   (state,'version','0.1.178'), (state,'managed',False),
                                   (state,'bundle_sha256','changed'), (saved,'site_pending',1)):
            with patch.dict(target, {key:value}), self.assertRaises(RuntimeError):
                self.invoke('--domain','panel.example.org')
        self.safety.sha.return_value = 'current'
        with self.assertRaisesRegex(RuntimeError, 'controller differs'):
            self.invoke('--domain','panel.example.org')
        paths.add(APP['STATE'].with_name('pauk-0.12.103.json'))
        with self.assertRaisesRegex(RuntimeError, 'incomplete bootstrap'):
            self.invoke('--domain','panel.example.org')
        self.process.run.assert_not_called()

    def test_interrupted_site_still_pending_stops_upgrade(self):
        self.interrupted()
        with self.assertRaisesRegex(RuntimeError,'did not finish'):
            self.invoke('--domain','panel.example.org')
        self.process.run.assert_called_once()

    def test_interrupted_site_failure_stops_upgrade(self):
        self.interrupted()
        self.process.run.return_value.returncode = 1
        with self.assertRaisesRegex(RuntimeError,'install.sh failed'):
            self.invoke('--domain','panel.example.org')
        self.process.run.assert_called_once()

    def test_old_site_does_not_allow_new_settings(self):
        saved, _, _ = self.interrupted()
        del saved['site_pending']
        with self.assertRaisesRegex(RuntimeError,'saved settings'):
            self.invoke('--domain','panel.example.org')
        self.process.run.assert_not_called()

    def test_apply_routes(self):
        options = ('--domain','panel.example.org')
        base = ('bash',str(KIT.ROOT/'install-0.12.103.sh'))
        common = [('python3',str(TOOLS/'0113-update.py')),
                  ('python3',str(TOOLS/'native-backup.py'),'install'),
                  ('python3',str(TOOLS/'backup-health.py'),'install','--layout','native')]
        for present, ctrl, args, expected in (
                (False, None, options, [base+options]),
                (True, 'old', (), [('python3',str(TOOLS/'0103-upgrade.py'),'--check'),base]),
                (True, 'current', (), [])):
            with self.subTest(present=present, ctrl=ctrl):
                self.system.path.lexists.return_value = present
                self.safety.sha.return_value = ctrl
                self.process.reset_mock()
                self.startup.reset_mock()
                self.assertEqual(self.invoke(*args), expected+common)
                self.assertEqual([c.kwargs['apply'] for c in self.startup.run.call_args_list],
                                 [False, True] if ctrl == 'current' else [True])
                self.startup.remove.assert_not_called()


class HostTests(unittest.TestCase):
    def setUp(self):
        self.system = Mock()
        self.system.path.lexists.return_value = False
        self.platform = Mock()
        self.platform.freedesktop_os_release.return_value = {'ID':'ubuntu', 'VERSION_ID':'24.04'}
        self.platform.machine.return_value = 'x86_64'
        self.mem = Mock()
        self.mem.read_text.return_value = 'MemTotal: 3670016 kB\nMemFree: 1 kB\n'
        self.disk = Mock()
        self.disk.disk_usage.return_value.free = 12*1024**3
        self.enterContext(patch.dict(APP, {
            'os': self.system, 'platform': self.platform,
            'Path': lambda name:self.mem, 'shutil':self.disk,
        }))

    def test_exact_thresholds(self):
        APP['fresh_requirements']()

    def test_partial_bootstrap(self):
        self.system.path.lexists.side_effect = lambda name: name == APP['BOOTSTRAP']
        with self.assertRaisesRegex(RuntimeError,'Partial bootstrap'):
            APP['fresh_requirements']()

    def test_existing_unmarked(self):
        self.system.path.lexists.side_effect = lambda name: name == '/etc/vpn-platform'
        with self.assertRaisesRegex(RuntimeError,'Existing PAUK data'):
            APP['fresh_requirements']()

    def test_unsupported_system(self):
        self.platform.machine.return_value = 'aarch64'
        with self.assertRaisesRegex(RuntimeError, 'amd64'):
            APP['fresh_requirements']()

    def test_memory(self):
        for mem in ('MemTotal: 3670015 kB', 'unknown'):
            self.mem.read_text.return_value = mem
            with self.subTest(mem=mem), self.assertRaisesRegex(RuntimeError,'RAM'):
                APP['fresh_requirements']()

    def test_disk(self):
        self.disk.disk_usage.return_value.free -= 1
        with self.assertRaisesRegex(RuntimeError, 'disk'):
            APP['fresh_requirements']()


if __name__ == '__main__':
    unittest.main()
