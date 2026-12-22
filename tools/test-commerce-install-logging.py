#!/usr/bin/env python3
"""Actual failed process diagnostics, redaction and protected log boundaries."""
import importlib.util
import os
from pathlib import Path
import secrets
import shutil
import stat
import unittest
from unittest.mock import patch
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('commerce_logging_tested',ROOT/'tools/commerce.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


class DependencyTests(unittest.TestCase):
    def invoke(self, versions, *, docker='/usr/bin/docker', missing=(), distro=True):
        self.commands=[]
        def which(name):
            if name in missing:
                return None
            return docker if name=='docker' else '/usr/bin/'+name
        def probe(command, **kw):
            if command[0]=='dpkg-query':
                self.assertEqual(command[-1],'docker.io')
                return SimpleNamespace(returncode=0 if distro else 1,stdout=b'installed' if distro else b'')
            self.assertEqual(command,['docker','compose','version','--short'])
            value=versions.pop(0)
            return SimpleNamespace(returncode=int(value is None),stdout=value or b'')
        def invoke(*args, **kw):
            self.commands.append(args)
        with patch.object(m.shutil,'which',side_effect=which), patch.object(m,'run',side_effect=invoke), \
                patch.object(m.subprocess,'run',side_effect=probe), patch.object(m.Path,'resolve',lambda p:p):
            m.install_dependencies()
        self.assertFalse(versions)
        self.assertEqual(self.commands[-1],('systemctl','enable','--now','docker'))

    def test_existing_ubuntu_docker_only_adds_missing_plugin(self):
        self.invoke([None,b'2.40.3+ds1-0ubuntu1\n'])
        self.assertEqual(self.commands[0],('apt-get','update'))
        self.assertEqual(self.commands[1],('apt-get','install','-y','--no-install-recommends',
                                           '--no-remove','--no-upgrade','ca-certificates','docker-compose-v2'))

    def test_fresh_checks_new_compose(self):
        self.invoke([b'v2.30.0'],docker=None,missing={'nginx','certbot'})
        self.assertEqual(self.commands[1][-4:],('nginx','certbot','docker.io','docker-compose-v2'))

    def test_missing_other_package_preserves_non_distro_docker(self):
        self.invoke([b'2.40.3',b'2.40.3'],docker='/usr/local/bin/docker',missing={'certbot'})
        self.assertEqual(self.commands[1][-2:],('ca-certificates','certbot'))
        self.assertNotIn('docker.io',self.commands[1])
        self.assertNotIn('docker-compose-v2',self.commands[1])

    def test_working_stack_skips_apt(self):
        self.invoke([b'v2.39.1'])
        self.assertEqual(len(self.commands),1)

    def test_compose_failure_on_other_distribution_stops_before_apt(self):
        for docker,distro in [('/usr/local/bin/docker',True),('/usr/bin/docker',False)]:
            with self.assertRaisesRegex(RuntimeError,'Compose plugin'):
                self.invoke([None],docker=docker,distro=distro)
            self.assertFalse(self.commands)

    def test_old_or_unrecognized_compose_stops_before_apt(self):
        for version in [b'2.29.9',b'2.30broken',b'']:
            with self.assertRaisesRegex(RuntimeError,'Compose'):
                self.invoke([version])
            self.assertFalse(self.commands)

    def test_failed_plugin_install_cannot_report_success(self):
        for version in [None,b'v2.28.0']:
            with self.assertRaisesRegex(RuntimeError,'Compose'):
                self.invoke([None,version])
            self.assertFalse(any(c[0]=='systemctl' for c in self.commands))

    def test_invalid_input_never_touches_dependencies(self):
        with patch.object(m,'private_json',side_effect=ValueError('bad input')), \
                patch.object(m,'dependencies') as deps:
            with self.assertRaisesRegex(ValueError,'bad input'):
                m.prepare(SimpleNamespace(config=ROOT.parent/'fixture.json'))
            deps.assert_not_called()


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux Root')
class LoggingTests(unittest.TestCase):
    def setUp(self):
        self.root=Path('/var/lib/pauk-commerce-logging-tests')/secrets.token_hex(12)
        self.root.mkdir(mode=0o700,parents=True)
        self.original=(m.STATE_DIR,m.read_env)
        m.STATE_DIR=self.root/'state'
        self.secret='synthetic-private-fixture-token-should-not-escape'
        m.read_env=lambda:{'VPN_PLATFORM_API_TOKEN':self.secret}

    def tearDown(self):
        m.STATE_DIR,m.read_env=self.original
        assert self.root.resolve().parent==Path('/var/lib/pauk-commerce-logging-tests')
        shutil.rmtree(self.root)

    def retry_fixture(self, phase='prepared'):
        values={'BOT_NAME':'A\u2028B', 'K':'one', 'CUSTOMER_PORTAL_BRIDGE_SECRET':secrets.token_urlsafe(34)}
        env=m.config.environment(values)
        private=self.root/'commerce.env'
        m.safety.atomic_bytes(private,m.config.env_bytes(env))
        state={'phase':phase,'nonce':'unused','input_sha256':m.hashlib.sha256(m.config.env_bytes(values)).hexdigest(),
               'source_sha256':'test-digest','environment_sha256':m.hashlib.sha256(private.read_bytes()).hexdigest()}
        return values,env,private,state

    def test_interrupted_first_write_recovers_exact_generated_values(self):
        values,env,path,state=self.retry_fixture('preparing')
        del state['environment_sha256']
        before=path.read_bytes()
        with patch.object(m,'ENV',self.root):
            self.assertEqual(m.saved_environment(state,values),env)
            self.assertEqual(path.read_bytes(),before)
            path.unlink()
            self.assertIsNone(m.saved_environment(state,values))

    def test_interrupted_first_write_rejects_incomplete_or_unrelated_credentials(self):
        values,env,path,state=self.retry_fixture('preparing')
        del state['environment_sha256']
        for field in ('APP_DB_PASSWORD','REDIS_PASSWORD','POSTGRES_PASSWORD','WEB_PROXY_SECRET',
                      'PAUK_STORE_DIRECTORY_KEY','CUSTOMER_PORTAL_BRIDGE_SECRET','DATABASE_URL','BOT_NAME'):
            changed=dict(env)
            del changed[field]
            raw=m.config.env_bytes(changed)
            m.safety.atomic_bytes(path,raw)
            with self.subTest(field=field),patch.object(m,'ENV',self.root):
                with self.assertRaises(RuntimeError) as error:
                    m.saved_environment(state,values)
                self.assertNotIn(env['APP_DB_PASSWORD'],str(error.exception))
                self.assertEqual(path.read_bytes(),raw)

    def test_lost_or_changed_environment_rejected_before_system_changes(self):
        values,env,path,state=self.retry_fixture()
        journal=self.root/'installation.json'
        m.safety.atomic_json(journal,state)
        options=SimpleNamespace(config=ROOT.parent/'fixture.json')
        for case in ('contents','permissions','missing'):
            m.safety.atomic_bytes(path,m.config.env_bytes(env))
            if case=='contents':
                m.safety.atomic_bytes(path,m.config.env_bytes(dict(env,BOT_NAME='changed')))
            if case=='permissions':path.chmod(0o644)
            if case=='missing':path.unlink()
            before=path.read_bytes() if path.exists() else None
            with self.subTest(case=case),patch.object(m,'ENV',self.root),patch.object(m,'STATE',journal), \
                 patch.object(m,'private_json',side_effect=[values,state]),patch.object(m.config,'validate_input',return_value=values), \
                 patch.object(m,'source_digest',return_value='test-digest'),patch.object(m,'dependencies') as deps, \
                 patch.object(m,'own_project') as own:
                with self.assertRaisesRegex(RuntimeError,'changed|0600|missing'):m.prepare(options)
                deps.assert_not_called()
                own.assert_not_called()
                self.assertEqual(before,path.read_bytes() if path.exists() else None)

    def test_missing_hash_never_authorizes_regeneration_after_first_write(self):
        values,_,path,state=self.retry_fixture()
        del state['environment_sha256']
        for phase in ('configured','built','prepared','starting','ready'):
            with self.subTest(phase=phase),patch.object(m,'ENV',self.root):
                with self.assertRaisesRegex(RuntimeError,'changed'):
                    m.saved_environment(dict(state,phase=phase),values)
        self.assertTrue(path.is_file())

    def test_environment_checked_again_after_dependencies(self):
        values,env,path,state=self.retry_fixture('ready')
        journal=self.root/'installation.json'
        m.safety.atomic_json(journal,state)
        changed=m.config.env_bytes(dict(env,K='two'))
        with patch.object(m,'ENV',self.root),patch.object(m,'STATE',journal), \
             patch.object(m,'private_json',side_effect=[values,state]),patch.object(m.config,'validate_input',return_value=values), \
             patch.object(m,'source_digest',return_value='test-digest'),patch.object(m,'own_project'), \
             patch.object(m,'dependencies',side_effect=lambda:m.safety.atomic_bytes(path,changed)) as deps:
            with self.assertRaisesRegex(RuntimeError,'changed'):
                m.prepare(SimpleNamespace(config=ROOT.parent/'fixture.json'))
            deps.assert_called_once_with()
            self.assertEqual(changed,path.read_bytes())

    def failed_process(self):
        return m.run('/usr/bin/python3','-c','import sys;sys.stderr.write('+repr(self.secret)+');sys.exit(7)')

    def test_real_failure_is_private_redacted_and_does_not_depend_on_system_var_log(self):
        m.STATE_DIR.mkdir(mode=0o700)
        with self.assertRaises(RuntimeError) as caught:
            self.failed_process()
        log=m.STATE_DIR/'logs/install.log'
        self.assertIn(str(log),str(caught.exception))
        self.assertIn('(7)',str(caught.exception))
        self.assertNotIn(self.secret,str(caught.exception))
        self.assertNotIn(self.secret.encode(),log.read_bytes())
        self.assertIn(b'[private value]',log.read_bytes())
        self.assertEqual(stat.S_IMODE(log.stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE(log.parent.stat().st_mode),0o700)

    def test_failure_before_journal_keeps_retry_possible(self):
        with self.assertRaises(RuntimeError) as caught:
            self.failed_process()
        log=self.root/'state-setup-logs/install.log'
        self.assertFalse(m.STATE_DIR.exists())
        self.assertIn(str(log),str(caught.exception))
        self.assertIn('(7)',str(caught.exception))
        self.assertNotIn(self.secret.encode(),log.read_bytes())
        self.assertIn(b'[private value]',log.read_bytes())
        self.assertEqual(stat.S_IMODE(log.stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE(log.parent.stat().st_mode),0o700)

    def test_symlink_and_hardlink_log_targets_never_receive_the_output(self):
        logs=m.STATE_DIR/'logs';logs.mkdir(mode=0o700,parents=True)
        destination=self.root/'foreign';destination.write_bytes(b'preserve-owner-data')
        log=logs/'install.log';log.symlink_to(destination)
        with self.assertRaises(OSError):self.failed_process()
        self.assertEqual(destination.read_bytes(),b'preserve-owner-data')
        log.unlink();os.link(destination,log)
        with self.assertRaises(RuntimeError):self.failed_process()
        self.assertEqual(destination.read_bytes(),b'preserve-owner-data')

    def test_group_writable_private_state_is_preserved_and_refused(self):
        m.STATE_DIR.mkdir(mode=0o775);m.STATE_DIR.chmod(0o775)
        with self.assertRaises(RuntimeError):self.failed_process()
        self.assertEqual(stat.S_IMODE(m.STATE_DIR.stat().st_mode),0o775)
        self.assertFalse((m.STATE_DIR/'logs').exists())


if __name__=='__main__':unittest.main(verbosity=2)
