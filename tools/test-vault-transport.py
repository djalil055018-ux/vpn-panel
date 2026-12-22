#!/usr/bin/env python3
"""Protected configuration and actual pinned loopback SSH with a forced role.

The disposable daemon listens only on 127.0.0.1. It uses a synthetic host/key,
Root-owned fixture AuthorizedKeysFile and an existing restricted upload UID.
No account, production SSH configuration, home or authorized_keys is changed.
"""
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
BACKUP = ROOT / 'distribution/0.12.113/backup'
spec = importlib.util.spec_from_file_location('vault_transport_tested', BACKUP / 'vault-panel/vault_transport.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
ID = re.compile(r'\d{8}T\d{6}Z-[a-f0-9]{8}\Z')


def config():
    return {'remote_host': '127.0.0.1', 'remote_port': 2222, 'remote_user': 'pauk-panel-upload',
            'known_hosts': '/var/lib/fixture/known_hosts', 'ssh_key': '/var/lib/fixture/sender.key'}


def fixture_identities():
    """Use only the dedicated local identities of an existing test layout."""
    for upload, unseal, check in (
        ('pauk-panel-upload', 'pauk-vault-unseal', 'pauk-vault-check'),
        ('pauk-bot-upload', 'pauk-vault-unseal', 'pauk-vault-check'),
        ('pauk-panel-upload', 'pauk-panel-unseal', 'vpnplatform-backup-check'),
    ):
        try:
            for name in (upload, unseal, check):
                pwd.getpwnam(name)
        except KeyError:
            continue
        return dict(upload_user=upload, unseal_user=unseal, check_user=check)
    raise RuntimeError('Install the isolated vault role fixture before running transport tests')


class ArgumentTests(unittest.TestCase):
    def test_fixed_operations_custom_port_and_strict_pins(self):
        for operation in [['health-v1'], ['receive-v1'], ['status-v1', '20261122T170000Z-aabbccdd']]:
            args = m.ssh_args(config(), operation, ID)
            self.assertEqual(args[args.index('-p') + 1], '2222')
            for required in ['StrictHostKeyChecking=yes', 'GlobalKnownHostsFile=/dev/null',
                             'ClearAllForwardings=yes', 'ProxyCommand=none', 'ProxyJump=none']:
                self.assertIn(required, args)
            self.assertEqual(args[-len(operation):], operation)
        value = config()
        del value['remote_port']
        args = m.ssh_args(value, ['health-v1'], ID)
        self.assertEqual(args[args.index('-p') + 1], '22')

    def test_commands_hosts_ports_users_and_option_injection_are_rejected(self):
        for operation in [['sh'], ['health-v1', ';id'], ['status-v1', '../private'],
                          ['status-v1', '20261122T170000Z-aabbccdd;id'], 'health-v1']:
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                m.ssh_args(config(), operation, ID)
        for field, value in [('remote_host', '-oProxyCommand=evil'), ('remote_host', 'a.example;id'),
                             ('remote_host', 'UPPER.example.com'), ('remote_host', '::1'),
                             ('remote_port', True), ('remote_port', 65536), ('remote_port', '22'),
                             ('remote_user', 'root'), ('remote_user', '-oProxyCommand=evil'),
                             ('known_hosts', '/safe/file\nProxyCommand evil'), ('ssh_key', '/a/../b'),
                             ('known_hosts', '/safe path/file'), ('ssh_key', '/safe//file')]:
            value_config = config()
            value_config[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                m.ssh_args(value_config, ['health-v1'], ID)


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux Root')
class FilesystemTests(unittest.TestCase):
    def setUp(self):
        self.root = Path('/var/lib/pauk-vault-transport-tests') / secrets.token_hex(12)
        self.root.mkdir(mode=0o755, parents=True)
        self.root.chmod(0o755)

    def tearDown(self):
        assert self.root.resolve().parent == Path('/var/lib/pauk-vault-transport-tests')
        shutil.rmtree(self.root)

    def file(self, name='config.json', raw=b'{"only":"fixture"}'):
        path = self.root / name
        path.write_bytes(raw)
        path.chmod(0o644)
        return path

    def test_explicit_config_path_and_legacy_default_are_protected(self):
        path = self.file()
        for argv in [[], ['--config', str(path)]]:
            self.assertEqual(m.configuration(str(path), json.loads, argv), {'only': 'fixture'})
        with self.assertRaises(SystemExit):
            m.configuration(str(path), json.loads, ['--config', str(path), 'arbitrary-command'])
        with self.assertRaises(ValueError):
            m.metadata(self.file('list.json', b'[]'), json.loads)

    def test_group_write_links_special_files_size_and_parent_changes_rejected(self):
        path = self.file()
        path.chmod(0o664)
        with self.assertRaises(ValueError):
            m.metadata(path, json.loads)
        path.chmod(0o644)
        symbolic = self.root / 'symbolic'
        symbolic.symlink_to(path)
        with self.assertRaises(OSError):
            m.metadata(symbolic, json.loads)
        hard = self.root / 'hard'
        os.link(path, hard)
        with self.assertRaises(ValueError):
            m.metadata(hard, json.loads)
        hard.unlink()
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            m.metadata(fifo, json.loads)
        huge = self.file('huge', b'x' * 16385)
        with self.assertRaises(ValueError):
            m.metadata(huge, json.loads)
        self.root.chmod(0o775)
        with self.assertRaises(ValueError):
            m.metadata(path, json.loads)
        self.root.chmod(0o755)

    def test_real_both_role_sender_and_sealer_clis_use_explicit_protected_configuration(self):
        for role in ['vault-panel', 'vault-bot']:
            root = self.root / role
            root.mkdir(mode=0o700)
            for directory in ['runtime', 'incoming', 'sealed', 'status', 'source']:
                (root / directory).mkdir(mode=0o700)
            path = root / 'seal.json'
            value = {key: str(root / key) for key in ['runtime', 'incoming', 'sealed', 'status']}
            value.update(fixture_identities())
            path.write_text(json.dumps(value))
            path.chmod(0o600)
            result = subprocess.run(['python3', '-I', str(BACKUP / role / 'seal.py'), '--config', str(path)],
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, 'Actual sealer did not accept its explicit configuration')
            self.assertEqual(json.loads(result.stdout), {'status': 'ok', 'jobs': [], 'failures': 0,
                                                       'integrity': {'checked': 0, 'damaged': 0}})
            # An empty source is deliberately refused, before any transport or
            # archive operation. Its private state proves this configuration,
            # rather than the historical default file, was actually selected.
            (root / 'source/.lock').touch(mode=0o600)
            path = root / 'sender.json'
            state = root / 'sender-state'
            path.write_text(json.dumps({'state': str(state), 'backup_root': str(root / 'source'),
                                        'native_lock': str(root / 'source/.lock')}))
            path.chmod(0o600)
            result = subprocess.run(['python3', '-I', str(BACKUP / role / 'send.py'), '--config', str(path)],
                                    capture_output=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout), {'status': 'failed', 'reason': 'ValueError'})
            self.assertTrue((state / '.lock').is_file())

    def test_root_or_shared_decryption_and_validation_accounts_refused_before_work(self):
        valid = fixture_identities()
        m.isolated_identities(valid)
        for field, account in [('upload_user', 'root'), ('unseal_user', 'root'), ('check_user', 'root'),
                               ('unseal_user', valid['upload_user']), ('check_user', valid['unseal_user'])]:
            with self.subTest(field=field, account=account), self.assertRaises(ValueError):
                m.isolated_identities({**valid, field: account})

    def test_replaced_host_pin_or_readable_private_key_is_rejected_before_ssh(self):
        known = self.file('known_hosts', b'synthetic public host key')
        key = self.file('sender.key', b'synthetic private fixture, not an actual key')
        key.chmod(0o600)
        value = {**config(), 'known_hosts': str(known), 'ssh_key': str(key)}
        m.protected_ssh_inputs(value)
        for path, mode in [(known, 0o664), (key, 0o640), (key, 0o644)]:
            path.chmod(mode)
            with self.subTest(file=path.name, mode=mode), self.assertRaises(ValueError):
                m.protected_ssh_inputs(value)
            path.chmod(0o600)
        alias = self.root / 'pin-alias'
        alias.symlink_to(known)
        with self.assertRaises(OSError):
            m.protected_ssh_inputs({**value, 'known_hosts': str(alias)})
        alias.unlink()
        os.link(known, alias)
        with self.assertRaises(ValueError):
            m.protected_ssh_inputs(value)
        alias.unlink()
        self.root.chmod(0o775)
        with self.assertRaises(ValueError):
            m.protected_ssh_inputs(value)
        self.root.chmod(0o755)

    def test_real_ssh_custom_port_pinned_host_restricted_account_and_role_config(self):
        identities = fixture_identities()
        m.isolated_identities(identities)
        upload = pwd.getpwnam(identities['upload_user'])
        if not Path('/usr/sbin/sshd').is_file():
            self.skipTest('OpenSSH server is required for the real transport proof')
        for name in ['host', 'sender', 'wrong-host']:
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.root / name)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        daemon = self.root / 'sshd.conf'
        authorized = self.root / 'authorized_keys'
        role_config = self.root / 'receiver.json'
        status = self.root / 'status'
        status.mkdir(mode=0o755)
        identifier = '20261122T170000Z-aabbccdd'
        wanted = {'status': 'verified', 'id': identifier, 'manifest_sha256': 'a' * 64}
        (status / (identifier + '.json')).write_text(json.dumps(wanted))
        (status / (identifier + '.json')).chmod(0o644)
        role_config.write_text(json.dumps({'upload_user': upload.pw_name, 'status': str(status)}))
        role_config.chmod(0o644)
        code = self.root / 'code'
        code.mkdir(mode=0o755)
        for name in ['receive.py', 'common.py', 'vault_health.py', 'vault_transport.py']:
            target = code / name
            target.write_bytes((BACKUP / 'vault-panel' / name).read_bytes())
            target.chmod(0o644)
        forced = '/usr/bin/python3 -I ' + str(code / 'receive.py') + ' --config ' + str(role_config)
        authorized.write_text('restrict,command="' + forced + '" '
                              + (self.root / 'sender.pub').read_text())
        authorized.chmod(0o644)
        daemon.write_text('\n'.join([
            'ListenAddress 127.0.0.1', 'Port ' + str(port), 'HostKey ' + str(self.root / 'host'),
            'PidFile ' + str(self.root / 'sshd.pid'), 'AuthorizedKeysFile ' + str(authorized),
            'AllowUsers ' + upload.pw_name, 'PubkeyAuthentication yes', 'PasswordAuthentication no',
            'KbdInteractiveAuthentication no', 'AuthenticationMethods publickey', 'UsePAM yes',
            'PermitRootLogin no', 'StrictModes yes', 'LogLevel QUIET', 'UseDNS no',
            'AllowTcpForwarding no', 'AllowAgentForwarding no', 'PermitTunnel no',
            'X11Forwarding no', 'PermitUserRC no', 'PrintMotd no', 'PrintLastLog no', '']) )
        daemon.chmod(0o600)
        subprocess.run(['/usr/sbin/sshd', '-t', '-f', str(daemon)], check=True, timeout=10)
        process = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', str(daemon)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 8
            while True:
                self.assertIsNone(process.poll(), 'Disposable SSH daemon exited before readiness')
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.2):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        self.fail('Disposable SSH daemon did not open its loopback socket')
                    time.sleep(.05)
            known = self.root / 'known_hosts'
            known.write_text('[127.0.0.1]:' + str(port) + ' ' + (self.root / 'host.pub').read_text())
            known.chmod(0o600)
            value = {**config(), 'remote_user': upload.pw_name, 'remote_port': port, 'known_hosts': str(known), 'ssh_key': str(self.root / 'sender')}
            m.protected_ssh_inputs(value)
            args = m.ssh_args(value, ['status-v1', identifier], ID)
            result = subprocess.run(args, input=b'', capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, 'Actual pinned SSH forced-role command failed')
            self.assertEqual(json.loads(result.stdout), wanted)
            self.assertNotIn(b'OPENSSH PRIVATE KEY', result.stdout + result.stderr)
            # Bypass the local operation guard as a hostile SSH client would:
            # the remote forced command still rejects shell operations.
            marker = self.root / 'must-not-exist'
            hostile = args[:-2] + ['touch', str(marker)]
            rejected = subprocess.run(hostile, input=b'', capture_output=True, timeout=15)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(json.loads(rejected.stdout)['status'], 'rejected')
            self.assertFalse(marker.exists())
            known.write_text('[127.0.0.1]:' + str(port) + ' ' + (self.root / 'wrong-host.pub').read_text())
            wrong = subprocess.run(args, input=b'', capture_output=True, timeout=15)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertFalse(wrong.stdout)
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)


if __name__ == '__main__':
    unittest.main(verbosity=2)
