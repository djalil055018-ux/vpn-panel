"""Owned portable vault installation and standalone file recovery.

Every installed byte, including this recovery program, is recorded under the
already archived environment directory. No source checkout is needed to repair
lost vault files. This program never restores a database or changes root SSH.
"""
from __future__ import annotations
import argparse
import ast
import base64
import ctypes
from datetime import datetime, timezone
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import tempfile

PURPOSE = 'pauk-portable-vault-pair-v1'
DIRECTORY = 'pauk-portable-vault-directory-v1'
PHASES = {'prepared', 'files', 'keys', 'starting', 'ready'}


class MissingKey(ValueError):
    pass


MODULES = {'panel': {'common.py', 'native.py', 'native_companions.py', 'observer_recovery.py', 'check_bundle.py',
                     'pg_check.py', 'postgres_reference.py', 'receive.py', 'seal.py',
                     'send.py', 'vault_health.py', 'vault_transport.py'},
           'bot': {'common.py', 'check_bundle.py', 'pg_check.py', 'postgres_reference.py',
                   'receive.py', 'seal.py', 'send.py', 'vault_health.py', 'vault_transport.py'}}


def checkpoint(_name):
    """Only isolated tests replace this no-op with a process hard exit."""


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate vault installation field')
        result[key] = value
    return result


def parents(path):
    if not path.is_absolute():
        raise ValueError('An absolute protected path is required')
    for item in [*reversed(path.parents), path]:
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Unprotected vault installation parent')


def read(path, maximum=4 << 20):
    parents(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > maximum):
            raise ValueError('Unprotected vault installation input')
        raw = source.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError('Oversized vault installation input')
    return raw, {'uid': info.st_uid, 'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode)}


def private(path):
    raw, metadata = read(path)
    if metadata != {'uid': 0, 'gid': 0, 'mode': 0o600}:
        raise ValueError('Vault installation journal must be private')
    return json.loads(raw, object_pairs_hook=unique)


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def rename_new(source, target):
    function = ctypes.CDLL(None, use_errno=True).renameat2
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    if function(-100, os.fsencode(source), -100, os.fsencode(target), 1):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def atomic(path, raw, mode=0o600, replace=False):
    parents(path.parent)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.pauk-vault-')
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'wb') as target:
            target.write(raw)
            os.fchmod(target.fileno(), mode)
            target.flush()
            os.fsync(target.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            rename_new(temporary, path)
        sync(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def command(args, *, stdin=None, user=None, timeout=90):
    extra = {}
    if user is not None:
        account = pwd.getpwnam(user)
        if account.pw_uid == 0:
            raise ValueError('A vault worker cannot run as root')
        extra = {'user': account.pw_uid, 'group': account.pw_gid, 'extra_groups': []}
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(args, input=stdin, stdout=output, stderr=subprocess.DEVNULL,
                                timeout=timeout, cwd='/', env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                                                             'LANG': 'C.UTF-8'}, **extra)
        output.seek(0)
        raw = output.read(65537)
    if result.returncode or len(raw) > 65536:
        raise RuntimeError(Path(args[0]).name + ' failed; inspect the same owned vault job')
    return raw


def defaults(layout):
    if layout not in {'native', 'commerce'}:
        raise ValueError('Unknown portable vault layout')
    env = Path('/etc/vpn-platform' if layout == 'native' else '/etc/pauk-commerce')
    own, other = ('panel', 'bot') if layout == 'native' else ('bot', 'panel')
    return {'environment': env, 'journal': env / 'vault-pair.json', 'recover': env / 'vault-recovery.py',
            'own': own, 'other': other, 'prepared': env / 'vault-bootstrap',
            'runtime': Path('/var/lib/pauk-vault-' + layout),
            'vault': Path('/var/backups/pauk-' + other + '-vault'),
            'sysusers': Path('/etc/sysusers.d/pauk-vault-' + layout + '.conf')}


def allowed_files(layout):
    p = defaults(layout)
    result = {str(p['recover']), str(p['sysusers']), str(p['runtime'] / 'ssh/.ssh/authorized_keys')}
    for role in ['panel', 'bot']:
        result |= {'/usr/local/share/pauk-' + role + '-vault/' + name for name in MODULES[role]}
    own, other = p['own'], p['other']
    result |= {'/etc/pauk-' + own + '-vault/' + name for name in ['sender.json', 'known_hosts', 'recipient.asc']}
    result |= {'/etc/pauk-' + other + '-vault/' + name for name in ['receiver.json', 'seal.json', 'allowed_signers']}
    result |= {'/etc/systemd/system/pauk-' + own + '-vault-sync.' + suffix for suffix in ['service', 'timer']}
    result |= {'/etc/systemd/system/pauk-' + other + '-vault-seal.' + suffix for suffix in ['service', 'timer', 'path']}
    return result


def supported_files(layout, files, phase):
    expected = allowed_files(layout)
    if set(files) == expected:
        return True
    # A ready pair from before the portable observer can still check and
    # recover its exact original programs. A new pair missing the verifier
    # must not be interpreted as that generation.
    prefix = '/usr/local/share/pauk-panel-vault/'
    if phase != 'ready' or set(files) != expected - {prefix + 'observer_recovery.py'}:
        return False
    def archived_sha(name):
        return digest(base64.b64decode(files[name]['data_b64'], validate=True))
    return (archived_sha(prefix + 'native_companions.py') ==
            '422de010a0a722715fffd49cca4aba1dcecca81765e9e99904564759cdeedc37'
            and archived_sha(str(defaults(layout)['recover'])) in {
                'e9064e0230b753f24f5fa464f6351bba203bb55b914b0bcf4735b424ce2b5fe6',
                '646b9b8a76090f7dea24c157daa04471a074c90aac844eafa7e7110b3c78f158',
            })


def unit_names(layout):
    return sorted(Path(path).name for path in allowed_files(layout) if path.startswith('/etc/systemd/system/'))


def source_paths(layout):
    p = defaults(layout)
    env = p['environment']
    result = {str(env / name) for name in ['backup-health.json', 'backup-health-install.json', 'vault-setup.json']}
    result |= {str(p['prepared'] / 'keys' / name) for name in ['sender.key', 'sender.key.pub', 'recipient.asc',
                                                              'recovery-secret.asc', 'receipt.json']}
    result |= {str(p['prepared'] / 'peer.json'), '/etc/ssh/ssh_host_ed25519_key.pub'}
    if layout == 'native':
        result |= {'/var/lib/vpn-platform/lifecycle-state.json', '/opt/vpn-platform/bin/control-plane',
                   '/var/lib/vpn-platform/native-backup-isolation.json'}
    else:
        result |= {'/var/lib/pauk-commerce/installation.json', '/etc/pauk-commerce/runtime.json',
                   '/etc/pauk-commerce/backup.json', '/var/lib/pauk-commerce-backup-install.json'}
    return result


def backup_lock(layout, root=Path('/')):
    """Recreate only the native volatile lock after boot, with the same guard.

    Commerce's lock belongs to its persistent backup installation and must
    already exist. Neither case replaces an existing inode or relaxes access.
    """
    if layout not in {'native', 'commerce'} or root.resolve() != root or not root.is_absolute():
        raise ValueError('Unknown backup lock scope')
    relative = 'run/lock/vpn-platform-backup.lock' if layout == 'native' else 'var/lib/pauk-bot-backups/.lock'
    path = root / relative
    for parent in [*reversed(path.parent.parents), path.parent]:
        info = parent.lstat()
        sticky_lock_parent = layout == 'native' and parent == path.parent and info.st_mode & stat.S_ISVTX
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 and not sticky_lock_parent):
            raise ValueError('Unprotected source backup lock parent')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    if layout == 'native':
        flags |= os.O_CREAT
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022):
            raise ValueError('Unprotected source backup lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


class Pair:
    def __init__(self, layout, *, root=Path('/'), execute=command, account=pwd.getpwnam):
        self.layout, self.paths, self.root, self.execute, self.account = layout, defaults(layout), Path(root), execute, account
        if self.root.resolve() != self.root or not self.root.is_absolute():
            raise ValueError('Noncanonical vault installation root')

    def path(self, logical):
        value = Path(logical)
        if not value.is_absolute() or any(part in {'..', '.'} for part in value.parts):
            raise ValueError('Noncanonical vault path')
        return self.root / str(value).lstrip('/')

    def source(self):
        return {name: digest(read(self.path(name), 32 << 20)[0]) for name in sorted(source_paths(self.layout))}

    def verify_source(self, state):
        if state['blueprint']['source_files'] != self.source():
            raise RuntimeError('Source installation or prepared keys changed; an explicit vault transition is required')
        anchor = state['blueprint']['anchor']
        if self.layout == 'native':
            expected = anchor['database_container_id']
            actual = self.execute(['docker', 'inspect', '--format', '{{.Id}} {{.Image}}', 'vpn-platform-postgres']).decode().split()
            if actual != [expected, anchor['database_image_id']]:
                raise RuntimeError('The source database container changed; no vault files were replaced')
        else:
            plan = private(self.path('/etc/pauk-commerce/runtime.json'))
            for expected in plan['services'].values():
                if not isinstance(expected, str) or not re.fullmatch(r'[a-f0-9]{64}', expected):
                    raise ValueError('Unknown installed commerce runtime identity')
                actual = self.execute(['docker', 'inspect', '--format', '{{.Id}}', expected]).decode().strip()
                if actual != expected:
                    raise RuntimeError('An installed commerce container changed; no vault files were replaced')

    def blueprint(self, own, trusted, anchor, release):
        p, role, other = self.paths, self.paths['own'], self.paths['other']
        if (own['layout'] != self.layout or trusted['payload']['layout'] == self.layout
                or trusted.get('purpose') != 'pauk-vault-trusted-peer-v1'
                or not re.fullmatch(r'[a-f0-9]{64}', trusted.get('bundle_sha256', ''))):
            raise ValueError('A previously validated opposite peer is required')
        peer = trusted['payload']
        runtime, vault = p['runtime'], p['vault']
        upload, unseal, checker = 'pauk-' + other + '-upload', 'pauk-vault-unseal', 'pauk-vault-check'
        # Source addresses are supplied separately by the operator because NAT
        # can make the inbound address differ from a prepared DNS destination.
        import ipaddress
        network = ipaddress.IPv4Network(trusted['allow_from'], strict=True)
        if str(network) != trusted['allow_from'] or network.prefixlen < 24:
            raise ValueError('Use a canonical IPv4 source network with prefix24 or narrower')
        files = {}
        def add(path, raw, mode=0o644):
            files[str(path)] = {'data_b64': base64.b64encode(raw).decode(), 'mode': mode}
        backup = release / 'distribution/0.12.113/backup'
        manifest = json.loads(read(backup / 'source-manifest.json')[0])
        expected = {('vault-' + r + '/' + name) for r in MODULES for name in MODULES[r]}
        if (set(manifest['files']) != expected or manifest['version'] != '0.2.3'
                or manifest.get('purpose') != 'versioned-independent-backup-reference'):
            raise ValueError('Unsupported portable vault program set')
        for name, record in manifest['files'].items():
            raw = read(backup / name)[0]
            if record != {'sha256': digest(raw), 'size': len(raw)}:
                raise ValueError('Vault code differs from its release manifest')
            ast.parse(raw)
            r, filename = name.split('/')
            add('/usr/local/share/pauk-' + r[6:] + '-vault/' + filename, raw)
        add(p['recover'], read(Path(__file__).resolve())[0], 0o700)
        owncfg, othercfg = Path('/etc/pauk-' + role + '-vault'), Path('/etc/pauk-' + other + '-vault')
        private_key = p['prepared'] / 'keys/sender.key'
        known = peer['host'] if peer['ssh_port'] == 22 else '[' + peer['host'] + ']:' + str(peer['ssh_port'])
        add(owncfg / 'known_hosts', (known + ' ' + peer['host_key']['public_key'] + '\n').encode(), 0o600)
        add(owncfg / 'recipient.asc', peer['recipient']['public_key'].encode('ascii'))
        sender = {'backup_root': '/var/backups/vpn-platform/managed/control-plane' if role == 'panel' else '/var/lib/pauk-bot-backups',
                  'state': str(runtime / 'sender'), 'gnupg_home': str(runtime / 'public-keys'),
                  'ssh_key': str(private_key), 'known_hosts': str(owncfg / 'known_hosts'),
                  'remote_host': peer['host'], 'remote_port': peer['ssh_port'], 'remote_user': 'pauk-' + role + '-upload',
                  'recipient_fingerprint': peer['recipient']['fingerprint']}
        if role == 'panel':
            sender.update({'native_lock': '/run/lock/vpn-platform-backup.lock', 'database': 'vpn-platform-postgres',
                           'snapshot_runtime': '/run/pauk-vault-' + self.layout + '-send-snapshot',
                           'activity_validator': checker, 'activity_source_user': upload})
        add(owncfg / 'sender.json', encoded(sender), 0o600)
        receiver = {'upload_user': upload, 'incoming': str(vault / 'incoming'), 'status': str(vault / 'status'),
                    'allowed_signers': str(othercfg / 'allowed_signers'), 'health_export': 'portable-v1',
                    'max_incoming_bytes': 2 * 1024**3, 'min_free_bytes': 1024**3}
        sealer = {**receiver, 'unseal_user': unseal, 'check_user': checker,
                  'gnupg_home': str(runtime / 'private-keys'), 'work': str(vault / 'work'),
                  'sealed': str(vault / 'sealed'), 'runtime': '/run/pauk-' + other + '-vault',
                  'snapshot_runtime': '/run/pauk-vault-' + self.layout + '-receive-snapshot',
                  'activity_validator': checker, 'activity_source_user': upload,
                  'max_sealed_bytes': 12 * 1024**3, 'max_daily_bytes': 8 * 1024**3}
        add(othercfg / 'receiver.json', encoded(receiver))
        add(othercfg / 'seal.json', encoded(sealer), 0o600)
        principal = 'pauk-panel-backup' if other == 'panel' else 'pauk-bot-backup'
        namespace = 'pauk-panel-vault-v1' if other == 'panel' else 'pauk-bot-vault-v1'
        add(othercfg / 'allowed_signers', (principal + ' namespaces="' + namespace + '" '
                                         + peer['sender_key']['public_key'] + '\n').encode())
        receive = '/usr/local/share/pauk-' + other + '-vault/receive.py'
        forced = '/usr/bin/python3 -I -B ' + receive + ' --config ' + str(othercfg / 'receiver.json')
        authorized = ('restrict,from="' + str(network) + '",command="' + forced + '" '
                      + peer['sender_key']['public_key'] + '\n')
        add(runtime / 'ssh/.ssh/authorized_keys', authorized.encode())
        sysusers = ('# PAUK portable vault identities\n'
                    + 'u ' + upload + ' - "PAUK vault upload" ' + str(runtime / 'ssh') + ' /bin/sh\n'
                    + 'u ' + unseal + ' - "PAUK vault decryption" /nonexistent /usr/sbin/nologin\n'
                    + 'u ' + checker + ' - "PAUK vault validation" /nonexistent /usr/sbin/nologin\n')
        add(p['sysusers'], sysusers.encode())
        for name, raw in self.units().items():
            add('/etc/systemd/system/' + name, raw)
        directories = {str(runtime): [0o755, 'root', 'root'], str(runtime / 'sender'): [0o700, 'root', 'root'],
                       str(runtime / 'public-keys'): [0o700, 'root', 'root'],
                       str(runtime / 'private-keys'): [0o700, unseal, unseal],
                       str(runtime / 'ssh'): [0o755, 'root', 'root'], str(runtime / 'ssh/.ssh'): [0o755, 'root', 'root'],
                       str(vault): [0o755, 'root', 'root'], str(vault / 'incoming'): [0o700, upload, upload],
                       str(vault / 'status'): [0o750, 'root', upload], str(vault / 'sealed'): [0o700, 'root', 'root'],
                       str(vault / 'work'): [0o700, 'root', 'root']}
        for r in ['panel', 'bot']:
            directories['/usr/local/share/pauk-' + r + '-vault'] = [0o755, 'root', 'root']
            directories['/etc/pauk-' + r + '-vault'] = [0o755, 'root', 'root']
        result = {'layout': self.layout, 'own': own, 'peer': trusted, 'anchor': anchor,
                  'source_files': self.source(), 'files': files, 'directories': directories,
                  'accounts': {upload: [str(runtime / 'ssh'), '/bin/sh'],
                               unseal: ['/nonexistent', '/usr/sbin/nologin'],
                               checker: ['/nonexistent', '/usr/sbin/nologin']}}
        if set(files) != allowed_files(self.layout):
            raise ValueError('Vault recovery file closure differs')
        return result

    def units(self):
        p, own, other = self.paths, self.paths['own'], self.paths['other']
        sender, seal = 'pauk-' + own + '-vault-sync', 'pauk-' + other + '-vault-seal'
        common = ('UMask=0077\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectHome=yes\n'
                  'ProtectSystem=strict\nMemoryMax=1G\nNice=10\nCPUWeight=10\nIOWeight=10\n')
        service = ('# PAUK portable vault v1\n[Unit]\nDescription=PAUK independent encrypted copy\n'
                   'After=network-online.target docker.service\n[Service]\nType=oneshot\n' + common
                   + 'ExecStart=/usr/bin/python3 -I -B /usr/local/share/pauk-' + own
                   + '-vault/send.py --config /etc/pauk-' + own + '-vault/sender.json\n'
                   + 'RuntimeDirectory=pauk-vault-' + self.layout + '-send-snapshot\nRuntimeDirectoryMode=0711\n'
                   + 'ReadWritePaths=' + str(p['runtime']) + ' /run/pauk-vault-' + self.layout + '-send-snapshot /run/lock\n'
                   + 'TimeoutStartSec=1600\nStandardOutput=journal\nStandardError=null\n')
        sealer = ('# PAUK portable vault v1\n[Unit]\nDescription=PAUK independent recovery verification\n'
                  'After=docker.service\n[Service]\nType=oneshot\n' + common
                  + 'ExecStart=/usr/bin/python3 -I -B /usr/local/share/pauk-' + other
                  + '-vault/seal.py --config /etc/pauk-' + other + '-vault/seal.json\n'
                  + 'PrivateNetwork=yes\nRuntimeDirectory=pauk-' + other + '-vault pauk-vault-' + self.layout + '-receive-snapshot\n'
                  + 'RuntimeDirectoryMode=0711\nReadWritePaths=' + str(p['vault']) + ' ' + str(p['runtime'])
                  + ' /run/pauk-' + other + '-vault /run/pauk-vault-' + self.layout + '-receive-snapshot\n'
                  + 'TimeoutStartSec=1200\nStandardOutput=journal\nStandardError=null\n')
        def timer(name, first, interval):
            return ('# PAUK portable vault v1\n[Unit]\nDescription=PAUK vault schedule\n[Timer]\n'
                    + 'OnActiveSec=' + first + '\nOnUnitActiveSec=' + interval
                    + '\nAccuracySec=2s\nUnit=' + name + '.service\n[Install]\nWantedBy=timers.target\n')
        path = ('# PAUK portable vault v1\n[Unit]\nDescription=PAUK encrypted upload arrival\n[Path]\n'
                + 'PathChanged=' + str(p['vault'] / 'incoming') + '\nUnit=' + seal
                + '.service\n[Install]\nWantedBy=multi-user.target\n')
        return {sender + '.service': service.encode(), sender + '.timer': timer(sender, '120s', '300s').encode(),
                seal + '.service': sealer.encode(), seal + '.timer': timer(seal, '30s', '1800s').encode(),
                seal + '.path': path.encode()}

    def load(self):
        state = private(self.path(self.paths['journal']))
        if (set(state) != {'schema', 'purpose', 'nonce', 'phase', 'created_at', 'ready_at', 'blueprint'}
                or type(state['schema']) is not int or state['schema'] != 1 or state['purpose'] != PURPOSE
                or not re.fullmatch(r'[a-f0-9]{48}', state.get('nonce', '')) or state['phase'] not in PHASES):
            raise ValueError('Unknown vault ownership receipt')
        blueprint = state['blueprint']
        if (set(blueprint) != {'layout', 'own', 'peer', 'anchor', 'source_files', 'files', 'directories', 'accounts'}
                or blueprint['layout'] != self.layout
                or not supported_files(self.layout, blueprint['files'], state['phase'])
                or set(blueprint['source_files']) != source_paths(self.layout)):
            raise ValueError('Vault ownership receipt has an unsupported file scope')
        for name, record in blueprint['files'].items():
            if (set(record) != {'data_b64', 'mode'} or type(record['mode']) is not int
                    or record['mode'] not in {0o600, 0o644, 0o700}
                    or len(base64.b64decode(record['data_b64'], validate=True)) > 1 << 20):
                raise ValueError('Invalid archived vault program or setting')
        # Directory/account definitions are checked against a closed derivation,
        # not accepted as arbitrary Root mkdir/chown/user-creation instructions.
        expected_accounts = {'pauk-' + self.paths['other'] + '-upload': [str(self.paths['runtime'] / 'ssh'), '/bin/sh'],
                             'pauk-vault-unseal': ['/nonexistent', '/usr/sbin/nologin'],
                             'pauk-vault-check': ['/nonexistent', '/usr/sbin/nologin']}
        if blueprint['accounts'] != expected_accounts or blueprint['directories'] != self.directory_spec():
            raise ValueError('Vault account/directory scope differs')
        if not all(isinstance(v, str) and re.fullmatch(r'[a-f0-9]{64}', v)
                   for v in blueprint['source_files'].values()):
            raise ValueError('Invalid source installation binding')
        return state

    def directory_spec(self):
        p, upload, unseal = self.paths, 'pauk-' + self.paths['other'] + '-upload', 'pauk-vault-unseal'
        runtime, vault = p['runtime'], p['vault']
        values = {str(runtime): [0o755, 'root', 'root'], str(runtime / 'sender'): [0o700, 'root', 'root'],
                  str(runtime / 'public-keys'): [0o700, 'root', 'root'], str(runtime / 'private-keys'): [0o700, unseal, unseal],
                  str(runtime / 'ssh'): [0o755, 'root', 'root'], str(runtime / 'ssh/.ssh'): [0o755, 'root', 'root'],
                  str(vault): [0o755, 'root', 'root'], str(vault / 'incoming'): [0o700, upload, upload],
                  str(vault / 'status'): [0o750, 'root', upload], str(vault / 'sealed'): [0o700, 'root', 'root'],
                  str(vault / 'work'): [0o700, 'root', 'root']}
        for r in ['panel', 'bot']:
            values['/usr/local/share/pauk-' + r + '-vault'] = [0o755, 'root', 'root']
            values['/etc/pauk-' + r + '-vault'] = [0o755, 'root', 'root']
        return values

    def save(self, state, phase):
        state['phase'] = phase
        atomic(self.path(self.paths['journal']), encoded(state), replace=True)

    def unit(self, name, missing=False):
        path = '/etc/systemd/system/' + name
        if os.path.lexists(self.path(path + '.d')):
            raise RuntimeError('An existing vault unit override was preserved')
        raw = self.execute(['systemctl', 'show', name, '-p', 'LoadState', '-p', 'FragmentPath', '-p', 'DropInPaths'])
        values = dict(line.split('=', 1) for line in raw.decode().splitlines() if '=' in line)
        if missing and values.get('LoadState') == 'not-found':
            return
        if values.get('LoadState') != 'loaded' or values.get('FragmentPath') != path or values.get('DropInPaths'):
            raise RuntimeError('An unrelated loaded vault service was preserved')

    def state(self, blueprint):
        self.verify_source({'blueprint': blueprint})
        journal = self.path(self.paths['journal'])
        if os.path.lexists(journal):
            state = self.load()
            if state['blueprint'] != blueprint:
                raise RuntimeError('An existing vault pair requires its explicit update; its keys were preserved')
            return state
        for name in blueprint['directories']:
            if os.path.lexists(self.path(name)):
                raise RuntimeError('An existing vault directory without this ownership receipt was preserved')
        for name in blueprint['files']:
            if os.path.lexists(self.path(name)):
                raise RuntimeError('An existing vault file without this ownership receipt was preserved')
        for name in blueprint['accounts']:
            try:
                self.account(name)
            except KeyError:
                continue
            raise RuntimeError('An existing vault identity requires explicit adoption; it was preserved')
        for name in unit_names(self.layout):
            self.unit(name, missing=True)
        state = {'schema': 1, 'purpose': PURPOSE, 'nonce': secrets.token_hex(24), 'phase': 'prepared',
                 'created_at': datetime.now(timezone.utc).isoformat(), 'ready_at': None, 'blueprint': blueprint}
        atomic(journal, encoded(state))
        checkpoint('journal-prepared')
        return state

    def marker(self, logical, state):
        return {'purpose': DIRECTORY, 'nonce': state['nonce'], 'path': logical}

    def directory(self, logical, record, state, create=True):
        mode, user, group = record
        uid = 0 if user == 'root' else self.account(user).pw_uid
        gid = 0 if group == 'root' else self.account(group).pw_gid
        path = self.path(logical)
        parents(path.parent)
        # Unprivileged directories live under Root-owned, nonce-bound parents;
        # Root never recursively walks or writes marker files inside them.
        if os.path.lexists(path):
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise RuntimeError('A changed vault directory was preserved')
            actual = (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
            if actual != (uid, gid, mode):
                # A hard exit after NOREPLACE publication but before granting
                # access leaves a Root-private, nonce-marked directory.
                if (not create or actual != (0, 0, 0o700)
                        or private(path / '.pauk-owner.json') != self.marker(logical, state)):
                    raise RuntimeError('A changed vault directory was preserved')
                os.chown(path, uid, gid)
                os.chmod(path, mode)
            if user == 'root' and group == 'root' and private(path / '.pauk-owner.json') != self.marker(logical, state):
                raise RuntimeError('An unowned vault directory was preserved')
            return
        if not create:
            raise FileNotFoundError('An owned vault directory is missing')
        stage = path.parent / ('.pauk-vault-dir-' + state['nonce'][:16] + '-' + digest(logical.encode())[:8])
        if os.path.lexists(stage):
            info = stage.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
                raise RuntimeError('An unknown staged vault directory was preserved')
            entries = list(stage.iterdir())
            if entries and (len(entries) != 1 or entries[0].name != '.pauk-owner.json'
                            or private(entries[0]) != self.marker(logical, state)):
                raise RuntimeError('Unknown staged vault contents were preserved')
        else:
            stage.mkdir(mode=0o700)
            os.chmod(stage, 0o700)
        if not (stage / '.pauk-owner.json').exists():
            atomic(stage / '.pauk-owner.json', encoded(self.marker(logical, state)))
        checkpoint('directory-staged:' + logical)
        rename_new(stage, path)
        sync(path.parent)
        checkpoint('directory-published:' + logical)
        os.chown(path, uid, gid)
        os.chmod(path, mode)
        checkpoint('directory-ready:' + logical)

    def verify_file(self, logical, record):
        raw, metadata = read(self.path(logical))
        if (raw != base64.b64decode(record['data_b64'], validate=True)
                or metadata != {'uid': 0, 'gid': 0, 'mode': record['mode']}):
            raise RuntimeError('A changed vault program or setting was preserved')

    def publish(self, logical, record):
        path = self.path(logical)
        if os.path.lexists(path):
            self.verify_file(logical, record)
            return
        checkpoint('before-publish:' + logical)
        atomic(path, base64.b64decode(record['data_b64'], validate=True), record['mode'])
        checkpoint('file-published:' + logical)

    def accounts(self, state):
        for name, expected in state['blueprint']['accounts'].items():
            value = self.account(name)
            if value.pw_uid == 0 or value.pw_gid == 0 or [value.pw_dir, value.pw_shell] != expected:
                raise RuntimeError('An unrelated vault account was preserved')
        values = [self.account(name) for name in state['blueprint']['accounts']]
        if len({v.pw_uid for v in values}) != 3 or len({v.pw_gid for v in values}) != 3:
            raise RuntimeError('Vault accounts must have distinct unprivileged IDs and groups')
        if self.root == Path('/'):
            for value in values:
                if set(os.getgrouplist(value.pw_name, value.pw_gid)) != {value.pw_gid}:
                    raise RuntimeError('A vault account has additional access groups; it was preserved')

    def keyring(self, home, fingerprint, raw=None, user=None):
        physical = self.path(home)
        args = ['gpg', '--no-options', '--homedir', str(physical), '--batch', '--no-tty',
                '--pinentry-mode', 'loopback', '--passphrase', '']
        # Import runs as the eventual key owner with private data only in stdin.
        # Root never follows or edits files inside an unseal-owned keyring.
        if user:
            self.execute(['gpgconf', '--homedir', str(physical), '--launch', 'gpg-agent'], user=user)
        try:
            listed = self.execute(args + ['--with-colons', '--list-secret-keys' if user else '--list-keys'], user=user)
            found = [line.split(':')[9] for line in listed.decode().splitlines() if line.startswith('fpr:')]
            if found and found != [fingerprint]:
                raise ValueError('An unrelated operational keyring was preserved')
            if not found and raw is not None:
                self.execute(args + ['--import'], stdin=raw, user=user)
                listed = self.execute(args + ['--with-colons', '--list-secret-keys' if user else '--list-keys'], user=user)
                found = [line.split(':')[9] for line in listed.decode().splitlines() if line.startswith('fpr:')]
            if found != [fingerprint]:
                raise MissingKey('An operational recovery key is missing; use its owned recovery')
        finally:
            self.execute(['gpgconf', '--homedir', str(physical), '--kill', 'gpg-agent'], user=user)

    def known(self, state, missing=False):
        self.verify_source(state)
        for name, record in state['blueprint']['files'].items():
            if missing and not os.path.lexists(self.path(name)):
                continue
            self.verify_file(name, record)

    def keys_present(self):
        # A readiness check must not launch/kill an agent that an existing
        # sealer is using. Only bounded file metadata is inspected here; the
        # transfer itself proves that decryption and restoration really work.
        program = '''import os,stat,sys
from pathlib import Path
home=Path(sys.argv[1]); secret=sys.argv[2]=='secret'
def regular(path):
 try:
  item=path.lstat()
  return stat.S_ISREG(item.st_mode) and item.st_uid==os.geteuid() and 0<item.st_size<1048576
 except OSError:return False
ok=regular(home/'pubring.kbx')
if secret:
 try:
  parent=home/'private-keys-v1.d'; meta=parent.lstat()
  names=os.listdir(parent) if stat.S_ISDIR(meta.st_mode) and meta.st_uid==os.geteuid() else []
  ok=ok and len(names)<=128 and any(name.endswith('.key') and regular(parent/name) for name in names)
 except OSError:ok=False
print('present' if ok else 'missing')
'''
        root = self.paths['runtime']
        for home, kind, user in [(root / 'public-keys', 'public', None),
                                 (root / 'private-keys', 'secret', 'pauk-vault-unseal')]:
            value = self.execute(['/usr/bin/python3', '-I', '-c', program, str(self.path(home)), kind], user=user)
            if value != b'present\n':
                raise MissingKey('Operational key files are missing; use the installed owned recovery')

    def activate(self, state):
        self.execute(['systemctl', 'daemon-reload'])
        for name in unit_names(self.layout):
            self.unit(name)
        for suffix in ['.path', '.timer']:
            self.execute(['systemctl', 'enable', '--now', 'pauk-' + self.paths['other'] + '-vault-seal' + suffix])
        self.execute(['systemctl', 'enable', '--now', 'pauk-' + self.paths['own'] + '-vault-sync.timer'])

    def apply(self, state, recovery=False):
        self.known(state, missing=True)
        blueprint = state['blueprint']
        # /etc/sysusers.d is optional on a minimal Ubuntu installation. This
        # shared system directory is created only if absent; existing system
        # permissions are checked, never relaxed or taken over.
        shared = self.path('/etc/sysusers.d')
        parents(shared.parent)
        if not os.path.lexists(shared):
            try:
                shared.mkdir(mode=0o755)
            except FileExistsError:
                pass
            else:
                os.chmod(shared, 0o755)
        parents(shared)
        # Protected roots precede sysusers and all account-owned directories.
        for name, record in sorted(blueprint['directories'].items(), key=lambda item: (len(Path(item[0]).parts), item[0])):
            if record[1:] == ['root', 'root']:
                # Child Root directories below an as-yet missing group directory
                # are not part of the closed layout.
                self.directory(name, record, state)
        self.publish(str(self.paths['sysusers']), blueprint['files'][str(self.paths['sysusers'])])
        self.execute(['systemd-sysusers', str(self.path(self.paths['sysusers']))])
        self.accounts(state)
        checkpoint('accounts-ready')
        for name, record in blueprint['directories'].items():
            if record[1:] != ['root', 'root']:
                self.directory(name, record, state)
        for name, record in blueprint['files'].items():
            self.publish(name, record)
        if not recovery:
            self.save(state, 'files')
        checkpoint('files-ready')
        own, peer = blueprint['own'], blueprint['peer']['payload']
        root = self.paths['runtime']
        self.keyring(root / 'public-keys', peer['recipient']['fingerprint'], peer['recipient']['public_key'].encode('ascii'))
        secret = read(self.path(self.paths['prepared'] / 'keys/recovery-secret.asc'), 65536)[0]
        self.keyring(root / 'private-keys', own['recipient']['fingerprint'], secret, 'pauk-vault-unseal')
        if not recovery:
            self.save(state, 'keys')
        checkpoint('keys-ready')
        if not recovery:
            self.save(state, 'starting')
        self.activate(state)
        checkpoint('units-started')
        if not recovery:
            state['ready_at'] = datetime.now(timezone.utc).isoformat()
            self.save(state, 'ready')
        checkpoint('journal-ready')

    def refresh_unfinished_recovery(self, blueprint):
        state = self.load()
        self.known(state, missing=True)
        if state['blueprint'] == blueprint:
            return
        name = str(self.paths['recover'])
        candidate = json.loads(json.dumps(blueprint))
        candidate['files'][name] = state['blueprint']['files'][name]
        if (state['phase'] != 'prepared' or state['ready_at'] is not None or os.path.lexists(self.path(name))
                or candidate != state['blueprint']):
            raise RuntimeError('Only an unpublished recovery program in a prepared installation can be explicitly refreshed')
        ast.parse(base64.b64decode(blueprint['files'][name]['data_b64'], validate=True))
        old = read(self.path(self.paths['journal']))[0]
        audit = self.path(self.paths['environment'] / ('vault-pair-before-refresh-' + digest(old)[:16] + '.json'))
        if os.path.lexists(audit):
            if read(audit)[0] != old:
                raise RuntimeError('An unrelated recovery-refresh audit file was preserved')
        else:
            atomic(audit, old)
        checkpoint('refresh-audit-published')
        state['blueprint']['files'][name] = blueprint['files'][name]
        self.save(state, 'prepared')
        checkpoint('unfinished-recovery-refreshed')

    def install(self, blueprint, refresh_unfinished=False):
        if refresh_unfinished and os.path.lexists(self.path(self.paths['journal'])):
            self.refresh_unfinished_recovery(blueprint)
        state = self.state(blueprint)
        ready = state['phase'] == 'ready'
        if ready:
            self.check()
        else:
            self.apply(state)
        return {'status': 'configured', 'layout': self.layout, 'already_configured': ready,
                'services_activated': True, 'peer_connected': False, 'independent_copy_verified': False}

    def check(self):
        state = self.load()
        if state['phase'] != 'ready':
            raise RuntimeError('Vault configuration is unfinished; resume the same pair command')
        self.known(state)
        self.accounts(state)
        for name, record in state['blueprint']['directories'].items():
            self.directory(name, record, state, create=False)
        for name in unit_names(self.layout):
            self.unit(name)
        self.keys_present()
        return state

    def recover(self):
        state = self.load()
        if state['phase'] != 'ready':
            raise RuntimeError('Use the original pair command to resume its unfinished installation')
        self.known(state, missing=True)
        # A second recovery call is a check and preserves a deliberate pause.
        # Unknown edits are rejected above instead of triggering reinstallation.
        complete = all(os.path.lexists(self.path(name)) for name in state['blueprint']['files'])
        complete = complete and all(os.path.lexists(self.path(name)) for name in state['blueprint']['directories'])
        if complete:
            try:
                self.check()
            except MissingKey:
                # An absent operational key can be recovered from the archived
                # prepared export; an unrelated key raises ValueError instead.
                pass
            else:
                return {'status': 'configured', 'layout': self.layout, 'recovered': False,
                        'peer_connected': False, 'independent_copy_verified': False}
        # Do not interrupt an existing transfer/restore job just to observe or
        # repair another file. The caller should inspect that same job first.
        for role, operation in [(self.paths['own'], 'sync'), (self.paths['other'], 'seal')]:
            unit = 'pauk-' + role + '-vault-' + operation + '.service'
            pid = self.execute(['systemctl', 'show', unit, '-p', 'MainPID', '--value']).strip()
            if pid not in {b'0', b''}:
                raise RuntimeError('An owned vault job is still running; inspect the same job before recovery')
        self.apply(state, recovery=True)
        self.check()
        return {'status': 'configured', 'layout': self.layout, 'recovered': True,
                'peer_connected': False, 'independent_copy_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--layout', choices=['native', 'commerce'], required=True)
    parser.add_argument('--recover', action='store_true')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo')
    os.umask(0o077)
    lock = os.open('/run/lock/pauk-vault-pair.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(lock)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError('Unprotected vault operation lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        worker = Pair(args.layout)
        pending = '/var/lib/vpn-platform/web-write-boundary/pending.json' if args.layout == 'native' else '/var/lib/pauk-commerce-maintenance/pending.json'
        if os.path.lexists(pending):
            raise RuntimeError('Another durable panel operation is pending; its marker was preserved')
        source_fd = backup_lock(args.layout)
        try:
            result = worker.recover() if args.recover else {'status': 'configured', 'layout': args.layout,
                                                           'ready_at': worker.check()['ready_at']}
        finally:
            os.close(source_fd)
        print(json.dumps(result))
    finally:
        os.close(lock)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from None
