"""Atomic replacement of a native, operator-supplied PAUK TLS directory."""
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import time

FILES = ('fullchain.pem', 'privkey.pem')
VERSION = 'pauk-native-tls-v1'
ROOT = Path('/etc/vpn-platform/tls')
BLOCK = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----')
KEY = re.compile(rb'-----BEGIN ((?:EC |RSA )?PRIVATE KEY)-----\r?\n[A-Za-z0-9+/=\r\n]+-----END \1-----')


def require(ok, message='Unexpected panel certificate state'):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(record):
    return (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()


def openssl(*args, data, trusted=None):
    cmd = ['/usr/bin/openssl', *args]
    fd = None
    try:
        if trusted:
            fd = os.memfd_create('panel-chain')
            with os.fdopen(fd, 'wb', closefd=False) as out:
                out.write(trusted)
                out.seek(0)
            cmd.append('/proc/self/fd/' + str(fd))
        proc = subprocess.run(cmd, input=data, capture_output=True, timeout=12,
                              pass_fds=() if fd is None else (fd,))
        require(proc.returncode == 0, 'Invalid certificate, chain, name or key')
        return proc.stdout
    finally:
        if fd is not None:
            os.close(fd)


def certificates(raw):
    blocks = []
    remaining = raw.strip()
    while remaining:
        m = BLOCK.match(remaining)
        require(m and len(blocks) < 16)
        body = base64.b64decode(b''.join(m[1].split()), validate=True)
        require(body and body not in blocks)
        pem = ssl.DER_cert_to_PEM_cert(body).encode()
        require(openssl('x509', '-outform', 'DER', data=pem) == body)
        blocks.append(body)
        remaining = remaining[m.end():].lstrip()
    require(bool(blocks))
    return blocks


def leaf_info(chain):
    leaf = certificates(chain)[0]
    expiry = openssl('x509', '-noout', '-enddate', data=ssl.DER_cert_to_PEM_cert(leaf).encode())
    when = ssl.cert_time_to_seconds(expiry.decode('ascii').strip().split('=', 1)[1])
    return dict(leaf_sha256=digest(leaf), expires_unix=when,
                remaining_days=int((when-time.time()) // 86400))


def validate(pair, host, min_days=0):
    raw, key = pair
    require(type(min_days) is int and 0 <= min_days <= 3650)
    require(KEY.fullmatch(key.strip()))
    chain = [ssl.DER_cert_to_PEM_cert(b).encode() for b in certificates(raw)]
    pub = openssl('pkey', '-passin', 'pass:', '-pubout', data=key)
    require(pub and pub == openssl('x509', '-noout', '-pubkey', data=chain[0]))
    openssl('x509', '-noout', '-checkend', str(min_days*86400), data=chain[0])
    # Verify both the delivered order and the full path to a system trust anchor.
    for child, parent in zip(chain, chain[1:]):
        openssl('verify', '-partial_chain', '-trusted', data=child, trusted=parent)
    args = ['verify', '-purpose', 'sslserver', '-verify_hostname', host]
    if len(chain) > 1:
        args.append('-untrusted')
    openssl(*args, data=chain[0], trusted=b''.join(chain[1:]))
    return leaf_info(raw)


def inputs(io, cert, key):
    result = []
    for p, modes in ((cert, (0o400, 0o440, 0o444, 0o600, 0o640, 0o644)), (key, (0o400, 0o600))):
        require(p.is_absolute() and p.resolve() == p and ROOT not in p.parents)
        data, mode = io.metadata(p)
        require(mode in modes and 0 < len(data) <= (1 << 20))
        result.append(data)
    return tuple(result)


def exchange(a, b):
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(a), -100, os.fsencode(b), 2):
        raise OSError(ctypes.get_errno(), 'Atomic directory exchange unavailable')


def staged(path, data, mode=0o600):
    # Unnamed temporary inode. A killed writer leaves no incomplete key to clean up.
    fd = os.open(path.parent, os.O_TMPFILE | os.O_RDWR, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as f:
            f.write(data)
            f.flush()
            os.fchmod(fd, mode)
            os.fsync(fd)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.link('/proc/self/fd/' + str(fd), path.name, dst_dir_fd=directory, follow_symlinks=True)
        finally:
            os.close(directory)
    finally:
        os.close(fd)


def identity(path):
    s = path.lstat()
    return [s.st_dev, s.st_ino]


def hashes(pair, files=FILES):
    return {name: digest(raw) for name, raw in zip(files, pair)}


EXIT_STATUS = {'ready': 0, 'backup-required': 2, 'runtime-required': 3, 'renewal-required': 4}


def service_state(unit):
    require(unit in ('nginx.service', 'pauk-commerce.service',
                     'vpn-platform-web.service', 'vpn-platform-control-plane.service'))
    p = subprocess.run(['systemctl', 'show', unit, '--all', '--property=LoadState,ActiveState'],
                       capture_output=True, check=True, timeout=12)
    lines = p.stdout.decode('ascii').splitlines()
    fields = dict(row.split('=', 1) for row in lines)
    require(len(lines) == 2 and fields.get('LoadState') == 'loaded')
    state = fields['ActiveState']
    require(state in ('active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading'))
    return state


def restore_site(reload_site):
    """Validate a paused site on disk without starting a stopped service."""
    state = service_state('nginx.service')
    if state == 'active':
        reload_site()
    else:
        require(state in ('inactive', 'failed'), 'Wait for the Nginx transition to finish')
        subprocess.run(['nginx', '-t'], capture_output=True, check=True, timeout=30)


def pending_action(result, services, days, candidate):
    """Keep the recovery outcome visible when full live checks must wait."""
    require(days in (0, 7))
    due = result['expires_unix'] <= time.time() + days * 86400
    stopped = [unit for unit in ('nginx.service', *services) if service_state(unit) != 'active']
    if stopped:
        return dict(result, status='runtime-required', services_required=stopped, renewal_required=due)
    if due and not candidate:
        return dict(result, status='renewal-required', renewal_required=True)
    return None


class Rotation:
    files = FILES
    modes = dict.fromkeys(FILES, 0o600)
    prefix = '.pauk-panel-tls-'
    operation = VERSION

    def before_reload(self, record, *, forward):
        """Installations with bound receipts update them under the same fence."""

    def resume_commit(self, record):
        # The durable commit follows successful live confirmation. Validate
        # exact on-disk bytes again before clearing the fence. The CLI repeats
        # live confirmation after recovery when the services are running.
        require(self.inspect(record)[0])

    def __init__(self, io, pending, binding, check_site, confirm, *,
                 checkpoint=lambda name: None, root=ROOT):
        self.io, self.pending, self.binding = io, pending, binding
        self.check_site, self.confirm, self.checkpoint = check_site, confirm, checkpoint
        self.live, self.parent = root, root.parent.parent
        self.sync = io.rec.sync
        self.io.rec.parents(self.parent)
        if os.path.lexists(pending.parent):
            self.io.ensure_directory(pending.parent, 0o700)

    def read(self, folder, *, partial=False):
        self.io.ensure_directory(folder, 0o700)
        names = {p.name for p in folder.iterdir()}
        require(names <= set(self.files) and (partial or names == set(self.files)))
        return {name: self.io.metadata(folder/name, mode=self.modes[name])[0] for name in names}

    def pair(self):
        raw = self.read(self.live)
        return tuple(raw[name] for name in self.files)

    def marker(self):
        raw = self.io.metadata(self.pending, mode=0o600)[0]
        record = json.loads(raw)
        require(isinstance(record, dict) and encode(record) == raw)
        require(set(record) == {'operation','binding','phase','nonce','before','after','original','candidate'})
        require(record['operation'] == self.operation and record['binding'] == self.binding)
        require(re.fullmatch('[a-f0-9]{32}', record['nonce']))
        require(record['phase'] in ('preparing','switching','committed'))
        for label in ('before','after'):
            h = record[label]
            require(isinstance(h, dict) and set(h) == set(self.files))
            require(all(re.fullmatch('[a-f0-9]{64}', value) for value in h.values()))
        require(record['before'] != record['after'])
        for label in ('original','candidate'):
            pin = record[label]
            if label == 'candidate' and record['phase'] == 'preparing':
                require(pin is None)
            else:
                require(type(pin) is list and len(pin) == 2 and
                        all(type(i) is int and i >= 0 for i in pin))
        require(record['candidate'] != record['original'])
        return record

    def path(self, record):
        return self.parent/(self.prefix + record['nonce'])

    def guard(self, record):
        require(self.marker() == record)
        self.check_site()

    def inspect(self, record):
        self.guard(record)
        current = hashes(self.pair(), self.files)
        moved = identity(self.live) == record['candidate']
        if moved:
            require(current == record['after'])
        else:
            require(identity(self.live) == record['original'] and current == record['before'])
        committed = record['phase'] == 'committed'
        require(not committed or moved)
        other = self.path(record)
        files = {}
        if os.path.lexists(other):
            files = self.read(other, partial=True)
            pin = record['original'] if moved else record['candidate']
            require(pin is None or pin == identity(other))
            want = record['before'] if moved else record['after']
            require(all(digest(raw) == want[name] for name, raw in files.items()))
        if moved and not committed:
            require(set(files) == set(self.files))
        return moved, files

    def swap(self, record, *, forward):
        moved, files = self.inspect(record)
        require(record['phase'] == 'switching' and moved != forward and set(files) == set(self.files))
        exchange(self.live, self.path(record))
        self.sync(self.live.parent)
        self.sync(self.parent)
        require(self.inspect(record)[0] == forward)

    def cleanup(self, record):
        moved, files = self.inspect(record)
        require(moved == (record['phase'] == 'committed'))
        other = self.path(record)
        for name in self.files:
            if name in files:
                require(self.inspect(record)[1][name] == files[name])
                (other/name).unlink()
                self.sync(other)
                self.checkpoint('removed-' + name)
        self.inspect(record)
        if os.path.lexists(other):
            other.rmdir()
            self.sync(self.parent)
        self.checkpoint('retired')
        self.inspect(record)
        self.pending.unlink()
        self.sync(self.pending.parent)

    def recover(self, *, restore=None):
        record = self.marker()
        moved, _ = self.inspect(record)
        if record['phase'] == 'switching':
            if moved:
                self.swap(record, forward=False)
                self.checkpoint('reverted')
            # A crash just after the reverse exchange also needs a reload.
            # The prior certificate may itself be expired; no trust exception.
            self.before_reload(record, forward=False)
            if restore is None:
                self.io.host.reload()
            else:
                restore(self.io.host.reload)
        if record['phase'] == 'committed':
            self.resume_commit(record)
        self.cleanup(record)
        return 'committed' if record['phase'] == 'committed' else 'rolled-back'

    def apply(self, before, after):
        require(not os.path.lexists(self.pending))
        self.check_site()
        require(self.pair() == before and hashes(before, self.files) != hashes(after, self.files))
        require(self.live.stat().st_dev == self.parent.stat().st_dev)
        self.io.ensure_directory(self.pending.parent, 0o700, create=True)
        record = dict(operation=self.operation, binding=self.binding, phase='preparing',
                      original=identity(self.live), candidate=None, nonce=secrets.token_hex(16),
                      before=hashes(before, self.files), after=hashes(after, self.files))
        other = self.path(record)
        require(not os.path.lexists(other))
        self.io.publish(self.pending, encode(record), 0o600)
        try:
            self.checkpoint('marked')
            other.mkdir(mode=0o700)
            self.sync(self.parent)
            self.inspect(record)
            for name, data in zip(self.files, after):
                staged(other/name, data, self.modes[name])
                self.sync(other)
                self.checkpoint('staged-' + name)
            self.inspect(record)
            switching = dict(record, phase='switching', candidate=identity(other))
            self.io.publish(self.pending, encode(switching), 0o600, previous=encode(record))
            self.checkpoint('prepared')
            self.swap(switching, forward=True)
            self.checkpoint('swapped')
            self.before_reload(switching, forward=True)
            self.io.host.reload()
            self.checkpoint('reloaded')
            self.confirm(after)
            self.checkpoint('confirmed')
            require(self.inspect(switching)[0])
            committed = dict(switching, phase='committed')
            self.io.publish(self.pending, encode(committed), 0o600, previous=encode(switching))
        except Exception:
            self.recover()
            raise
        self.checkpoint('committed')
        self.cleanup(committed)
