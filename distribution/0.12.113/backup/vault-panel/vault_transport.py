"""Fixed SSH operations and protected local configuration for portable roles."""
from __future__ import annotations
import argparse
import ipaddress
import os
from pathlib import Path
import pwd
import re
import stat


def metadata(path, decode, limit=16384):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError('Vault configuration must be an absolute path')
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Unprotected vault configuration parent')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > limit):
            raise ValueError('Unprotected vault configuration')
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('Vault configuration exceeds limit')
    value = decode(raw)
    if not isinstance(value, dict):
        raise ValueError('Vault configuration must be an object')
    return value


def configuration(default, decode, argv=None):
    parser = argparse.ArgumentParser(description='Installed restricted backup role')
    parser.add_argument('--config', type=Path, default=Path(default))
    return metadata(parser.parse_args(argv).config, decode)


def protected_ssh_inputs(config):
    """The upload/application UID must not replace a host pin or sender key."""
    for name, maximum in [('known_hosts', 65536), ('ssh_key', 16384)]:
        path = Path(config[name])
        if not path.is_absolute():
            raise ValueError('SSH inputs must be absolute')
        for parent in reversed(path.parents):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError('Unprotected SSH input parent')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or info.st_mode & (0o077 if name == 'ssh_key' else 0o022)
                    or not 1 <= info.st_size <= maximum):
                raise ValueError('Unprotected SSH host pin or private identity')
        finally:
            os.close(fd)


def isolated_identities(config):
    accounts = [pwd.getpwnam(config[name]) for name in ['upload_user', 'unseal_user', 'check_user']]
    uids, gids = {account.pw_uid for account in accounts}, {account.pw_gid for account in accounts}
    if 0 in uids or 0 in gids or len(uids) != 3 or len(gids) != 3:
        raise ValueError('Upload, decryption and validation need three separate unprivileged identities')
    for account in accounts:
        groups = set(os.getgrouplist(account.pw_name, account.pw_gid))
        if groups != {account.pw_gid}:
            raise ValueError('Vault identities must have only their own private group')


def host(value):
    if not isinstance(value, str):
        raise ValueError('Invalid SSH peer host')
    try:
        address = ipaddress.ip_address(value)
        if address.version != 4 or str(address) != value:
            raise ValueError('Use a canonical IPv4 or DNS peer')
        return value
    except ValueError:
        if (len(value) > 253 or value != value.lower() or len(value.split('.')) < 2
                or re.fullmatch(r'[0-9.]+', value)
                or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in value.split('.'))):
            raise ValueError('Use a canonical IPv4 or DNS peer') from None
        return value


def ssh_args(config, operation, identifier):
    if (operation not in [['receive-v1'], ['health-v1']]
            and not (isinstance(operation, list) and len(operation) == 2 and operation[0] == 'status-v1'
                     and isinstance(operation[1], str) and identifier.fullmatch(operation[1]))):
        raise ValueError('Only fixed vault operations are permitted')
    address = host(config['remote_host'])
    user = config['remote_user']
    if user not in {'pauk-panel-upload', 'pauk-bot-upload'}:
        raise ValueError('Only a restricted vault upload identity is permitted')
    port = config.get('remote_port', 22)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid SSH peer port')
    for key in ['known_hosts', 'ssh_key']:
        path = config[key]
        if (not isinstance(path, str) or not re.fullmatch(r'/[A-Za-z0-9/._-]+', path)
                or any(part in {'', '.', '..'} for part in path.split('/')[1:])):
            raise ValueError('SSH identity paths must be canonical absolute paths')
    return ['/usr/bin/ssh', '-4', '-F', '/dev/null', '-T', '-p', str(port),
            '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-o', 'ConnectionAttempts=1',
            '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'UserKnownHostsFile=' + config['known_hosts'],
            '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'PasswordAuthentication=no',
            '-o', 'KbdInteractiveAuthentication=no', '-o', 'ClearAllForwardings=yes',
            '-o', 'PermitLocalCommand=no', '-o', 'ProxyCommand=none', '-o', 'ProxyJump=none',
            '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3',
            '-i', config['ssh_key'], user + '@' + address, *operation]
