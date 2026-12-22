"""Closed public peer validation before any account or service is configured.

The exported bundle hash and SSH host fingerprint must both come from a trusted
operator channel. A self-signature alone does not authenticate a new server.
No DNS lookup, network connection, key import, or persistent write occurs here.
"""
from __future__ import annotations
import base64
import hashlib
import json
import re
from pathlib import Path
import subprocess
import tempfile

LIMIT = 128 * 1024
PURPOSE = 'pauk-vault-peer-v1'
IDENTITY = 'pauk-vault-peer'


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate peer field')
        result[key] = value
    return result


def decode(raw):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= LIMIT:
        raise ValueError('Peer bundle exceeds the closed limit')
    try:
        return json.loads(raw, object_pairs_hook=unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid peer number')))
    except (RecursionError, UnicodeError) as error:
        raise ValueError('Invalid peer JSON encoding or nesting') from error


def fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names):
        raise ValueError('Unexpected public peer fields')


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def crc24(raw):
    value = 0xB704CE
    for byte in raw:
        value ^= byte << 16
        for _ in range(8):
            value <<= 1
            if value & 0x1000000:
                value ^= 0x1864CFB
    return (value & 0xFFFFFF).to_bytes(3, 'big')


def packets(raw):
    """Accept only bounded definite lengths, never recursively unpack content."""
    result, at = [], 0
    while at < len(raw):
        lead = raw[at]
        at += 1
        if not lead & 0x80:
            raise ValueError('Invalid public key packet')
        if lead & 0x40:
            tag = lead & 63
            if at >= len(raw):
                raise ValueError('Truncated public packet')
            length = raw[at]
            at += 1
            if 192 <= length <= 223:
                if at >= len(raw):
                    raise ValueError('Truncated public length')
                length = (length - 192) * 256 + raw[at] + 192
                at += 1
            elif length == 255:
                if at + 4 > len(raw):
                    raise ValueError('Truncated public length')
                length = int.from_bytes(raw[at:at + 4], 'big')
                at += 4
            elif length >= 224:
                raise ValueError('Partial public key packets are not supported')
        else:
            tag, kind = (lead >> 2) & 15, lead & 3
            if kind == 3:
                raise ValueError('Indeterminate public key packet')
            size = 1 << kind
            if at + size > len(raw):
                raise ValueError('Truncated public length')
            length = int.from_bytes(raw[at:at + size], 'big')
            at += size
        if not 1 <= length <= 32768 or at + length > len(raw) or len(result) >= 3:
            raise ValueError('Unsupported public packet size or count')
        result.append((tag, raw[at:at + length]))
        at += length
    return result


def recipient(value, layout, nonce):
    """Check the exact prepared RSA public export without executing a parser.

    Private, compressed, extra-key and subkey packets are rejected. OpenPGP's
    v4 fingerprint is SHA-1 by definition; bundle trust uses SHA-256 separately.
    The real GPG import/encryption tests check the complete self-certification.
    """
    fields(value, {'fingerprint', 'public_key'})
    armor = value['public_key']
    if (not isinstance(armor, str) or len(armor) > 65536 or '\r' in armor
            or not armor.endswith('\n') or not matches(value['fingerprint'], r'[A-F0-9]{40}')):
        raise ValueError('Invalid public recovery key')
    lines = armor.splitlines()
    if (len(lines) < 6 or lines[:2] != ['-----BEGIN PGP PUBLIC KEY BLOCK-----', '']
            or lines[-1] != '-----END PGP PUBLIC KEY BLOCK-----'
            or not matches(lines[-2], r'=[A-Za-z0-9+/]{4}')
            or any(not matches(line, r'[A-Za-z0-9+/]{1,76}={0,2}') for line in lines[2:-2])):
        raise ValueError('Only the prepared public key armor is accepted')
    raw = base64.b64decode(''.join(lines[2:-2]), validate=True)
    if len(raw) > 32768 or base64.b64decode(lines[-2][1:], validate=True) != crc24(raw):
        raise ValueError('Public recovery key checksum differs')
    parts = packets(raw)
    if [tag for tag, _ in parts] != [6, 13, 2]:
        raise ValueError('Only a single public primary recovery key is accepted')
    primary, user, certification = (body for _, body in parts)
    if len(primary) != 397 or primary[0] != 4 or primary[5] != 1:
        raise ValueError('Only prepared RSA3072 v4 keys are supported')
    if (int.from_bytes(primary[6:8], 'big') != 3072 or primary[8] < 128
            or primary[392:394] != b'\x00\x11' or primary[394:] != b'\x01\x00\x01'):
        raise ValueError('Unsupported recovery key parameters')
    if user != ('PAUK ' + layout + ' recovery ' + nonce).encode('ascii'):
        raise ValueError('Recovery key identity differs from the prepared host')
    if len(certification) < 64 or certification[:3] != b'\x04\x13\x01':
        raise ValueError('Missing prepared public key certification')
    fingerprint = hashlib.sha1(b'\x99' + len(primary).to_bytes(2, 'big') + primary).hexdigest().upper()
    if fingerprint != value['fingerprint']:
        raise ValueError('Recovery key fingerprint differs')
    return fingerprint


class Peer:
    def __init__(self, bootstrap):
        self.bootstrap = bootstrap

    def payload(self, value):
        fields(value, {'schema', 'purpose', 'layout', 'nonce', 'host', 'ssh_port', 'host_key',
                       'source_anchor_sha256', 'sender_key', 'recipient'})
        if (type(value['schema']) is not int or value['schema'] != 1 or value['purpose'] != PURPOSE
                or not isinstance(value['layout'], str) or value['layout'] not in {'native', 'commerce'}
                or not matches(value['nonce'], r'[a-f0-9]{48}')
                or not matches(value['source_anchor_sha256'], r'[a-f0-9]{64}')
                or type(value['ssh_port']) is not int or not 1 <= value['ssh_port'] <= 65535):
            raise ValueError('Unsupported public peer identity')
        self.bootstrap.host(value['host'])
        for name in ['host_key', 'sender_key']:
            fields(value[name], {'public_key', 'fingerprint'})
            key = value[name]['public_key']
            if not isinstance(key, str) or len(key) > 256 or self.bootstrap.ssh_public(key.encode()) != value[name]:
                raise ValueError('Public SSH identity differs')
        recipient(value['recipient'], value['layout'], value['nonce'])
        return value

    def validate(self, raw, own, expected_sha256, expected_host_fingerprint):
        # Check the OUT-OF-BAND hash before parsing/importing peer-controlled data.
        if (not matches(expected_sha256, r'[a-f0-9]{64}') or not isinstance(raw, bytes)
                or len(raw) > LIMIT or hashlib.sha256(raw).hexdigest() != expected_sha256):
            raise ValueError('Peer bundle differs from the trusted SHA256')
        if not matches(expected_host_fingerprint, r'SHA256:[A-Za-z0-9+/]{43}'):
            raise ValueError('A trusted Ed25519 SSH host fingerprint is required')
        bundle = decode(raw)
        fields(bundle, {'payload', 'signature_b64'})
        value, local = self.payload(bundle['payload']), self.payload(own)
        if value['host_key']['fingerprint'] != expected_host_fingerprint:
            raise ValueError('Peer SSH host key differs from the trusted fingerprint')
        if (value['layout'] == local['layout'] or value['host'] == local['host']
                or value['host_key'] == local['host_key'] or value['sender_key'] == local['sender_key']
                or value['nonce'] == local['nonce']
                or value['recipient']['fingerprint'] == local['recipient']['fingerprint']):
            raise ValueError('A different host with the opposite layout and its own keys is required')
        encoded = bundle['signature_b64']
        if not isinstance(encoded, str) or len(encoded) > 6000:
            raise ValueError('Invalid public peer signature')
        signature = base64.b64decode(encoded, validate=True)
        if (not signature.startswith(b'-----BEGIN SSH SIGNATURE-----\n') or len(signature) > 4096
                or not signature.endswith(b'-----END SSH SIGNATURE-----\n')):
            raise ValueError('Invalid public peer signature armor')
        # Root-private ephemeral public files; no persistent state or key import.
        with tempfile.TemporaryDirectory(prefix='pauk-vault-peer-', dir='/run') as name:
            directory = Path(name)
            allowed, signed = directory / 'allowed', directory / 'signature'
            allowed.write_text(IDENTITY + ' namespaces="' + self.bootstrap.NAMESPACE + '" '
                               + value['sender_key']['public_key'] + '\n', encoding='ascii')
            signed.write_bytes(signature)
            result = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', str(allowed), '-I', IDENTITY,
                                     '-n', self.bootstrap.NAMESPACE, '-s', str(signed)],
                                    input=self.bootstrap.encoded(value), stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=15,
                                    env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
            if result.returncode:
                raise ValueError('Peer bundle signature was rejected')
        return {'schema': 1, 'purpose': 'pauk-vault-trusted-peer-v1',
                'bundle_sha256': expected_sha256, 'payload': value}
