"""Load the M29 companion and reconstruct both pre-observer releases as test data.

Read source bytes from this checkout. Never import or execute the archived
programs. A source change that affects a fixture requires a reviewed update.
"""
import hashlib
from pathlib import Path


RELEASE = Path(__file__).resolve().parents[1] / 'distribution/0.12.113'
EXPECTED = {
    'vault-e906.py': 'e9064e0230b753f24f5fa464f6351bba203bb55b914b0bcf4735b424ce2b5fe6',
    'vault-646b.py': '646b9b8a76090f7dea24c157daa04471a074c90aac844eafa7e7110b3c78f158',
    'native_companions.py': '422de010a0a722715fffd49cca4aba1dcecca81765e9e99904564759cdeedc37',
}


def _remove(data, start, stop):
    offset = data.index(start)
    return data[:offset] + data[data.index(stop, offset):]


def historical() -> bytes:
    """Return only the pinned M29 snapshot reader, strictly as fixture bytes."""
    raw = (RELEASE / 'support/historical/native_companions-ef49.py').read_bytes()
    if hashlib.sha256(raw).hexdigest() != 'ef49bf5070dcc1235a93b4a3d5b6813f8603bdf867a7425bf771d766a917c0d9':
        raise ValueError('Historical native companion fixture differs from the M29 release')
    return raw


def fixtures() -> dict[str, bytes]:
    """Return all three files only if every historical SHA-256 matches."""
    pair = (RELEASE / 'support/vault_pair.py').read_bytes().replace(b'\r\n', b'\n')
    # The M31 verifier differs from the observer source used by the original pair.
    companion = historical()

    # The 34-file pair accepted one exact layout before observer 0.2.0.
    cold = _remove(pair, b'def supported_files(', b'def unit_names(')
    cold = cold.replace(b"'observer_recovery.py', ", b'', 1)
    cold = cold.replace(b"\n                or not supported_files(self.layout, blueprint['files'], state['phase'])",
                        b" or set(blueprint['files']) != allowed_files(self.layout)", 1)

    # The first revision still acquired the backup lock inline.
    original = _remove(cold, b'def backup_lock(', b'class Pair:')
    original = original.replace(b'        source_fd = backup_lock(args.layout)\n        try:\n', b"""\
        source = '/run/lock/vpn-platform-backup.lock' if args.layout == 'native' else '/var/lib/pauk-bot-backups/.lock'
        source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(source_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022:
                raise ValueError('Unprotected source backup lock')
            fcntl.flock(source_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
""", 1)

    # Both revisions shared the same original snapshot reader.
    companion = companion.replace(b'import importlib.util\n', b'', 1)
    companion = _remove(companion, b'V2_DATABASE = ', b'SYSUSERS_MEMBER = ')
    companion = _remove(companion, b'    if expected is not None and not isinstance(expected, dict):',
                        b'    with tarfile.open(archive_path, ')
    companion = _remove(companion, b'        if portable:\n', b'        if expected is None:\n')
    result = {'vault-e906.py': original, 'vault-646b.py': cold, 'native_companions.py': companion}
    for name, digest in EXPECTED.items():
        if hashlib.sha256(result[name]).hexdigest() != digest:
            raise ValueError(f'Cannot reconstruct exact historical fixture: {name}')
    return result
