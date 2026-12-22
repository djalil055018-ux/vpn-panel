"""Pin stopped 0.1.1 observer inputs for detached, unprivileged conversion.

The caller stops the writers, provides a new private staging directory and
discards it on any error. Root copies bytes only. SQLite rebuilds its shared
memory index from the copied database and WAL in the converter's workspace.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pwd


STATE = Path('var/lib/pauk-subscription-activity')
LOGS = Path('var/log/pauk-subscription-activity')
DB = 'activity.sqlite3'
MAP = 'accounts.json'
WAL = DB + '-wal'
SHM = DB + '-shm'
EVENT = 'events.log'
ROTATIONS = {EVENT, *(EVENT + '.' + str(i) for i in range(1, 16))}
LIMITS = {DB: 256 << 20, WAL: 256 << 20, MAP: 16 << 20}
LOG_LIMIT = 64 << 20


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _directory_id(info):
    return info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode


def _file_id(info):
    return (*_directory_id(info), info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _protected(info, log_parent):
    if info.st_uid != 0:
        return False
    mode = stat.S_IMODE(info.st_mode)
    if not mode & 0o022:
        return True
    if log_parent and mode == 0o775:
        import grp
        try:
            return info.st_gid == grp.getgrnam('syslog').gr_gid
        except KeyError:
            pass
    return False


@contextmanager
def _directory(path, uid, gid, modes, *, logs=False):
    """Walk beneath pinned directory descriptors, never through links."""
    _require(path.anchor == '/' and len(path.parts) > 1 and '..' not in path.parts,
             'Expected an absolute observer path')
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for index, name in enumerate(path.parts[1:], 1):
            _require(_protected(os.fstat(fd), logs and index == len(path.parts) - 1),
                     'Unexpected observer parent directory')
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        _require((info.st_uid, info.st_gid) == (uid, gid)
                 and stat.S_IMODE(info.st_mode) in modes, 'Unexpected observer directory')
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _destination(directory, name):
    if directory is None:
        yield None
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=directory), 'wb') as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and info.st_uid == info.st_gid == 0, 'Unexpected staging file')
        os.fchmod(stream.fileno(), 0o600)
        yield stream
        stream.flush()
        os.fsync(stream.fileno())


def _transfer(directory, name, before, destination):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
    fd = os.open(name, flags, dir_fd=directory)
    try:
        info = os.fstat(fd)
        _require(_file_id(info) == before, 'Observer input replaced before copying')
        digest = hashlib.sha256()
        remaining = info.st_size
        with _destination(destination, name) as output:
            while remaining:
                data = os.read(fd, min(remaining, 1 << 20))
                _require(data, 'Observer input was truncated')
                digest.update(data)
                if output is not None:
                    output.write(data)
                remaining -= len(data)
            _require(not os.read(fd, 1) and _file_id(os.fstat(fd)) == before,
                     'Observer input changed during copying')
        return digest.hexdigest()
    finally:
        os.close(fd)


class Inputs:
    """One capture and any number of fresh source comparisons."""

    def __init__(self, state: Path, logs: Path, worker: pwd.struct_passwd, *, nginx_uid: int):
        state, logs = Path(state), Path(logs)
        _require(state.is_absolute() and len(state.parts) >= 4
                 and state == state.parents[2] / STATE and logs == state.parents[2] / LOGS,
                 'Expected the original observer directory pair')
        self.state, self.logs = state, logs
        self.uid, self.gid, self.nginx_uid = worker.pw_uid, worker.pw_gid, nginx_uid
        _require(all(type(n) is int and n > 0 for n in (self.uid, self.gid, nginx_uid))
                 and self.uid != nginx_uid, 'Expected distinct observer and web accounts')
        self._catalog = None
        self._digests = {}

    @property
    def digests(self) -> dict[str, str]:
        return self._digests.copy()

    def _inventory(self, stack):
        state = stack.enter_context(_directory(self.state, self.uid, self.gid, {0o750}))
        logs = stack.enter_context(_directory(self.logs, 0, self.gid, {0o750, 0o751}, logs=True))
        # A rebuilt shared memory index may change state directory times.
        # Log directory times additionally fence rotation of the event files.
        directories = _directory_id(os.fstat(state)), _file_id(os.fstat(logs))
        files = {}
        for directory in (state, logs):
            with os.scandir(directory) as entries:
                for entry in entries:
                    name = entry.name
                    if directory == logs:
                        _require(name in ROTATIONS, 'Unexpected event file or rotation')
                        key = 'logs/' + name
                        owners, modes, limit = (0, self.nginx_uid), (0o640,), LOG_LIMIT
                    else:
                        _require(name in LIMITS or name == SHM, 'Unexpected observer state file')
                        key = name
                        owners = (0,) if name == MAP else (self.uid,)
                        modes = (0o600, 0o640) if name in (WAL, SHM) else (0o640,)
                        limit = LIMITS.get(name)
                    info = entry.stat(follow_symlinks=False)
                    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                             and info.st_uid in owners and info.st_gid == self.gid
                             and stat.S_IMODE(info.st_mode) in modes, 'Unexpected observer input')
                    if name == SHM:
                        continue
                    _require(key not in files and 0 <= info.st_size <= limit
                             and (info.st_size or name not in (DB, MAP)),
                             'Unexpected observer input size or duplicate')
                    files[key] = _file_id(info)
        _require({DB, MAP, 'logs/' + EVENT} <= files.keys(), 'Missing observer input')
        return state, logs, (directories, files)

    def _read(self, target=None):
        _require(os.geteuid() == 0, 'Root is required for detached observer staging')
        with ExitStack() as stack:
            state, logs, catalog = self._inventory(stack)
            output = log_output = None
            if target is not None:
                output = stack.enter_context(_directory(target, 0, 0, {0o700}))
                with os.scandir(output) as entries:
                    _require(next(entries, None) is None, 'Staging directory must be empty')
                os.mkdir('logs', 0o700, dir_fd=output)
                log_output = stack.enter_context(_directory(target / 'logs', 0, 0, {0o700}))
            else:
                _require(catalog == self._catalog, 'Observer inputs changed after capture')
            digests = {}
            for key, metadata in sorted(catalog[1].items()):
                if key.startswith('logs/'):
                    digests[key] = _transfer(logs, key[5:], metadata, log_output)
                else:
                    digests[key] = _transfer(state, key, metadata, output)
            if output is not None:
                os.fsync(log_output)
                os.fsync(output)
            # Reopen both paths from the filesystem root. Reading a pinned fd
            # alone would miss a directory rename or a replacement of its leaf.
            _require(self._inventory(stack)[2] == catalog, 'Observer files changed or logs rotated')
            return catalog, digests

    def capture(self, target: Path) -> str:
        _require(self._catalog is None, 'Observer inputs already captured')
        self._catalog, self._digests = self._read(Path(target))
        raw = json.dumps(self._digests, sort_keys=True, separators=(',', ':')).encode()
        return hashlib.sha256(raw).hexdigest()

    def confirm(self) -> None:
        _require(self._catalog is not None, 'Capture observer inputs before confirmation')
        _, digests = self._read()
        _require(digests == self._digests, 'Observer input bytes changed after capture')
