"""Capture the native 0.2.0 observer's three state directories for offline return.

Only the original map, SQLite bytes, optional WAL and event files are copied.
The configuration and map ownership marker bind the capture but stay on the
source host. The unprivileged converter handles the map contents and SQLite.
"""
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import stat


def _sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


legacy = _sibling('observer_legacy_inputs')
rec = _sibling('observer_recovery')
MARKER = '.pauk-owner.json'


def _metadata(info, owners, gid, modes):
    rec.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid in owners and info.st_gid == gid
                and stat.S_IMODE(info.st_mode) in modes, 'Unexpected native observer file')
    return legacy._file_id(info)


class Inputs(legacy.Inputs):
    """Reuse the legacy capture lifecycle and checksums for split native inputs."""

    def __init__(self, root, worker, *, nginx_uid):
        self.root = Path(root)
        self.state, self.mapping, self.logs = (self.root / p for p in (rec.DATA, rec.MAP, rec.LOGS))
        self.uid, self.gid, self.nginx_uid = worker.pw_uid, worker.pw_gid, nginx_uid
        rec.require(all(type(i) is int and i > 0 for i in (self.uid, self.gid, nginx_uid))
                    and self.uid != nginx_uid, 'Expected distinct observer and web accounts')
        self._catalog = None
        self._digests = {}

    def _identity(self):
        config_path, marker_path = self.root / rec.CONFIG, self.mapping / MARKER
        config_id = _metadata(config_path.lstat(), (0,), 0, (0o644,))
        marker_id = _metadata(marker_path.lstat(), (0,), self.gid, (0o644,))
        raw, config = rec.configuration(self.root)
        marker = rec.read(marker_path, 1024)
        rec.require(json.loads(marker, object_pairs_hook=rec.unique) == {
            'purpose': 'pauk-subscription-activity-map-directory-v2',
            'nonce': config['nonce'], 'path': str(self.mapping)},
            'The native observer map belongs to a different installation')
        rec.require(config_id == legacy._file_id(config_path.lstat())
                    and marker_id == legacy._file_id(marker_path.lstat()),
                    'Native observer identity changed during capture')
        return config_id, rec.checksum(raw), marker_id, rec.checksum(marker)

    def _state_file(self, name, info):
        rec.require(name in (legacy.DB, legacy.WAL, legacy.SHM), 'Unexpected native database file')
        modes = (0o640,) if name == legacy.DB else (0o600, 0o640)
        return _metadata(info, (self.uid,), self.gid, modes)

    def _inventory(self, stack):
        state = stack.enter_context(legacy._directory(self.state, self.uid, self.gid, {0o750}))
        mapping = stack.enter_context(legacy._directory(self.mapping, 0, self.gid, {0o750}))
        logs = stack.enter_context(legacy._directory(self.logs, 0, self.gid, {0o750, 0o751}))
        rec.parents(self.root / rec.CODE)
        # Rebuilding SQLite's shared-memory index may touch its parent.
        # Map publication and log rotation, even between two reads, invalidate
        # the capture and require a new one.
        identity = (self._identity(), legacy._directory_id(os.fstat(state)),
                    legacy._file_id(os.fstat(mapping)), legacy._file_id(os.fstat(logs)))
        files = {}
        sources = {}
        for folder in (state, mapping, logs):
            with os.scandir(folder) as entries:
                for entry in entries:
                    name = entry.name
                    info = entry.stat(follow_symlinks=False)
                    if folder == state:
                        meta = self._state_file(name, info)
                        if name == legacy.SHM:
                            continue
                        key = name
                    elif folder == mapping:
                        if name == MARKER:
                            rec.require(legacy._file_id(info) == identity[0][2], 'Map identity changed')
                            continue
                        if name == '.lock':
                            # The native publisher keeps this empty flock file
                            # between runs. It is not part of a portable map.
                            _metadata(info, (0,), 0, (0o600,))
                            rec.require(info.st_size == 0, 'Unexpected map lock contents')
                            continue
                        rec.require(name == legacy.MAP, 'Unexpected native map file')
                        meta = _metadata(info, (0,), self.gid, (0o640,))
                        key = name
                    else:
                        rec.require(name in legacy.ROTATIONS, 'Unexpected native event file')
                        meta = _metadata(info, (0, self.nginx_uid), self.gid, (0o640,))
                        key = 'logs/' + name
                    limit = legacy.LOG_LIMIT if folder == logs else legacy.LIMITS[name]
                    rec.require(key not in files and 0 <= info.st_size <= limit
                                and (info.st_size or name not in (legacy.DB, legacy.MAP)),
                                'Unexpected native input size or duplicate')
                    files[key] = meta
                    sources[key] = folder, name
        rec.require({legacy.DB, legacy.MAP, 'logs/' + legacy.EVENT} <= files.keys(),
                    'Missing native observer input')
        return sources, (identity, files)

    def _read(self, target=None):
        rec.require(os.geteuid() == 0, 'Root is required for detached observer staging')
        with ExitStack() as stack:
            sources, catalog = self._inventory(stack)
            output = log_output = None
            if target is None:
                rec.require(catalog == self._catalog, 'Native inputs changed after capture')
            else:
                output = stack.enter_context(legacy._directory(target, 0, 0, {0o700}))
                rec.require(not os.listdir(output), 'Staging directory must be empty')
                os.mkdir('logs', 0o700, dir_fd=output)
                log_output = stack.enter_context(legacy._directory(target / 'logs', 0, 0, {0o700}))
            digests = {}
            for key, metadata in sorted(catalog[1].items()):
                folder, name = sources[key]
                dest = log_output if key.startswith('logs/') else output
                digests[key] = legacy._transfer(folder, name, metadata, dest)
            if output is not None:
                os.fsync(log_output)
                os.fsync(output)
            rec.require(self._inventory(stack)[1] == catalog, 'Native inputs changed during capture')
            return catalog, digests
