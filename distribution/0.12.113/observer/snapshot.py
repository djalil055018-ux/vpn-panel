#!/usr/bin/env python3
"""Export an observer database and pending Nginx records as one SQLite file.

Run as the observer account. The caller owns the protected staging parent and
provides a private, worker-owned export directory. No bridge key is needed.
"""
import argparse
from contextlib import closing, ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import tempfile
import time


spec = importlib.util.spec_from_file_location('pauk_activity_service', Path(__file__).with_name('service.py'))
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
common = service.common
MAX_DATABASE = 256 << 20
TIMEOUT = 30


def limits():
    import resource
    for kind, bound in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, MAX_DATABASE),
                        (resource.RLIMIT_AS, 512 << 20), (resource.RLIMIT_CPU, TIMEOUT + 2)):
        soft, hard = resource.getrlimit(kind)
        if soft == resource.RLIM_INFINITY or soft > bound:
            resource.setrlimit(kind, (bound, hard))

    def expired(*_):
        raise TimeoutError()

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(TIMEOUT + 1)


def path_identity(info):
    return info.st_dev, info.st_ino


def check_source(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o640):
        raise ValueError('Unsafe source database')
    for suffix in ('-wal', '-shm', '-journal'):
        try:
            side = path.with_name(path.name + suffix).lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(side.st_mode) or side.st_nlink != 1 or side.st_uid != os.geteuid()
                or side.st_mode & 0o022):
            raise ValueError('Unsafe SQLite sidecar')
    return path_identity(info)


def check_output(path):
    common.canonical(path)
    common.parents(path.parent.parent)
    folder = path.parent.lstat()
    if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid()
            or stat.S_IMODE(folder.st_mode) != 0o700
            or stat.S_IMODE(path.parent.parent.lstat().st_mode) != 0o711):
        raise ValueError('Unsafe export directory')
    if any(os.path.lexists(path.with_name(path.name + suffix)) for suffix in ('', '-wal', '-shm', '-journal')):
        raise FileExistsError()


def accounts(config):
    directory = common.map_directory(config, os.getegid())
    try:
        value = common.document(directory / 'accounts.json', maximum=common.MAX_MAPPING,
                                gid=os.getegid(), modes=(0o640,))
    except FileNotFoundError:
        return {}
    # Unmatched fingerprints survive in observations until the first fresh
    # mapping after recovery. Never bind a new observation using an old map.
    now = time.time()
    try:
        return common.validate_mapping(value, config['tenant_id'], now=now)['accounts']
    except ValueError:
        stamp = value['generated_at']
        if type(stamp) not in (float, int) or not stamp < now:
            raise
        # Only tolerate expiry. A malformed or foreign map is still an error.
        common.validate_mapping(value, config['tenant_id'], now=stamp)
        return {}


def check_database(db, tenant):
    # Use the service's own schema, including the key columns used by UPSERT.
    # Reject unexpected triggers, views or additional tables before replay.
    query = 'SELECT type,name,tbl_name,sql IS NULL FROM sqlite_master ORDER BY name,type'
    with closing(sqlite3.connect(':memory:')) as reference:
        reference.executescript(service.SCHEMA)
        expected = reference.execute(query).fetchall()
        if db.execute(query).fetchall() != expected:
            raise ValueError('Unexpected observer objects')
        for kind, name, _, _ in expected:
            if kind == 'table':
                columns = 'PRAGMA table_xinfo(' + name + ')'
                if db.execute(columns).fetchall() != reference.execute(columns).fetchall():
                    raise ValueError('Unexpected observer columns')
    if db.execute('SELECT singleton,tenant_id FROM identity LIMIT 2').fetchall() != [(1, tenant)]:
        raise ValueError('Observer tenant mismatch')
    started = db.execute("SELECT value FROM meta WHERE key='started_at'").fetchone()
    if not started or type(started[0]) not in (int, float) or not 0 < started[0] <= time.time() + 60:
        raise ValueError('Invalid observer start time')


def log_paths(directory):
    paths = set()
    for path in directory.iterdir():
        if path.name.startswith('events.log'):
            paths.add(path)
            if len(paths) > service.MAX_LOG_FILES:
                raise ValueError('Too many observer logs')
    return paths


def prefix_digest(stream, size):
    stream.seek(0)
    digest = hashlib.sha256()
    while size:
        chunk = stream.read(min(size, 1 << 20))
        if not chunk:
            raise ValueError('Truncated observer log')
        digest.update(chunk)
        size -= len(chunk)
    return digest.digest()


def pin_logs(directory, stack):
    logs = {}
    for path in sorted(log_paths(directory)):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        stream = stack.enter_context(os.fdopen(fd, 'rb'))
        info = os.fstat(fd)
        service.check_event_log(info)
        if info.st_size and os.pread(fd, 1, info.st_size - 1) != b'\n':
            raise ValueError('Incomplete observer log')
        logs[path] = (stream, info, prefix_digest(stream, info.st_size))
    return logs


def resume_position(db, stream, info):
    # Rotation must use rename/create. Offsets follow the original inode.
    saved = db.execute('SELECT position FROM offsets WHERE file=?', ('%d:%d' % path_identity(info),)).fetchone()
    offset = saved[0] if saved else 0
    if type(offset) is not int:
        raise ValueError('Invalid log offset')
    if not 0 < offset <= info.st_size:
        return 0
    size = min(4096, offset)
    tail = os.pread(stream.fileno(), size, offset - size)
    if len(tail) != size or not tail.endswith(b'\n'):
        return 0
    # A truncated file may already have grown past the old offset. If the
    # last complete event at that boundary is missing from this transaction,
    # replay from the beginning. Existing first/last and bindings merge via
    # the service's idempotent UPSERT. This is not a copytruncate guarantee.
    try:
        event = json.loads(tail[:-1].rsplit(b'\n', 1)[-1], object_pairs_hook=common.unique)
    except (ValueError, RecursionError):
        return offset
    if (isinstance(event, dict) and set(event) == {'h', 'n', 'origin', 't'}
            and isinstance(event['h'], str) and common.HEX.fullmatch(event['h'])
            and isinstance(event['n'], str) and (not event['n'] or common.HEX.fullmatch(event['n']))
            and event['origin'] in ('current', 'legacy')
            and type(event['t']) in (int, float) and 0 < event['t'] <= time.time() + 60):
        found = db.execute('''SELECT 1 FROM observations WHERE fingerprint=? AND native=?
                              AND origin=? AND ? BETWEEN first AND last''',
                           (event['h'], event['n'], event['origin'], event['t'])).fetchone()
        if not found:
            return 0
    return offset


def replay(observer, db, logs):
    mapping = accounts(observer.config)
    for stream, info, _ in logs.values():
        stream.seek(resume_position(db, stream, info))
        while stream.tell() < info.st_size:
            line = stream.readline(min(4096, info.st_size - stream.tell()))
            if not line.endswith(b'\n'):
                raise ValueError('Incomplete or oversized log entry')
            try:
                observer.ingest(db, json.loads(line, object_pairs_hook=common.unique), mapping)
            except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
                continue
    # Device/inode pairs only have meaning on the source host.
    db.execute('DELETE FROM offsets')


def check_prefixes(directory, logs):
    for path, (stream, info, digest) in logs.items():
        # Re-read with a fresh file buffer. Appends beyond the captured prefix
        # are fine. Rotation, replacement or edits require another attempt.
        with os.fdopen(os.dup(stream.fileno()), 'rb') as current:
            if prefix_digest(current, info.st_size) != digest:
                raise ValueError('Observer log prefix changed')
        after = path.lstat()
        service.check_event_log(after)
        if path_identity(after) != path_identity(info) or after.st_size < info.st_size:
            raise ValueError('Observer log changed')
    if log_paths(directory) != set(logs):
        raise ValueError('Observer log rotation')


def copy_database(observer, target):
    deadline = time.monotonic() + TIMEOUT

    def progress(*_):
        if time.monotonic() >= deadline:
            raise TimeoutError()

    def configure(db):
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA temp_store=MEMORY')

    source = observer.database
    original = check_source(source)
    with ExitStack() as stack:
        dest = stack.enter_context(closing(sqlite3.connect(target, timeout=1)))
        configure(dest)
        with closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True, timeout=1)) as src:
            configure(src)
            src.execute('PRAGMA query_only=ON')
            # An explicit read transaction holds one WAL view for every backup
            # step, including the offsets corresponding to the saved rows.
            src.execute('BEGIN')
            check_database(src, observer.config['tenant_id'])
            pages = MAX_DATABASE // src.execute('PRAGMA page_size').fetchone()[0]
            if src.execute('PRAGMA page_count').fetchone()[0] > pages:
                raise ValueError('Observer snapshot too large')
            logs = pin_logs(observer.log_directory, stack)
            src.backup(dest, pages=128, progress=progress, sleep=0.05)
        if dest.execute('PRAGMA journal_mode=DELETE').fetchone() != ('delete',):
            raise ValueError('Observer snapshot has a WAL')
        dest.execute('PRAGMA max_page_count=' + str(pages))
        with dest:
            replay(observer, dest, logs)
        check_database(dest, observer.config['tenant_id'])
        if dest.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise ValueError('Invalid observer snapshot')
        check_prefixes(observer.log_directory, logs)
        if check_source(source) != original:
            raise ValueError('Source database replaced')


def export(config_path, output):
    if os.geteuid() == 0:
        raise ValueError('Unprivileged observer required')
    config = common.validate_configuration(common.document(config_path, maximum=16384))
    observer = service.Observer(config, None)
    check_output(output)
    with tempfile.TemporaryDirectory(dir=output.parent) as stage:
        target = Path(stage) / 'snapshot.sqlite3'
        copy_database(observer, target)
        info = target.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= MAX_DATABASE
                or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (os.geteuid(), os.getegid(), 0o600)
                or set(Path(stage).iterdir()) != {target}):
            raise ValueError('Unsafe observer export')
        check_output(output)
        # Publish only a closed, complete database and never overwrite a file.
        os.link(target, output, follow_symlinks=False)


class SilentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError('Invalid options')


def main():
    os.umask(0o077)
    limits()
    parser = SilentParser(allow_abbrev=False, add_help=False)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    export(args.config, args.output)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
