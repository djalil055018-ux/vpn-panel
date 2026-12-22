"""Convert a detached 0.1.1 observation set as a non-root account.

The caller supplies a byte-for-byte private copy, never the active directory.
Rebuilding by row avoids inheriting schema objects or stale inode positions.
"""
from contextlib import closing
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time

DIST = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('legacy_target', DIST / 'observer/snapshot.py')
snapshot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshot)
service, common = snapshot.service, snapshot.common
TABLES = ('meta', 'offsets', 'identity', 'observations', 'direct')
DB = 'activity.sqlite3'
WAL = DB + '-wal'
MAP = 'accounts.json'


def need(condition):
    if not condition:
        raise ValueError('Legacy history cannot be transferred consistently')


def private(path, directory=False):
    info = path.lstat()
    need(info.st_uid == os.geteuid() and path.absolute() == path.resolve()
         and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600))
    need(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return info


def stream_file(path, maximum, sink=None):
    info = private(path)
    need(info.st_size <= maximum)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
        need(os.path.samestat(info, os.fstat(src.fileno())))
        size = 0
        while chunk := src.read(1 << 20):
            size += len(chunk)
            need(size <= info.st_size)
            digest.update(chunk)
            if sink is not None:
                sink.write(chunk)
        need(size == info.st_size and os.fstat(src.fileno()).st_ctime_ns == info.st_ctime_ns)
    return digest.hexdigest()


def source_files(folder):
    private(folder, True)
    entries = {p.name for p in folder.iterdir()}
    need(entries - {WAL} == {DB, MAP, 'logs'})
    private(folder/'logs', True)
    logs = sorted((folder/'logs').iterdir())
    need(0 < len(logs) <= service.MAX_LOG_FILES and folder/'logs/events.log' in logs)
    paths = {DB: snapshot.MAX_DATABASE, MAP: common.MAX_MAPPING}
    if WAL in entries:
        paths[WAL] = snapshot.MAX_DATABASE
    for p in logs:
        need(re.fullmatch(r'events\.log(?:\.(?:[1-9]|1[0-5]))?', p.name))
        paths['logs/' + p.name] = service.MAX_LOG_BYTES
    return paths


def read_map(raw, tenant, now, *, v2=False):
    obj = json.loads(raw, object_pairs_hook=common.unique)
    if not v2:
        need(isinstance(obj, dict) and set(obj) == {'generated_at', 'tenant_id', 'accounts'})
        obj = dict(obj, purpose=common.MAP_PURPOSE, schema=1)
    stamp = obj['generated_at']
    need(type(stamp) in (float, int) and math.isfinite(stamp) and 0 < stamp <= now + 60)
    # A detached map still establishes provenance after expiry. Only an
    # unexpired one may resolve previously unknown observations.
    value = common.validate_mapping(obj, tenant, now=stamp)
    return value['accounts'], now - stamp <= 180


def valid_time(value, now):
    need(type(value) in (int, float) and math.isfinite(value) and 0 < value <= now + 60)


def account(value):
    need(type(value) is int and 0 < value <= common.MAX_ID)


def origin_times(origin, first, last, now):
    need(origin in ('current', 'legacy'))
    valid_time(first, now)
    valid_time(last, now)
    need(first <= last)


def resolve(h, n, mapping):
    need(isinstance(h, str) and common.HEX.fullmatch(h))
    need(isinstance(n, str) and (not n or common.HEX.fullmatch(n)))
    alias = mapping.get('h:' + h)
    native = mapping.get('n:' + n) if n else None
    need(alias is None or native is None or alias == native)
    return native or alias


def schema(src, tenant, now):
    # The tenant in the older 4-table database cannot be proven from its
    # contents. Never assign its rows based only on a nearby mapping file.
    snapshot.check_database(src, tenant)
    need(src.execute('PRAGMA integrity_check').fetchall() == [('ok',)])
    rows = src.execute('SELECT key,value FROM meta LIMIT 2').fetchall()
    need(len(rows) == 1 and rows[0][0] == 'started_at')
    valid_time(rows[0][1], now)
    for name, pos in src.execute('SELECT file,position FROM offsets'):
        need(isinstance(name, str) and re.fullmatch(r'[0-9]{1,20}:[0-9]{1,20}', name)
             and type(pos) is int and pos >= 0)
    return rows[0][1]


def transfer(src, dest, tenant, mapping, now):
    started = schema(src, tenant, now)
    dest.execute('INSERT INTO identity VALUES (1,?)', (tenant,))
    dest.execute("INSERT INTO meta VALUES ('started_at',?)", (started,))
    for row in src.execute('SELECT account,origin,first,last FROM direct ORDER BY account,origin'):
        client, origin, first, last = row
        account(client)
        origin_times(origin, first, last, now)
        dest.execute('INSERT INTO direct VALUES (?,?,?,?)', row)
    for h, n, origin, first, last, client in src.execute(
            'SELECT fingerprint,native,origin,first,last,account FROM observations ORDER BY fingerprint,native,origin'):
        linked = resolve(h, n, mapping)
        origin_times(origin, first, last, now)
        if client is not None:
            account(client)
            need(linked is None or linked == client)
        dest.execute('INSERT INTO observations VALUES (?,?,?,?,?,?)',
                     (h, n, origin, first, last, client or linked))
    return started


def replay(dest, logs, mapping, now, *, v2=False):
    # The v1 cursor names a device and inode on another filesystem. Replaying
    # each whole bounded log is idempotent under the legacy min/max rules.
    processed = 0
    for path in logs:
        with path.open('rb') as f:
            while line := f.readline(4096):
                need(line.endswith(b'\n'))
                item = json.loads(line, object_pairs_hook=common.unique)
                need(isinstance(item, dict))
                if v2:
                    need(set(item) == {'t', 'h', 'n', 'origin'})
                h, n, origin, when = item['h'], item.get('n', ''), item['origin'], item['t']
                origin_times(origin, when, when, now)
                linked = resolve(h, n, mapping)
                dest.execute('''INSERT INTO observations VALUES (?,?,?,?,?,?)
                    ON CONFLICT(fingerprint,native,origin) DO UPDATE SET
                    first=min(first,excluded.first),last=max(last,excluded.last),
                    account=coalesce(account,excluded.account)''', (h, n, origin, when, when, linked))
                processed += 1
    return processed


def compare(src, dest):
    # A source record can be extended by a log but never shortened or moved.
    for client, origin, a, b in src.execute('SELECT account,origin,first,last FROM direct'):
        need(dest.execute('SELECT first,last FROM direct WHERE account=? AND origin=?',
                          (client, origin)).fetchone() == (a, b))
    for h, n, origin, a, b, client in src.execute(
            'SELECT fingerprint,native,origin,first,last,account FROM observations'):
        stored = dest.execute('SELECT first,last,account FROM observations WHERE fingerprint=? AND native=? AND origin=?',
                              (h, n, origin)).fetchone()
        need(stored and stored[0] <= a <= b <= stored[1] and (client is None or client == stored[2]))


def apply_wal(db, wal):
    # Check framing before SQLite accepts an older, complete prefix. SQLite
    # validates the checksums. Physical frames after a restart may belong to
    # a previous generation, so file length alone is not the commit boundary.
    # https://www.sqlite.org/fileformat2.html#wal_file_format
    with wal.open('rb') as stream:
        header = stream.read(32)
        need(len(header) == 32)
        page = int.from_bytes(header[8:12], 'big')
        need(512 <= page <= 65536 and page & (page-1) == 0)
        slots, partial = divmod(os.fstat(stream.fileno()).st_size-32, 24+page)
        need(slots > 0 and not partial)
        with closing(sqlite3.connect(db, timeout=1)) as copied:
            copied.execute('PRAGMA trusted_schema=OFF')
            need(copied.execute('PRAGMA page_size').fetchone() == (page,))
            status, frames, applied = copied.execute('PRAGMA wal_checkpoint(PASSIVE)').fetchone()
            need(status == 0 and 0 < frames <= slots and applied == frames)
            if frames < slots:
                stream.seek(32 + frames*(24+page) + 8)
                salts = stream.read(8)
                need(len(salts) == 8 and salts != header[16:24])


def _convert(source, target, tenant, now, *, v2=False):
    need(os.geteuid() != 0)
    private(target.parent, True)
    need(source != target.parent and source not in target.parents)
    need(not any(os.path.lexists(target.with_name(target.name+s)) for s in ('', '-wal', '-shm', '-journal')))
    common.identifier(tenant)
    paths = source_files(source)
    need(0 < now <= time.time() + 60)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        work = Path(tmp)
        digests = {}
        # Never let SQLite create a WAL index in the captured source.
        for name, limit in paths.items():
            copy = work/Path(name).name
            with copy.open('xb') as f:
                digests[name] = stream_file(source/name, limit, f)
        mapping, fresh = read_map((work/MAP).read_bytes(), tenant, now, v2=v2)
        db = work/DB
        out = work/'result.sqlite3'
        need(db.stat().st_size > 0)
        if WAL in paths and (work/WAL).stat().st_size:
            apply_wal(db, work/WAL)
        logs = [work/Path(name).name for name in paths if name.startswith('logs/')]
        with closing(sqlite3.connect(db.as_uri()+'?mode=ro', uri=True, timeout=1)) as src, \
                closing(sqlite3.connect(out, timeout=1)) as dest:
            for connection in (src, dest):
                connection.execute('PRAGMA trusted_schema=OFF')
                connection.execute('PRAGMA temp_store=MEMORY')
            src.execute('PRAGMA query_only=ON')
            src.execute('BEGIN')
            dest.execute('PRAGMA journal_mode=DELETE')
            dest.execute('PRAGMA max_page_count='+str(snapshot.MAX_DATABASE//dest.execute('PRAGMA page_size').fetchone()[0]))
            dest.executescript(service.SCHEMA)
            with dest:
                active = mapping if fresh else {}
                started = transfer(src, dest, tenant, active, now)
                replayed = replay(dest, logs, active, now, v2=v2)
            need(schema(dest, tenant, now) == started)
            compare(src, dest)
            counts = {name: dest.execute('SELECT count(*) FROM '+name).fetchone()[0] for name in TABLES}
            need(counts['offsets'] == 0)
        out.chmod(0o600)
        digest = stream_file(out, snapshot.MAX_DATABASE)
        need(source_files(source) == paths)
        need(all(stream_file(source/name, limit) == digests[name] for name, limit in paths.items()))
        result = {'counts': counts, 'database_sha256': digest, 'fresh_map': fresh, 'started_at': started,
                  'input_sha256': hashlib.sha256(json.dumps(digests, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
                  'log_rows': replayed, 'logs': len(logs), 'wal': WAL in paths}
        with out.open('rb') as f:
            os.fsync(f.fileno())
        os.link(out, target, follow_symlinks=False)
        return result


def convert(source, target, tenant, *, as_of=None, v2=False):
    old = os.umask(0o077)
    try:
        return _convert(source, target, tenant, time.time() if as_of is None else as_of, v2=v2)
    except (sqlite3.Error, TypeError, KeyError, ValueError, AttributeError, OverflowError, RecursionError):
        raise ValueError('Check the tenant, complete event logs and the original 0.1.1 database') from None
    finally:
        os.umask(old)


if __name__ == '__main__':
    import sys
    try:
        snapshot.limits()
        need(len(sys.argv) == 5 or (len(sys.argv) == 6 and sys.argv[5] == '--source-v2'))
        print(json.dumps(convert(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3],
                                 as_of=float(sys.argv[4]), v2=len(sys.argv) == 6)))
    except Exception:
        raise SystemExit(1) from None
