"""Seed a first 0.2.0 installation from a pinned, detached 0.1.1 export.

A worker-owned database is never overwritten. Only the original receipt
hash and source hash, supplied together, select the export.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

PIN = re.compile(r'[0-9a-f]{64}\.[0-9a-f]{64}')
COMPATIBLE = r'''
import json,os,resource,sqlite3,sys
from pathlib import Path
from contextlib import closing
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_FSIZE,(4096,4096))
resource.setrlimit(resource.RLIMIT_AS,(384<<20,384<<20))
resource.setrlimit(resource.RLIMIT_CPU,(20,20))
if os.geteuid()==0:raise ValueError()
mapping=json.loads(Path(sys.argv[2]).read_bytes())
with closing(sqlite3.connect(Path(sys.argv[1]).as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
    db.execute('PRAGMA trusted_schema=OFF')
    if db.execute("SELECT value FROM meta WHERE key='started_at'").fetchall()!=[(float(sys.argv[3]),)]:
        raise ValueError()
    for alias,native,account in db.execute("SELECT fingerprint,native,account FROM observations"):
        ids={v for v in (account,mapping.get('h:'+alias),mapping.get('n:'+native)) if v is not None}
        if len(ids)>1:raise ValueError()
print('consistent')
'''


def need(value):
    if not value:
        raise ValueError('The selected history does not match this installation')


class History:
    def __init__(self, selection, recovery, staging, mapper, *, root=Path('/'),
                 source_user=None, validator=None):
        self.selection, self.rec, self.staging = selection, recovery, staging
        self.mapper, self.root = mapper, root
        self.users = (source_user or recovery.USER, validator or recovery.CHECKER)

    def source(self, pin, tenant):
        need(isinstance(pin, str) and PIN.fullmatch(pin))
        rec = self.rec
        key, expected = pin.split('.')
        parent = self.root/self.staging.OUTPUT
        rec.parents(parent)
        need(stat.S_IMODE(parent.stat().st_mode) == 0o700 and parent.stat().st_gid == 0)
        folder = parent/key
        raw = rec.read(folder/self.staging.NOTE, 4096)
        need(rec.checksum(raw) == expected)
        note = json.loads(raw, object_pairs_hook=rec.unique)
        need(note['schema'] == 1 and note['purpose'] == 'pauk-legacy-observer-stage'
             and note['version'] == rec.VERSION and note['source'] == '0.1.1'
             and note['input_sha256'] == key and note['tenant_id'] == tenant)
        need(type(note['started_at']) in (int,float) and 0 < note['started_at'] <= time.time()+60)
        self.staging.saved(folder, note, rec)
        return folder/self.staging.DB, note

    def plan(self, tenant, doc):
        previous = doc.get('legacy_history') if doc else None
        if doc is None:
            if self.selection is None:
                # A failed first check may precede the installation receipt.
                # Retrying without the pin must not start an empty history.
                if os.path.lexists(self.root/self.staging.OUTPUT):
                    raise ValueError('Specify the staged legacy history for this first installation')
                return None
            _, note = self.source(self.selection, tenant)
            return {'pin':self.selection, 'started_at':note['started_at']}
        if previous is None:
            need(self.selection is None and doc['phase'] != 'history')
            return None
        need(set(previous) == {'pin','started_at'} and PIN.fullmatch(previous['pin']))
        need(self.selection is None or self.selection == previous['pin'])
        need(type(previous['started_at']) in (int,float) and 0 < previous['started_at'] <= time.time()+60)
        if doc['phase'] in ('prepared','files','identities','history'):
            _, note = self.source(previous['pin'], tenant)
            need(note['started_at'] == previous['started_at'])
        return previous

    def accept_file(self, owner, *, digest=None):
        rec = self.rec
        dest = self.root/rec.DATABASE
        rec.parents(dest.parent.parent)
        d = dest.parent.lstat()
        need(stat.S_ISDIR(d.st_mode) and d.st_uid == owner.pw_uid
             and d.st_gid == owner.pw_gid and stat.S_IMODE(d.st_mode) == 0o750)
        with rec.regular(dest, rec.LIMIT, uid=owner.pw_uid) as stream:
            info = os.fstat(stream.fileno())
            need(info.st_gid == owner.pw_gid and stat.S_IMODE(info.st_mode) == 0o640)
            if digest is not None:
                need(set(dest.parent.iterdir()) == {dest})
                h = hashlib.sha256()
                while chunk := stream.read(1 << 20):
                    h.update(chunk)
                need(h.hexdigest() == digest and os.fstat(stream.fileno()).st_ctime_ns == info.st_ctime_ns)

    def install(self, record, tenant, owner, host, rename_new):
        rec = self.rec
        worker, checker = rec.identities(*self.users)
        need(worker.pw_uid == owner.pw_uid and worker.pw_gid == owner.pw_gid)
        path, note = self.source(record['pin'], tenant)
        need(note['started_at'] == record['started_at'])
        _, config = rec.configuration(self.root)
        need(config['tenant_id'] == tenant)
        # Compare imported account references against the destination's
        # active PostgreSQL mapping before the new observer can start.
        self.mapper.refresh(config, host.pg, owner.pw_gid)
        accounts = self.mapper.common.mapping(config, owner.pw_gid)['accounts']
        with rec.temporary(self.root/self.staging.SCRATCH) as job:
            copy = job/'verified.sqlite3'
            with rec.regular(path,rec.LIMIT) as stream, copy.open('xb') as out:
                digest = rec.copy(stream,out,os.fstat(stream.fileno()).st_size)
                need(digest == note['database_sha256'])
                out.flush()
                os.fsync(out.fileno())
            need(rec.validate(copy, tenant, checker) == note['counts'])
            checks = job/'map.json'
            rec.new_root_file(checks, json.dumps(accounts,separators=(',',':')).encode(), checker.pw_gid, 0o640)
            need(rec.run(checker,[job,'-c',COMPATIBLE,str(copy),str(checks),str(note['started_at'])],30).strip()
                 == b'consistent')
            dest = self.root/rec.DATABASE
            folder = dest.parent
            rec.parents(folder.parent)
            d = folder.lstat()
            need(stat.S_ISDIR(d.st_mode) and d.st_uid == owner.pw_uid and
                 d.st_gid == owner.pw_gid and stat.S_IMODE(d.st_mode) == 0o750)
            if not os.path.lexists(dest):
                need(not any(folder.iterdir()))
                # The verified file and destination are both on /var/lib.
                # A cross-device installation must stop before publication.
                os.chown(copy,owner.pw_uid,owner.pw_gid)
                rename_new(copy,dest)
                rec.sync(folder)
            self.accept_file(owner, digest=digest)
