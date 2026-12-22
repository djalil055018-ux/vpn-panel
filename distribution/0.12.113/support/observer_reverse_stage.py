"""Build a detached 0.1.1 rollback package for a completed 0.2.0 import.

A rollback must preserve every interval from the pinned forward migration.
Only offline writers permit publication. No live directory is ever replaced.
"""
import os
from pathlib import Path
import pwd
import re
import shutil
from uuid import UUID

OUTPUT = Path('var/lib/pauk-activity-rollback')
WRITERS = ('vpn-platform-subscription-activity.service', 'vpn-platform-subscription-account-map.service',
           'vpn-platform-subscription-account-map.timer', 'nginx.service')
TARGET = '0.1.1'

# Run as the independent checker against two private, validated root-owned
# copies. Check individual source rows, including accounts no longer in the
# active map. Counts alone would miss reassignment or truncation.
CONTAINS = r'''
from contextlib import closing
from pathlib import Path
import os, resource, sqlite3, sys, time
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
resource.setrlimit(resource.RLIMIT_AS, (384<<20, 384<<20))
resource.setrlimit(resource.RLIMIT_CPU, (40, 40))
if not os.geteuid():raise ValueError()
deadline=time.monotonic()+40
def open_copy(name):
    db=sqlite3.connect(Path(name).as_uri()+'?mode=ro&immutable=1',uri=True)
    db.execute('PRAGMA trusted_schema=OFF')
    db.execute('PRAGMA query_only=ON')
    db.execute('PRAGMA temp_store=MEMORY')
    db.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
    return closing(db)
with open_copy(sys.argv[1]) as old, open_copy(sys.argv[2]) as new:
    for db in (old,new):
        if db.execute('SELECT key,value FROM meta').fetchall()!=[('started_at',float(sys.argv[3]))]:
            raise ValueError()
    for client,origin,a,b in old.execute('SELECT account,origin,first,last FROM direct'):
        row=new.execute('SELECT first,last FROM direct WHERE account=? AND origin=?',(client,origin)).fetchone()
        if row is None or not row[0]<=a<=b<=row[1]:raise ValueError()
    for h,n,origin,a,b,client in old.execute('SELECT fingerprint,native,origin,first,last,account FROM observations'):
        row=new.execute('SELECT first,last,account FROM observations WHERE fingerprint=? AND native=? AND origin=?',
                        (h,n,origin)).fetchone()
        if (row is None or not row[0]<=a<=b<=row[1] or (client is not None and client!=row[2])):
            raise ValueError()
print('preserved')
'''


def need(ok):
    if not ok:
        raise ValueError('Rollback requires a complete import and all original observations')


def baseline(worker, tenant, pin):
    rec = worker.rec
    doc = worker.receipt()
    need(doc and doc['phase'] == 'ready' and doc['schema'] == 1 and doc['version'] == rec.VERSION
         and doc['tenant'] == tenant and not worker.check_marker(doc))
    raw, config = rec.configuration(worker.root)
    need(doc['nonce'] == config['nonce'] and tenant == config['tenant_id']
         and doc['files']['/'+rec.CONFIG] == [rec.checksum(raw), 0o644])
    db, initial = worker.history.source(pin, tenant)
    need(doc.get('legacy_history') == {'pin': pin, 'started_at': initial['started_at']})
    return db, initial, rec.checksum(worker.history.staging.encoding(doc))


def compare(job, old, note, trusted, rec, checker, tenant):
    path = job/'prior.sqlite3'
    with rec.regular(old, rec.LIMIT) as stream, path.open('xb') as out:
        digest = rec.copy(stream, out, os.fstat(stream.fileno()).st_size)
        need(digest == note['database_sha256'])
        out.flush()
        os.fsync(out.fileno())
    need(rec.validate(path, tenant, checker) == note['counts'])
    need(rec.run(checker, [job, '-c', CONTAINS, str(path), str(trusted), str(note['started_at'])],
                 50).strip() == b'preserved')


def stage(worker, inputs, release, manifest, tenant, pin, *, publish=False,
          verify_pin=None, reader_name=None, checker_name=None, require_stopped=None):
    need(os.geteuid() == 0 and shutil.rmtree.avoids_symlink_attacks)
    need(isinstance(tenant, str) and str(UUID(tenant)) == tenant)
    if verify_pin is not None:
        need(not publish and isinstance(verify_pin, str)
             and re.fullmatch(r'[0-9a-f]{64}\.[0-9a-f]{64}', verify_pin))
    offline = publish or verify_pin is not None
    root, rec, engine = worker.root, worker.rec, worker.history.staging
    rec.parents(root/'var/lib')
    reader, checker = rec.identities(reader_name or rec.USER, checker_name or rec.CHECKER)
    web = pwd.getpwnam('www-data')
    need(web.pw_uid not in (0, reader.pw_uid, checker.pw_uid))
    fence = require_stopped or (lambda: engine.stopped(WRITERS))
    if offline:
        fence()
    old, initial, installation = baseline(worker, tenant, pin)
    original = inputs.Inputs(root, reader, nginx_uid=web.pw_uid)
    with rec.temporary(root/engine.SCRATCH) as job:
        engine.write_programs(job, rec, release, manifest)
        capture = job/'original'
        capture.mkdir(mode=0o700)
        key = original.capture(capture)
        need(rec.HEX.fullmatch(key))
        prior = root/OUTPUT/key
        if verify_pin is not None:
            expected_key, expected_note = verify_pin.split('.')
            need(key == expected_key)
            rec.parents(prior)
            need(rec.checksum(rec.read(prior/engine.NOTE, 4096)) == expected_note)
        original.confirm()

        def confirm():
            if offline:
                fence()
            need(baseline(worker, tenant, pin) == (old, initial, installation))
            original.confirm()

        trusted, result, as_of = engine.rebuild(
            job, capture, original, key, reader, checker, rec, tenant,
            prior if offline else None, v2=True)
        need(result['started_at'] == initial['started_at'])
        compare(job, old, initial, trusted, rec, checker, tenant)
        confirm()
        changed = False
        status = 'compatible'
        if offline:
            note = {'schema': 1, 'purpose': 'pauk-observer-rollback-stage', 'captured_at': as_of,
                    'tenant_id': tenant, 'source': rec.VERSION, 'version': TARGET,
                    'legacy_history': pin, 'installation_sha256': installation, **result}
            selection = key + '.' + rec.checksum(engine.encoding(note))
            if verify_pin is not None:
                # Never recreate a missing package during verification. The
                # independently rebuilt bytes must still describe the live source.
                need(selection == verify_pin)
                engine.saved(prior, note, rec)
                confirm()
                status = 'verified'
            else:
                changed = engine.persist(root/OUTPUT, trusted, note, rec, worker.rename_new, confirm)
                status = 'staged'
            result['rollback_history'] = selection
        return {'status': status, 'changed': changed,
                'version': TARGET, 'activated': False, 'prior_intervals_preserved': True,
                'independently_rebuilt': True, **result}
