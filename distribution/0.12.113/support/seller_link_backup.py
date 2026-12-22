"""Bind seller link recovery evidence to a verified local PostgreSQL snapshot."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import tarfile


def require(ok):
    if not ok:
        raise ValueError('Check the current local recovery copy and seller configuration.')


def covered(io, collector, links, expected):
    role='panel' if links.role=='native' else 'bot'
    report=collector.local_backup(role)
    if report['state']!='verified':
        return None
    age=(datetime.now(timezone.utc)-datetime.fromisoformat(report['created_at'].replace('Z','+00:00'))).total_seconds()
    if not -30<=age<=36*3600:
        return None
    folder=Path(collector.LOCAL_ROOTS[role])/report['id']
    io.rec.parents(folder)
    raw=io.rec.read(folder/'manifest.json',2<<20)
    digest=hashlib.sha256(raw).hexdigest()
    require(digest==report['manifest_sha256'])
    doc=json.loads(raw)
    proof=doc['postgres_restore']
    require(doc['id']==report['id'] and doc['status']=='verified' and doc['schema_version']==2
            and doc['table_reference_policy']==2 and proof['restored'] is True
            and proof['source_snapshot_matched'] is True and proof['network']=='none'
            and proof['host_mounts']==0 and proof['tables']==report['tables']==len(doc['tables']))
    # The commerce archive restores the private site template, which is an
    # exact copy of the active site with a different mode. Native saves the
    # site itself. Never trust a mere 'verified' timestamp for route coverage.
    if links.role=='native':
        # Older installations have no receiver receipt. Keep absence in the
        # final live recheck too, so a concurrent rebind invalidates this copy.
        receipt=links.env/'observer-v2-receiver.json'
        current=links.actual(receipt)
        require(current is None or current[1]==0o600)
        require(receipt not in expected or expected[receipt]==current)
        expected={**expected,receipt:current}
    files={str(k).lstrip('/'):v for k,v in expected.items()
           if links.role=='native' or k!=links.site}
    if links.role=='native':
        for name in ('commerce-bridge.env', 'observer-v2-install.json','observer-v2/nginx-relay.conf'):
            path=links.env/name
            files[str(path).lstrip('/')]=links.actual(path)
    else:
        for name in ('nginx-proxy-headers.conf','panel-pairing.json','commerce.env'):
            path=links.env/name
            files[str(path).lstrip('/')]=io.metadata(path,mode=0o600)
    config=doc['files']['configuration.tgz']
    with io.rec.regular(folder/'configuration.tgz',64<<30) as f:
        h=hashlib.sha256()
        while chunk:=f.read(1<<20):
            h.update(chunk)
        require(f.tell()==config['size_bytes' if role=='panel' else 'size'] and h.hexdigest()==config['sha256'])
        f.seek(0)
        seen=set()
        with tarfile.open(fileobj=f,mode='r|gz') as archive:
            for m in archive:
                if m.name not in files:
                    continue
                require(m.name not in seen and m.isfile() and m.uid==m.gid==0)
                data=files[m.name]
                if (data is None or m.size!=len(data[0]) or m.mode!=data[1]
                        or archive.extractfile(m).read(m.size+1)!=data[0]):
                    return None
                seen.add(m.name)
    if seen!={name for name,item in files.items() if item is not None}:
        return None
    require(raw==io.rec.read(folder/'manifest.json',2<<20))
    links.assert_files(expected)
    return dict(recovery_copy=report['id'],manifest_sha256=digest,local_tables=report['tables'],
                covered_files=len(seen),independent_copy_verified=False)
