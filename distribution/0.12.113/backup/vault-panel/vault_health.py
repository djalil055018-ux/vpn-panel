"""Bounded read-only peer evidence; no paths or commands accepted over SSH."""
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat

LIMIT=16384
FILESYSTEM_ROOT=Path('/')
ID=re.compile(r'\d{8}T\d{6}Z-[a-f0-9]{8}(?:[a-f0-9]{4})?\Z')
SHA=re.compile(r'[a-f0-9]{64}\Z')
PORTABLE={'panel':'/var/lib/pauk-backup-health/raw.json','bot':'/var/lib/pauk-commerce-backup-health/raw.json'}


def unique(pairs):
    value={}
    for k,v in pairs:
        if k in value:raise ValueError('Duplicate peer evidence key')
        value[k]=v
    return value


def timestamp(value):
    if not isinstance(value,str) or len(value)>40:return False
    try:return datetime.fromisoformat(value.replace('Z','+00:00')).tzinfo is not None
    except (ValueError,TypeError,OverflowError):return False


def integer(value,maximum=2**50):return type(value) is int and 0<=value<=maximum


def validate(value,role):
    if (role not in PORTABLE or not isinstance(value,dict)
            or set(value)!={'schema','role','generated_at','local','vault','blocked','jobs'}
            or type(value['schema']) is not int or value['schema']!=1 or value['role']!=role
            or not timestamp(value['generated_at']) or type(value['blocked']) is not bool):
        raise ValueError('Invalid peer health envelope')
    fields={'state','id','created_at','verified_at','manifest_sha256','size_bytes','tables'}
    for name in ['local','vault']:
        record=value[name]
        if (not isinstance(record,dict) or set(record)!=fields|({'copies'} if name=='vault' else set())
                or record['state'] not in {'verified','missing','invalid'}
                or not integer(record['tables'],4096) or not integer(record['size_bytes'])
                or (name=='vault' and not integer(record['copies'],512))):
            raise ValueError('Invalid peer backup record')
        for key,pattern in [('id',ID),('manifest_sha256',SHA)]:
            item=record[key]
            if item is not None and (not isinstance(item,str) or not pattern.fullmatch(item)):
                raise ValueError('Invalid peer backup identity')
        for key in ['created_at','verified_at']:
            if record[key] is not None and not timestamp(record[key]):raise ValueError('Invalid peer backup time')
        if record['state']=='verified' and (any(record[k] is None for k in ['id','created_at','verified_at','manifest_sha256']) or record['tables']==0):
            raise ValueError('Incomplete peer backup proof')
    jobs=value['jobs']
    if not isinstance(jobs,dict) or set(jobs)!={'backup','sync','audit'}:raise ValueError('Invalid peer jobs')
    for job in jobs.values():
        if (not isinstance(job,dict) or set(job)!={'state','started_at','finished_at','scheduled','next_at'}
                or job['state'] not in {'idle','running','failed','missing'} or type(job['scheduled']) is not bool):
            raise ValueError('Invalid peer job')
        if any(job[k] is not None and not timestamp(job[k]) for k in ['started_at','finished_at','next_at']):
            raise ValueError('Invalid peer job time')
    return value


def export(role,layout):
    # An absent capability stays disabled. Existing installations need an
    # explicit migration choosing their actual bounded exporter.
    if role not in PORTABLE:raise ValueError('Invalid receiver role')
    if layout=='portable-v1':name=PORTABLE[role]
    elif layout=='legacy-v1' and role=='bot':name='/var/backups/pauk-panel-vault/status/health-v1.json'
    else:raise ValueError('Peer health export is not configured')
    path=FILESYSTEM_ROOT/name.lstrip('/')
    for parent in reversed(path.parents):
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError('Unsafe peer export parent')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1
                or info.st_mode&0o022 or not 0<info.st_size<=LIMIT):
            raise ValueError('Unsafe peer export')
        raw=f.read(LIMIT+1)
        if len(raw)>LIMIT:raise ValueError('Oversized peer export')
    value=json.loads(raw,object_pairs_hook=unique,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Nonfinite peer evidence')))
    return validate(value,role)
