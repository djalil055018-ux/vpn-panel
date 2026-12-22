"""Closed observer inputs. Maps/logs are Root-owned, SQLite is worker-owned."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import time
from uuid import UUID

PURPOSE='pauk-subscription-activity-v2'
MAP_PURPOSE='pauk-subscription-activity-map-v2'
DIRECTORY_PURPOSE='pauk-subscription-activity-map-directory-v2'
HEX=re.compile(r'^[0-9a-f]{64}$')
MAX_ID=9_007_199_254_740_991
MAX_MAPPING=16<<20
MAX_KEYS=250000


def unique(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise ValueError('Duplicate observer input field')
        value[key]=item
    return value


def canonical(path):
    if not isinstance(path,(str,Path)):raise ValueError('Invalid observer path type')
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:
        raise ValueError('Observer path must be canonical and absolute')
    return path


def parents(path):
    path=canonical(path)
    for parent in [*reversed(path.parents),path]:
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError('Unprotected observer input parent')


def read(path,*,maximum,uid=0,gid=None,modes=(0o644,),protected=True):
    path=canonical(path)
    if protected:parents(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_nlink!=1
                or gid is not None and info.st_gid!=gid or stat.S_IMODE(info.st_mode) not in modes
                or not 0<info.st_size<=maximum):
            raise ValueError('Unsafe observer input')
        raw=source.read(maximum+1)
    if len(raw)>maximum:raise ValueError('Oversized observer input')
    return raw


def document(path,**options):return json.loads(read(path,**options),object_pairs_hook=unique)


def identifier(value):
    if not isinstance(value,str) or str(UUID(value))!=value:
        raise ValueError('Observer tenant must be a canonical UUID')
    return value


def validate_configuration(value):
    fields={'schema','purpose','nonce','tenant_id','key_sha256','port','data_directory','map_directory','log_directory'}
    if (not isinstance(value,dict) or set(value)!=fields or type(value['schema']) is not int or value['schema']!=1
            or value['purpose']!=PURPOSE or not isinstance(value['nonce'],str) or not re.fullmatch(r'[a-f0-9]{48}',value['nonce'])
            or not isinstance(value['key_sha256'],str) or not HEX.fullmatch(value['key_sha256'])
            or type(value['port']) is not int or not 1024<=value['port']<=65535):
        raise ValueError('Unsupported observer configuration')
    identifier(value['tenant_id'])
    for name in ['data_directory','map_directory','log_directory']:canonical(value[name])
    if len({value[name] for name in ['data_directory','map_directory','log_directory']})!=3:
        raise ValueError('Observer inputs and database need separate directories')
    return value


def configuration(path,secret):
    value=validate_configuration(document(path,maximum=16384))
    if not isinstance(secret,str) or not re.fullmatch(r'[A-Za-z0-9_-]{43,128}',secret):
        raise ValueError('Observer credential is unavailable')
    if hashlib.sha256(secret.encode()).hexdigest()!=value['key_sha256']:
        raise ValueError('Observer credential differs from its installed configuration')
    return value


def map_directory(config,gid):
    directory=canonical(config['map_directory']);parents(directory)
    info=directory.lstat()
    if info.st_gid!=gid or stat.S_IMODE(info.st_mode)!=0o750:
        raise ValueError('Observer mapping directory permissions differ')
    marker=document(directory/'.pauk-owner.json',maximum=1024,gid=gid)
    expected={'purpose':DIRECTORY_PURPOSE,'nonce':config['nonce'],'path':str(directory)}
    if marker!=expected:raise ValueError('Observer mapping belongs to another installation')
    return directory


def validate_mapping(value,tenant,*,now=None):
    if (not isinstance(value,dict) or set(value)!={'schema','purpose','tenant_id','generated_at','accounts'}
            or type(value['schema']) is not int or value['schema']!=1 or value['purpose']!=MAP_PURPOSE
            or value['tenant_id']!=identifier(tenant)):
        raise ValueError('Observer mapping belongs to another tenant')
    stamp=value['generated_at'];now=time.time() if now is None else now
    if type(stamp) not in (int,float) or not math.isfinite(stamp) or not -60<=now-stamp<=180:
        raise ValueError('Observer account mapping is stale')
    accounts=value['accounts']
    if not isinstance(accounts,dict) or len(accounts)>MAX_KEYS or any(
        not isinstance(k,str) or not re.fullmatch(r'[hn]:[0-9a-f]{64}',k)
        or type(v) is not int or not 0<v<=MAX_ID for k,v in accounts.items()):
        raise ValueError('Invalid observer account mapping')
    return value


def mapping(config,gid):
    directory=map_directory(config,gid)
    value=document(directory/'accounts.json',maximum=MAX_MAPPING,gid=gid,modes=(0o640,))
    return validate_mapping(value,config['tenant_id'])
