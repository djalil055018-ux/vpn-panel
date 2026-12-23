#!/usr/bin/env python3
"""Installed commerce startup: validate and start only previously owned objects.

This file is copied outside the checkout. It never invokes Compose, creates
containers or volumes, builds images, restores SQL, or adopts name collisions.
"""
from __future__ import annotations
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

PENDING=Path('/var/lib/pauk-commerce-maintenance/pending.json')
LABEL='org.pauk.installation'
HOST_FIELDS=('Binds','CapAdd','CapDrop','DeviceRequests','Devices','ExtraHosts',
             'GroupAdd','IpcMode','NetworkMode','PidMode','PortBindings','Privileged',
             'ReadonlyRootfs','SecurityOpt','Tmpfs','UsernsMode','VolumesFrom')


def run(*args,timeout=30):
    result=subprocess.run(args,capture_output=True,timeout=timeout)
    if result.returncode:raise RuntimeError(Path(args[0]).name+' failed; private output was not echoed')
    return result.stdout


def parents(path):
    if not path.is_absolute():raise RuntimeError('Managed paths must be absolute')
    for directory in reversed((path,*path.parents)):
        info=directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise RuntimeError('Unsafe installed runtime directory')


def read(path):
    parents(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as value:
        info=os.fstat(value.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1
                or info.st_mode&0o022 or info.st_size>32*1024*1024):
            raise RuntimeError('Unsafe installed runtime input')
        return value.read(),{'uid':info.st_uid,'gid':info.st_gid,'mode':stat.S_IMODE(info.st_mode)}


def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def file_record(path):
    raw,metadata=read(path)
    return metadata|{'sha256':hashlib.sha256(raw).hexdigest()}


def inspect(identifier,kind='container'):
    args=['docker','inspect',identifier] if kind=='container' else ['docker',kind,'inspect',identifier]
    return json.loads(run(*args))[0]


def labels(obj,kind):return (obj['Config'].get('Labels') if kind=='container' else obj.get('Labels')) or {}


def owned(obj,kind,state):
    value=labels(obj,kind)
    if value.get('com.docker.compose.project')!=state['project']:return False
    if state.get('ownership','installation')=='installation':return value.get(LABEL)==state['nonce']
    # Existing PG/Redis volumes are deliberately not relabelled or recreated.
    # Their exact IDs/config/mount metadata are frozen by this root-owned plan.
    if kind=='container' and value.get('com.docker.compose.service')=='bot':
        return value.get('org.pauk.commerce-update')==state['nonce']
    return True


def objects(project,kind):
    args=['docker','ps','-aq'] if kind=='container' else ['docker',kind,'ls','-q']
    return [inspect(name,kind) for name in run(*args,'--filter','label=com.docker.compose.project='+project).decode().split()]


def object_record(obj,kind):
    if kind=='container':
        return {'id':obj['Id'],'name':obj['Name'].lstrip('/'),'image':obj['Image'],
                'config_sha256':digest(obj['Config']),
                'host_sha256':digest({key:obj['HostConfig'].get(key) for key in HOST_FIELDS}),
                # Docker builds this response from a map; list order is not a
                # deployment change. Destinations identify the mounts.
                'mounts_sha256':digest(sorted(obj['Mounts'],key=lambda v:(v['Destination'],v['Type'],v.get('Source',''))))}
    if kind=='volume':
        if obj['Driver']!='local' or obj.get('Options'):
            raise RuntimeError('Only ordinary local Docker data volumes are supported')
        root=Path(obj['Mountpoint']);parents(root.parent)
        if root.resolve()!=root or not stat.S_ISDIR(root.lstat().st_mode):raise RuntimeError('Unsafe data volume mount')
        return {key:obj.get(key) for key in ['Name','Driver','Options','Mountpoint','CreatedAt','Labels']}
    return {key:obj.get(key) for key in ['Id','Name','Driver','Internal','IPAM','Options','Labels']}


def maintenance_clear():
    parent=PENDING.parent
    if os.path.lexists(parent):
        parents(parent)
        if stat.S_IMODE(parent.stat().st_mode)!=0o700:raise RuntimeError('Unsafe maintenance directory')
    if os.path.lexists(PENDING):raise RuntimeError('Commerce update is pending; use its recovery workflow before startup')


@contextlib.contextmanager
def lock(project):
    parent=Path('/run/lock');info=parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
            or info.st_mode&0o022 and stat.S_IMODE(info.st_mode)!=0o1777):
        raise RuntimeError('Unsafe system lock directory')
    fd=os.open(parent/('pauk-commerce-runtime-'+project+'.lock'),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode&0o022:
            raise RuntimeError('Unsafe installed runtime lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)


def capture(nonce,project,files,version='2.1.28',ownership='installation'):
    """After successful installation, bind the exact existing Docker objects."""
    if not re.fullmatch(r'[a-f0-9]{48}',nonce) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,99}',project):
        raise RuntimeError('Invalid installation identity')
    if ownership not in {'installation','adopted-bot'}:raise RuntimeError('Unknown runtime ownership policy')
    state={'schema':1,'purpose':'pauk-commerce-installed-runtime-v1','nonce':nonce,'ownership':ownership,
           'project':project,'version':version,'files':{str(p):file_record(Path(p)) for p in files},'objects':{}}
    for kind in ['container','volume','network']:
        values=objects(project,kind)
        if not values:raise RuntimeError('A required installed Docker resource group is empty')
        if any(not owned(obj,kind,state) for obj in values):
            raise RuntimeError('Docker objects belong to another installation')
        state['objects'][kind]={obj['Id'] if kind=='container' else obj['Name']:object_record(obj,kind) for obj in values}
    services={labels(obj,'container').get('com.docker.compose.service'):obj['Id'] for obj in objects(project,'container')}
    if not {'bot','postgres','redis'}.issubset(services) or len(services)!=len(state['objects']['container']):
        raise RuntimeError('Installed application services are missing or duplicated')
    state['services']=services
    validate(state)
    return state


def validate(state):
    if (state.get('schema')!=1 or state.get('purpose')!='pauk-commerce-installed-runtime-v1'
            or state.get('ownership','installation') not in {'installation','adopted-bot'}
            or not re.fullmatch(r'[a-f0-9]{48}',state.get('nonce',''))
            or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,99}',state.get('project',''))):
        raise RuntimeError('Unsupported installed runtime state')
    for path,expected in state['files'].items():
        if file_record(Path(path))!=expected:raise RuntimeError('Installed executable configuration changed; use its configuration workflow')
    for kind in ['container','volume','network']:
        actual=objects(state['project'],kind)
        records={obj['Id'] if kind=='container' else obj['Name']:object_record(obj,kind) for obj in actual}
        if records!=state['objects'][kind] or any(not owned(obj,kind,state) for obj in actual):
            raise RuntimeError('Installed Docker resource identity changed; no resource was adopted or recreated')
    services={labels(obj,'container').get('com.docker.compose.service'):obj['Id'] for obj in objects(state['project'],'container')}
    if services!=state['services']:raise RuntimeError('Installed service mapping changed')


def wait_service(identifier):
    deadline=time.monotonic()+100
    while time.monotonic()<deadline:
        obj=inspect(identifier)
        if obj['State']['Running'] and (obj['State'].get('Health') or {}).get('Status','healthy')=='healthy':return
        time.sleep(.5)
    raise RuntimeError('An installed dependency did not become healthy')


def health(version):
    deadline=time.monotonic()+100
    while time.monotonic()<deadline:
        try:
            con=http.client.HTTPConnection('127.0.0.1',8088,timeout=3)
            try:
                con.request('GET','/health');response=con.getresponse();value=json.loads(response.read(16384))
            finally:con.close()
            if response.status==200 and value.get('status')=='ok' and value.get('version')==version:return
        except (ValueError,OSError,http.client.HTTPException):pass
        time.sleep(.5)
    raise RuntimeError('Installed commerce application did not become ready')


def start(state):
    maintenance_clear();validate(state)
    services=state['services']
    order=['postgres','redis']+sorted(set(services)-{'postgres','redis','bot'})+['bot']
    for name in order:
        maintenance_clear()
        # IDs, image/config/mount fingerprints and volume identities were
        # checked together before the first operation. Recheck before each one.
        validate(state)
        run('docker','start',services[name]);wait_service(services[name])
    health(state['version']);validate(state)


def stop(state):
    validate(state)
    services=state['services']
    order=(['bot'] if state.get('ownership')=='adopted-bot'
           else ['bot']+sorted(set(services)-{'postgres','redis','bot'})+['redis','postgres'])
    for name in order:
        validate(state)
        run('docker','stop','--time','25',services[name],timeout=35)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['start','stop','check'])
    parser.add_argument('--config',type=Path,required=True);args=parser.parse_args()
    if os.geteuid()!=0:parser.error('Installed runtime must run as root')
    os.umask(0o077)
    raw,metadata=read(args.config)
    if metadata['mode']!=0o600:raise RuntimeError('Installed runtime state must be private')
    state=json.loads(raw)
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,99}',state.get('project','')):raise RuntimeError('Invalid installed project identity')
    with lock(state['project']):
        if args.action=='start':start(state)
        elif args.action=='stop':stop(state)
        else:validate(state)
    print(json.dumps({'status':'ready' if args.action=='start' else args.action,'project':state['project'],'secrets_printed':False}))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from None
