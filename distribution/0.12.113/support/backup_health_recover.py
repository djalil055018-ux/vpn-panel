#!/usr/bin/env python3
"""Restore only this collector's service files from its archived Root receipt.

Run explicitly after recovering the private archive onto the intended host.
No checkout, SQL, application restart, key generation or network changes.
"""
from __future__ import annotations
import argparse
import base64
import ctypes
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

FILESYSTEM_ROOT=Path('/')


def checkpoint(_stage):pass


def parents(path):
    for p in reversed((path,*path.parents)):
        info=p.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise RuntimeError('Unsafe health recovery path preserved')


def read(path):
    parents(path.parent);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_gid!=0 or info.st_nlink!=1 or info.st_mode&0o022 or info.st_size>2<<20:
            raise RuntimeError('Unsafe health recovery input preserved')
        return f.read(),stat.S_IMODE(info.st_mode)


def unique(pairs):
    value={}
    for k,v in pairs:
        if k in value:raise RuntimeError('Duplicate health recovery key')
        value[k]=v
    return value


def command(*args):
    r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=55)
    if r.returncode:raise RuntimeError(Path(args[0]).name+' failed; inspect this existing recovery job')
    return r.stdout


def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def publish(path,raw,mode):
    parents(path.parent)
    if os.path.lexists(path):
        if read(path)!=(raw,mode):raise RuntimeError('A changed health recovery file was preserved')
        return
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.pauk-health-recovery-')
    try:
        with os.fdopen(fd,'wb') as f:f.write(raw);os.fchmod(f.fileno(),mode);f.flush();os.fsync(f.fileno())
        checkpoint('before-publish:'+path.name)
        libc=ctypes.CDLL(None,use_errno=True)
        rename=libc.renameat2;rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        if rename(-100,os.fsencode(tmp),-100,os.fsencode(path),1):raise OSError(ctypes.get_errno(),'Recovery destination appeared; preserved')
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(directory)
        finally:os.close(directory)
        checkpoint('file-published:'+path.name)
    finally:Path(tmp).unlink(missing_ok=True)


def updated_files(env,code,state,source_sha,layout,values):
    """Recognize only a completed pinned transition. Never run archived code to inspect it."""
    path=env/'backup-health-update.json'
    if not os.path.lexists(path):return
    raw,mode=read(path)
    journal=json.loads(raw,object_pairs_hook=unique)
    program=code/'health.py'
    recovery=code/'recover.py'
    digest=lambda b:hashlib.sha256(b).hexdigest()
    old_program='f714aded58dcf7cca45d85957fa014641d52efd5236ce2edf160874c0995f8cf'
    old_recovery='a24c7efad338b64dbcc6c41bbdf5ebfd2e6d3c1ec4044d01a4327eb1464d6e68'
    new_program='8825ffc4b63c61cdc8159824f43016bcf57177ddf49a13c9de3112f339d2f392'
    old_config=dict(schema=1,purpose='pauk-portable-backup-health-v1',layout=layout,program_sha256=old_program)
    config=(json.dumps(old_config,sort_keys=True)+'\n').encode()
    if (digest(values[program][0])!=old_program or digest(values[recovery][0])!=old_recovery
            or values[program][1]!=0o700 or values[recovery][1]!=0o700
            or values[env/'backup-health.json']!=(config,0o600)):
        raise RuntimeError('Unknown predecessor monitoring receipt was preserved')
    fixed=dict(schema=1,purpose='pauk-backup-health-update-v1',nonce=state['nonce'],layout=layout,
               original_ready_at=state['ready_at'],source_sha256=source_sha,config_sha256=digest(config),program_sha256=new_program,
               recovery_sha256=digest(Path(__file__).read_bytes()),phase='ready')
    if (mode!=0o600 or not isinstance(journal,dict) or set(journal)!=set(fixed)|{'ready_at','published_at'}
            or type(journal.get('schema')) is not int or any(journal[k]!=v for k,v in fixed.items())):
        raise RuntimeError('Incomplete or unrelated monitoring update was preserved')
    published,ready=(datetime.fromisoformat(journal[k]) for k in ('published_at','ready_at'))
    original=datetime.fromisoformat(state['ready_at'])
    if (published.tzinfo is None or ready.tzinfo is None or original.tzinfo is None or published<=original
            or ready<published or (ready-datetime.now(timezone.utc)).total_seconds()>30):
        raise RuntimeError('Invalid monitoring update times')
    for p,key in [(program,'program_sha256'),(recovery,'recovery_sha256')]:
        current,permissions=read(p)
        if permissions!=0o700 or digest(current)!=fixed[key]:
            raise RuntimeError('Changed monitoring programs were preserved')
        values[p]=(current,permissions)


def restore(layout,run=command):
    if layout not in {'native','commerce'}:raise RuntimeError('Unknown health recovery layout')
    def path(name):return FILESYSTEM_ROOT/name.lstrip('/')
    env=path('/etc/vpn-platform' if layout=='native' else '/etc/pauk-commerce')
    code=path('/usr/local/libexec/vpn-platform/backup-health' if layout=='native' else '/usr/local/libexec/pauk-commerce/backup-health')
    output=path('/var/lib/pauk-backup-health' if layout=='native' else '/var/lib/pauk-commerce-backup-health')
    prefix='vpn-platform' if layout=='native' else 'pauk-commerce'
    units=[path('/etc/systemd/system/'+prefix+'-backup-health.'+suffix) for suffix in ['service','timer']]
    raw,mode=read(env/'backup-health-install.json');state=json.loads(raw,object_pairs_hook=unique)
    source_sha=hashlib.sha256(raw).hexdigest()
    if (mode!=0o600 or state.get('purpose')!='pauk-backup-health-install-v1' or state.get('phase')!='ready'
            or not re.fullmatch(r'[a-f0-9]{48}',state.get('nonce','')) or state.get('blueprint',{}).get('layout')!=layout):
        raise RuntimeError('No completed archived health installation is available')
    files=state['blueprint']['files']
    expected={str(code/'health.py'),str(code/'recover.py'),str(env/'backup-health.json'),*map(str,units)}
    if set(files)!=expected:raise RuntimeError('Archived health recovery targets differ')
    values={}
    for name,record in files.items():
        raw=base64.b64decode(record['data_b64'],validate=True)
        if not isinstance(record.get('mode'),int) or record['mode'] not in {0o600,0o644,0o700}:
            raise RuntimeError('Unknown archived health permissions')
        values[Path(name)]=(raw,record['mode'])
    updated_files(env,code,state,source_sha,layout,values)
    for name,value in values.items():
        if name not in units and read(name)!=value:
            raise RuntimeError('An installed health program or setting changed; preserved')
    def marker(p):return {'purpose':'pauk-backup-health-directory-v1','nonce':state['nonce'],'path':str(p)}
    if json.loads(read(code/'.pauk-owner.json')[0])!=marker(code):raise RuntimeError('Archived health code ownership differs')
    for unit in units:
        if os.path.lexists(unit.with_name(unit.name+'.d')):raise RuntimeError('Health service overrides require explicit review')
        if os.path.lexists(unit):
            if read(unit)!=values[unit]:raise RuntimeError('An existing health unit was preserved')
        else:
            data=run('systemctl','show',unit.name,'-p','LoadState').decode()
            if 'LoadState=not-found' not in data:raise RuntimeError('An unrelated loaded health unit was preserved')
    missing=any(not os.path.lexists(u) for u in units)
    needs_recovery=missing or not os.path.lexists(output)
    journal_path=env/'backup-health-recovery.json'
    journal={'purpose':'pauk-backup-health-recovery-v1','layout':layout,'source_sha256':source_sha,
             'nonce':state['nonce'],'phase':'prepared'}
    if os.path.lexists(journal_path):
        saved,saved_mode=read(journal_path);saved=json.loads(saved,object_pairs_hook=unique)
        if (saved_mode!=0o600 or set(saved)!=set(journal) or any(saved[k]!=v for k,v in journal.items() if k!='phase')
                or saved.get('phase') not in {'prepared','published','ready'}):
            raise RuntimeError('An unrelated health recovery journal was preserved')
        journal=saved
    def save(phase):
        nonlocal journal
        if os.path.lexists(journal_path):
            if json.loads(read(journal_path)[0],object_pairs_hook=unique)!=journal:
                raise RuntimeError('A changed health recovery journal was preserved')
            value=journal|{'phase':phase};data=(json.dumps(value,sort_keys=True)+'\n').encode()
            fd,tmp=tempfile.mkstemp(dir=env,prefix='.health-recovery-journal-')
            try:
                with os.fdopen(fd,'wb') as f:f.write(data);os.fchmod(f.fileno(),0o600);f.flush();os.fsync(f.fileno())
                os.replace(tmp,journal_path);sync_directory(env)
            finally:Path(tmp).unlink(missing_ok=True)
            journal=value
        else:publish(journal_path,(json.dumps(journal,sort_keys=True)+'\n').encode(),0o600)
    # An unfinished recovery still has work after both units were published.
    # Their presence alone never substitutes for the missing activation receipt.
    if os.path.lexists(output):
        parents(output)
        if stat.S_IMODE(output.stat().st_mode)!=0o755 or json.loads(read(output/'.pauk-owner.json')[0])!=marker(output):
            raise RuntimeError('An existing health output directory was preserved')
        if not needs_recovery and (journal['phase']=='ready' or not journal_path.exists()):
            return {'status':'ready','already_restored':True,'layout':layout}
    else:
        save('prepared');checkpoint('recovery-prepared')
        # The destination was absent at this explicit disaster-recovery step.
        # Stage its ownership marker before publishing the directory.
        parents(output.parent)
        stage=output.parent/('.pauk-health-restore-'+state['nonce'][:16])
        if not stage.exists():stage.mkdir(mode=0o755);stage.chmod(0o755)
        parents(stage)
        marker_bytes=(json.dumps(marker(output),sort_keys=True)+'\n').encode()
        entries=list(stage.iterdir())
        if entries and (len(entries)!=1 or entries[0].name!='.pauk-owner.json' or read(entries[0])!=(marker_bytes,0o600)):
            raise RuntimeError('Unknown health recovery staging data preserved')
        publish(stage/'.pauk-owner.json',marker_bytes,0o600)
        libc=ctypes.CDLL(None,use_errno=True);rename=libc.renameat2
        rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        if rename(-100,os.fsencode(stage),-100,os.fsencode(output),1):raise OSError(ctypes.get_errno(),'Recovery output appeared; preserved')
        sync_directory(output.parent)
    save('prepared')
    for unit in units:publish(unit,*values[unit])
    save('published');checkpoint('recovery-published')
    run('systemd-analyze','verify',*map(str,units));run('systemctl','daemon-reload')
    run('systemctl','start',units[0].name)
    run('systemctl','enable','--now',units[1].name)
    save('ready');checkpoint('recovery-ready')
    return {'status':'ready','already_restored':False,'layout':layout,'application_restarted':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--layout',choices=['native','commerce'],required=True)
    args=parser.parse_args()
    if os.geteuid()!=0:raise SystemExit('Root required')
    os.umask(0o077)
    try:
        fd=os.open('/run/lock/pauk-backup-health-install.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            meta=os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=0 or meta.st_nlink!=1 or meta.st_mode&0o022:raise RuntimeError('Unsafe recovery lock preserved')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            print(json.dumps(restore(args.layout)))
        finally:os.close(fd)
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.TimeoutExpired) as error:raise SystemExit(str(error)) from None
