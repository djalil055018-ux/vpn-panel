#!/usr/bin/env python3
"""Installed local commerce backups bound to an existing root runtime plan."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import sys
import tarfile
from datetime import datetime, timezone

MAX_FILES=4096
MAX_BYTES=256*1024*1024
PURPOSE='pauk-commerce-local-backup-v1'
DIRECTORY_PURPOSE='pauk-commerce-backup-directory-v1'
CERTIFICATE_ARCHIVE=Path('/etc/letsencrypt/archive/pauk-commerce')
FIELDS={'schema','purpose','nonce','root','retention','runtime_plan','runtime_plan_record',
        'runtime_program','runtime_program_record','implementation_files','configuration_paths','certificate_links'}


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value


HERE=Path(__file__).resolve().parent
base=module('installed_backup_base',HERE/'host_backup.py' if (HERE/'host_backup.py').exists() else HERE/'bot_host_backup_v2.py')
runtime=module('installed_backup_runtime',HERE/'commerce_runtime.py')


def protected_path(value):
    if not isinstance(value,str):raise RuntimeError('Invalid backup path')
    path=Path(value)
    if not path.is_absolute() or '..' in path.parts or str(path)!=value:
        raise RuntimeError('Backup paths must be canonical and absolute')
    runtime.parents(path.parent)
    return path


def configuration(path):
    raw,metadata=runtime.read(path)
    if metadata['mode']!=0o600:raise RuntimeError('Backup settings must be private')
    value=json.loads(raw,object_pairs_hook=base.references.unique)
    if (not isinstance(value,dict) or set(value)!=FIELDS or type(value['schema']) is not int or value['schema']!=1
            or value['purpose']!=PURPOSE or not isinstance(value['nonce'],str)
            or not re.fullmatch(r'[a-f0-9]{48}',value['nonce'])
            or type(value['retention']) is not int or not 1<=value['retention']<=30):
        raise RuntimeError('Unsupported managed backup settings')
    for key in ['root','runtime_plan','runtime_program']:protected_path(value[key])
    for key in ['configuration_paths','certificate_links']:
        values=value[key]
        if not isinstance(values,list) or len(values)>64 or len(set(values))!=len(values):
            raise RuntimeError('Invalid managed backup input collection')
        for entry in values:protected_path(entry)
    files=value['implementation_files']
    if not isinstance(files,dict) or len(files)!=4:raise RuntimeError('Backup executable binding is missing')
    expected_names={'engine.py','host_backup.py','postgres_reference.py','commerce_runtime.py'}
    if {Path(name).name for name in files}!=expected_names:raise RuntimeError('Unsupported backup implementation')
    if set(map(lambda name:str(Path(name).parent),files))!={str(HERE)}:
        raise RuntimeError('Backup program paths differ from this installed release')
    implementation(value)
    if runtime.file_record(Path(value['runtime_plan']))!=value['runtime_plan_record']:
        raise RuntimeError('Installed commerce runtime plan changed; use the managed backup update workflow')
    if runtime.file_record(Path(value['runtime_program']))!=value['runtime_program_record']:
        raise RuntimeError('Installed commerce runtime program changed')
    root=Path(value['root'])
    runtime.parents(root)
    if stat.S_IMODE(root.stat().st_mode)!=0o700:raise RuntimeError('Backup storage must be private')
    marker,marker_metadata=runtime.read(root/'.pauk-owner.json')
    if marker_metadata['mode']!=0o600 or json.loads(marker)!={'purpose':DIRECTORY_PURPOSE,'nonce':value['nonce'],'path':str(root)}:
        raise RuntimeError('Backup storage belongs to another installation')
    for name in value['configuration_paths']:
        p=Path(name)
        if p==root or p.is_relative_to(root) or root.is_relative_to(p):
            raise RuntimeError('Backup inputs may not contain backup storage')
    return value


def implementation(config):
    for name,expected in config['implementation_files'].items():
        if runtime.file_record(protected_path(name))!=expected:raise RuntimeError('Installed backup implementation changed')


def plan(config):
    if runtime.file_record(Path(config['runtime_plan']))!=config['runtime_plan_record']:
        raise RuntimeError('Commerce runtime plan changed during backup')
    if runtime.file_record(Path(config['runtime_program']))!=config['runtime_program_record']:
        raise RuntimeError('Commerce runtime executable changed during backup')
    raw,metadata=runtime.read(Path(config['runtime_plan']))
    if metadata['mode']!=0o600:raise RuntimeError('Runtime plan must be private')
    value=json.loads(raw,object_pairs_hook=base.references.unique)
    if value.get('nonce')!=config['nonce'] or value.get('ownership','installation')!='installation':
        raise RuntimeError('Backup settings belong to another installation')
    runtime.validate(value)
    if any(not runtime.inspect(identifier)['State']['Running'] for identifier in value['services'].values()):
        raise RuntimeError('An installed service is stopped; no verified backup was created')
    return value


def metadata(info):
    return {'uid':info.st_uid,'gid':info.st_gid,'mode':stat.S_IMODE(info.st_mode)}


def collect(config,installed):
    """Read once, refuse special objects; allow only explicitly bound TLS links."""
    files,directories,links={},{},{}
    allowed=set(config['certificate_links'])
    total=0
    paths={Path(p) for p in config['configuration_paths']}|{Path(p) for p in installed['files']}
    paths|={Path(config['runtime_plan']),Path(config['runtime_program'])}

    def visit(path):
        nonlocal total
        name=str(path)
        if name in files or name in directories or name in links:return
        if len(files)+len(directories)+len(links)>=MAX_FILES:raise RuntimeError('Backup configuration has too many entries')
        protected_path(name)
        info=path.lstat()
        if info.st_uid!=0:raise RuntimeError('Backup configuration must belong to root')
        if stat.S_ISLNK(info.st_mode):
            if name not in allowed:raise RuntimeError('Unexpected symbolic link in backup configuration')
            raw=os.readlink(path)
            # Certbot uses this one relative layout. No arbitrary link traversal.
            relative=PurePosixPath(raw)
            if (relative.is_absolute() or len(relative.parts)!=5 or relative.parts[:4]!=('..','..','archive','pauk-commerce')
                    or not re.fullmatch(r'(?:cert|chain|fullchain|privkey)[0-9]+\.pem',relative.parts[4])):
                raise RuntimeError('Unexpected certificate-link target')
            target=path.resolve(strict=True)
            if target.parent!=CERTIFICATE_ARCHIVE:raise RuntimeError('Certificate link escaped its lineage')
            links[name]=metadata(info)|{'target':raw}
            visit(target)
        elif stat.S_ISDIR(info.st_mode):
            runtime.parents(path)
            directories[name]=metadata(info)
            for child in sorted(path.iterdir()):visit(child)
        elif stat.S_ISREG(info.st_mode):
            if info.st_nlink!=1 or info.st_mode&0o022:raise RuntimeError('Unprotected backup configuration file')
            raw,actual=runtime.read(path)
            if len(raw)>base.MAX_CONFIG_BYTES:raise RuntimeError('Backup configuration file exceeds limit')
            total+=len(raw)
            if total>MAX_BYTES:raise RuntimeError('Backup configuration exceeds total limit')
            files[name]=(raw,actual)
        else:raise RuntimeError('Special file in backup configuration')

    for path in sorted(paths):visit(path)
    if allowed-set(links):raise RuntimeError('A managed certificate link is missing from backup inputs')
    return files,directories,links


def context(config):
    base.require_commerce_maintenance_clear()
    implementation(config)
    installed=plan(config)
    files,directories,links=collect(config,installed)
    objects={service:runtime.inspect(identifier) for service,identifier in installed['services'].items()}
    images=sorted({obj['Image'] for obj in objects.values()})
    if not 1<=len(images)<=4:raise RuntimeError('Installed recovery needs an unsupported number of images')
    value={'bot_image':objects['bot']['Image'],'postgres_image':objects['postgres']['Image'],
           'recovery_images':images,'installed_runtime':installed,
           'service_configurations':{name:{'config':obj['Config'],'host':obj['HostConfig']} for name,obj in objects.items()},
           'configuration_directories':directories,'certificate_links':links,
           'configuration_files':{name:meta|{'sha256':hashlib.sha256(raw).hexdigest()} for name,(raw,meta) in files.items()}}
    fingerprint=hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return value,files,fingerprint


def archive(path,config,value,files):
    records={}
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as output:
        with tarfile.open(fileobj=output,mode='w:gz') as target:
            def emit(name,kind,meta,raw=b'',link=None):
                entry=tarfile.TarInfo(name.lstrip('/'))
                entry.uid,entry.gid,entry.mode=meta['uid'],meta['gid'],meta['mode']
                if kind=='directory':entry.type=tarfile.DIRTYPE
                elif kind=='symlink':entry.type=tarfile.SYMTYPE;entry.linkname=link
                else:entry.size=len(raw)
                target.addfile(entry,io.BytesIO(raw) if kind=='file' else None)
                record={'type':kind,**meta}
                if kind=='file':record.update({'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest()})
                if kind=='symlink':record['target']=link
                records[entry.name]=record
            for name,meta in sorted(value['configuration_directories'].items()):emit(name,'directory',meta)
            for name,meta in sorted(value['certificate_links'].items()):emit(name,'symlink',meta,link=meta['target'])
            for name,(raw,meta) in sorted(files.items()):emit(name,'file',meta,raw)
            emit('checkpoint/runtime-private.json','file',{'uid':0,'gid':0,'mode':0o600},json.dumps(value,sort_keys=True).encode())
        output.flush();os.fsync(output.fileno())
    with tarfile.open(path,'r:gz') as check:
        members=check.getmembers()
        if len(members)!=len(records) or {m.name for m in members}!=set(records):raise RuntimeError('Backup archive member mismatch')
        for member in members:
            record=records[member.name]
            if (member.uid,member.gid,member.mode)!=(record['uid'],record['gid'],record['mode']):raise RuntimeError('Backup archive ownership mismatch')
            if record['type']=='file':
                if not member.isfile() or member.size!=record['size'] or hashlib.sha256(check.extractfile(member).read()).hexdigest()!=record['sha256']:
                    raise RuntimeError('Backup archive file mismatch')
            elif record['type']=='directory':
                if not member.isdir():raise RuntimeError('Backup archive directory mismatch')
            elif not member.issym() or member.linkname!=record['target']:raise RuntimeError('Backup archive link mismatch')
    return records


def create(config):
    installed=plan(config)
    with runtime.lock(installed['project']):
        plan(config)
        settings={**config,'database':installed['services']['postgres']}
        return base.create(settings,runtime_provider=context,configuration_archiver=archive)


def latest(config,config_path):
    root=Path(config['root'])
    paths=sorted([p for p in root.iterdir() if re.fullmatch(r'\d{8}T\d{6}Z-[a-f0-9]{12}',p.name)],reverse=True)
    if len(paths)>512:raise RuntimeError('Backup metadata collection exceeds limit')
    expected={str(config_path):runtime.file_record(config_path),
              config['runtime_plan']:config['runtime_plan_record'],config['runtime_program']:config['runtime_program_record'],
              **config['implementation_files']}
    for path in paths:
        try:
            runtime.parents(path)
            value=json.loads(runtime.read(path/'manifest.json')[0])
            if (value.get('id')!=path.name or value.get('status')!='verified'
                    or base.references.manifest_policy(value)!=2
                    or value.get('postgres_restore',{}).get('source_snapshot_matched') is not True):continue
            for name in ['database.dump','configuration.tgz']:
                record=value['files'][name];info=(path/name).lstat()
                if info.st_size!=record['size'] or base.digest(path/name)!=record['sha256']:raise ValueError('Saved backup changed')
            for name,record in expected.items():
                saved=value['configuration_members'][name.lstrip('/')]
                if saved.get('sha256')!=record['sha256']:raise ValueError('Backup belongs to an earlier executable configuration')
            created=datetime.fromisoformat(value['created_at'])
            if created.tzinfo is None:continue
            age=(datetime.now(timezone.utc)-created).total_seconds()
            return {'status':'verified','id':path.name,'tables':value['postgres_restore']['tables'],'fresh':0<=age<=36*3600}
        except (OSError,ValueError,KeyError,RuntimeError):continue
    return {'status':'missing','fresh':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['check','create','status'])
    parser.add_argument('--config',type=Path,required=True)
    args=parser.parse_args()
    if os.geteuid()!=0:raise RuntimeError('Managed backups require root')
    os.umask(0o077)
    def interrupted(_signal,_frame):raise InterruptedError('Backup interrupted')
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    config=configuration(args.config)
    if args.action=='create':result=create(config)
    elif args.action=='status':result=latest(config,args.config)
    else:result={'status':'checked','input_files':len(context(config)[1]),'database_writes':False}
    print(json.dumps(result))
    if result.get('status')=='busy':raise SystemExit(75)


if __name__=='__main__':
    try:main()
    except Exception as error:
        # File names and subprocess output may contain private merchant data.
        print(json.dumps({'status':'failed','reason':type(error).__name__}))
        raise SystemExit(1) from None
