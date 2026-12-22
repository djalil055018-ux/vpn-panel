#!/usr/bin/env python3
"""Legacy-compatible identity export with descriptor-bound private publication.

Root writes only inside a newly created Root-private directory, using its open
descriptor. The final rename replaces the map entry without following it. The
unprivileged observer keeps its existing paths, schema and credentials.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import stat
import subprocess
import time

VERSION='0.1.1'
MAX_MAPPING=8<<20
SQL="""
BEGIN READ ONLY;
SET LOCAL statement_timeout='8s';
SELECT json_build_object(
 'tenant',(SELECT tenant_id FROM bot_profiles WHERE state='active'),
 'aliases',COALESCE((SELECT json_agg(json_build_array(a.alias,a.legacy_id))
  FROM bot_subscription_aliases a JOIN bot_accounts b USING(tenant_id,legacy_id)
  WHERE a.state='active' AND b.deleted_at IS NULL AND a.tenant_id=(SELECT tenant_id FROM bot_profiles WHERE state='active')),'[]'::json),
 'native',COALESCE((SELECT json_agg(json_build_array(encode(s.token_hash,'hex'),b.legacy_id))
  FROM vpn_client_subscriptions s JOIN bot_accounts b ON b.client_id=s.client_id AND b.tenant_id=s.tenant_id
  WHERE s.status='active' AND b.deleted_at IS NULL AND s.tenant_id=(SELECT tenant_id FROM bot_profiles WHERE state='active')),'[]'::json));
COMMIT;
"""


def publication_checkpoint(_phase):
    """Only isolated tests replace this no-op to coordinate a real other UID."""


def identity(info):return info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)


def parent_guard(path):
    if not path.is_absolute() or path.resolve()!=path:raise RuntimeError('Mapping directory path changed')
    for parent in reversed(path.parents):
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise RuntimeError('Mapping parent is not protected')


def publish_mapping(directory,value,*,reader_user='vpnplatform-activity'):
    if os.geteuid()!=0:raise RuntimeError('The account mapper requires Root')
    account=pwd.getpwnam(reader_user)
    if account.pw_uid==0 or account.pw_gid==0:raise RuntimeError('Observer identity must be isolated')
    raw=json.dumps(value,separators=(',',':'),allow_nan=False).encode()
    if not 0<len(raw)<=MAX_MAPPING:raise RuntimeError('Mapping exceeds its resource bound')
    directory=Path(directory);parent_guard(directory)
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    stage_fd=None;stage=None;stage_identity=None
    try:
        original=os.fstat(fd)
        if (not stat.S_ISDIR(original.st_mode)
                or (original.st_uid,original.st_gid,stat.S_IMODE(original.st_mode))!=(account.pw_uid,account.pw_gid,0o750)):
            raise RuntimeError('Observer state directory ownership changed')
        stage='.pauk-map-'+secrets.token_hex(24)
        os.mkdir(stage,mode=0o700,dir_fd=fd)
        publication_checkpoint('stage-created')
        stage_fd=os.open(stage,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
        info=os.fstat(stage_fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_gid!=os.getegid()
                or stat.S_IMODE(info.st_mode)!=0o700 or os.listdir(stage_fd)):
            raise RuntimeError('Unrelated mapping staging directory was preserved')
        stage_identity=identity(info)
        publication_checkpoint('stage-opened')
        output=os.open('map.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=stage_fd)
        try:
            meta=os.fstat(output)
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=0 or meta.st_nlink!=1:
                raise RuntimeError('Mapping staging file changed')
            with os.fdopen(output,'wb',closefd=False) as stream:
                stream.write(raw);stream.flush()
            # All content and permission changes use the private, opened file.
            # No pathname under the worker-owned directory is followed here.
            os.fchown(output,0,account.pw_gid);os.fchmod(output,0o640);os.fsync(output)
        finally:os.close(output)
        os.fsync(stage_fd);publication_checkpoint('payload-ready')
        if identity(os.fstat(fd))!=identity(original):raise RuntimeError('Observer directory changed during publication')
        publication_checkpoint('before-publish')
        os.replace('map.json','accounts.json',src_dir_fd=stage_fd,dst_dir_fd=fd)
        os.fsync(fd);publication_checkpoint('published')
    finally:
        if stage_fd is not None:
            try:
                if stage_identity==identity(os.fstat(stage_fd)):
                    try:os.unlink('map.json',dir_fd=stage_fd)
                    except FileNotFoundError:pass
            finally:os.close(stage_fd)
        if stage is not None and stage_identity is not None:
            try:current=os.stat(stage,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:current=None
            if current is not None and identity(current)==stage_identity:
                # Only this nonce-bound EMPTY directory; never recurse through
                # worker-owned data or follow a replacement symlink.
                os.rmdir(stage,dir_fd=fd);os.fsync(fd)
        os.close(fd)


def main():
    command=['/usr/bin/docker','exec','-i','vpn-platform-postgres','sh','-ec',
        'exec psql -X -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"']
    result=subprocess.run(command,input=SQL,text=True,capture_output=True,timeout=12)
    if result.returncode:raise RuntimeError('Subscription account mapping failed')
    source=json.loads(next(line for line in result.stdout.splitlines() if line.startswith('{')))
    if not source.get('tenant'):raise RuntimeError('No active bot identity')
    mapping={}
    for alias,account in source['aliases']:mapping['h:'+hashlib.sha256(alias.encode()).hexdigest()]=account
    for fingerprint,account in source['native']:mapping['n:'+fingerprint]=account
    publish_mapping(Path('/var/lib/pauk-subscription-activity'),
        {'generated_at':time.time(),'tenant_id':source['tenant'],'accounts':mapping})


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError,StopIteration,subprocess.TimeoutExpired):
        raise SystemExit('Subscription account mapping failed; private data suppressed') from None
