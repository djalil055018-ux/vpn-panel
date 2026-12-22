#!/usr/bin/env python3
"""Read one authenticated native database; publish only account fingerprints."""
import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import stat
import tempfile
import time

spec=importlib.util.spec_from_file_location('pauk_activity_map_common',Path(__file__).with_name('common.py'))
common=importlib.util.module_from_spec(spec);spec.loader.exec_module(common)
NATIVE_PROGRAM=Path('/usr/local/libexec/vpn-platform/native_postgres_backup.py')


def query(tenant):
    tenant=common.identifier(tenant)
    # The sole interpolated value is a previously validated canonical UUID.
    # PostgreSQL computes the alias fingerprint. Raw aliases never leave the
    # database, including through the privileged mapper's private stdout pipe.
    return '''SELECT json_build_array('h:'||encode(sha256(convert_to(a.alias,'UTF8')),'hex'),a.legacy_id)
 FROM bot_subscription_aliases a JOIN bot_accounts b USING(tenant_id,legacy_id)
 WHERE a.state='active' AND b.deleted_at IS NULL AND a.tenant_id='%s'
 UNION ALL
 SELECT json_build_array('n:'||encode(s.token_hash,'hex'),b.legacy_id)
 FROM vpn_client_subscriptions s JOIN bot_accounts b ON b.client_id=s.client_id AND b.tenant_id=s.tenant_id
 WHERE s.status='active' AND b.deleted_at IS NULL AND s.tenant_id='%s';
'''%(tenant,tenant)


def add_rows(mapping,rows):
    if not isinstance(rows,list) or len(rows)>1000:raise ValueError('Unexpected native mapping response')
    for line in rows:
        if not isinstance(line,str) or len(line)>512:raise ValueError('Malformed native mapping row')
        row=json.loads(line,object_pairs_hook=common.unique)
        if not isinstance(row,list) or len(row)!=2:raise ValueError('Malformed native observer mapping')
        key,account=row
        if (not isinstance(key,str) or not re.fullmatch(r'[hn]:[0-9a-f]{64}',key)
                or type(account) is not int or not 0<account<=common.MAX_ID):
            raise ValueError('Invalid native observer fingerprint')
        if key in mapping and mapping[key]!=account:raise ValueError('Conflicting observer account mapping')
        mapping[key]=account
    if len(mapping)>common.MAX_KEYS:raise ValueError('Observer mapping exceeds its resource bound')


def publish(config,document,gid):
    if os.geteuid()!=0 or not 0<gid<=65534:raise ValueError('Root with an isolated reader group is required')
    directory=common.map_directory(config,gid)
    common.validate_mapping(document,config['tenant_id'])
    raw=(json.dumps(document,sort_keys=True,separators=(',',':'))+'\n').encode()
    if len(raw)>common.MAX_MAPPING:raise ValueError('Observer mapping exceeds its resource bound')
    target=directory/'accounts.json'
    if os.path.lexists(target):common.read(target,maximum=common.MAX_MAPPING,gid=gid,modes=(0o640,))
    fd,name=tempfile.mkstemp(prefix='.pauk-map-',dir=directory)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(raw);os.fchown(stream.fileno(),0,gid);os.fchmod(stream.fileno(),0o640)
            stream.flush();os.fsync(stream.fileno())
        os.replace(name,target)
        parent=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(parent)
        finally:os.close(parent)
    finally:Path(name).unlink(missing_ok=True)


def refresh(config,pg,gid):
    if os.geteuid()!=0:raise ValueError('The account mapper requires Root')
    directory=common.map_directory(config,gid)
    fd=os.open(directory/'.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)!=0o600:
            raise ValueError('Unsafe observer mapping lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        before=pg.database_source_identity(require_controller=True)
        source=pg.Snapshot('vpn-platform-postgres')
        try:
            source.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout='8s';")
            if (source.query('SHOW transaction_read_only;')!=['on']
                    or source.query('SHOW transaction_isolation;')!=['repeatable read']):
                raise ValueError('Observer mapping requires a read-only repeatable snapshot')
            tenant=common.identifier(config['tenant_id'])
            if source.query("SELECT tenant_id::text FROM bot_profiles WHERE tenant_id='%s' AND state='active';"%tenant)!=[tenant]:
                raise ValueError('Native observer identity is unavailable')
            source.query('DECLARE pauk_activity_map NO SCROLL CURSOR FOR '+query(tenant))
            mapping={};total=0
            while True:
                rows=source.query('FETCH FORWARD 1000 FROM pauk_activity_map;',timeout=15)
                add_rows(mapping,rows);total+=len(rows)
                if total>common.MAX_KEYS:raise ValueError('Observer mapping exceeds its resource bound')
                if not rows:break
            document={'schema':1,'purpose':common.MAP_PURPOSE,'tenant_id':tenant,
                      'generated_at':time.time(),'accounts':mapping}
        finally:source.close()
        if pg.database_source_identity(require_controller=True)!=before:
            raise ValueError('Observer database source changed during mapping')
        publish(config,document,gid)
        return {'status':'ready','fingerprints':len(document['accounts']),'customer_mutations':False,'readonly_snapshot':True}
    finally:os.close(fd)


def native_reader():
    # The installer creates private modules with mode 0600. Existing releases
    # may retain an executable or a shared read-only copy. Validate both
    # modules before loading the reader, which imports its sibling by path.
    for path in (NATIVE_PROGRAM, NATIVE_PROGRAM.with_name('postgres_reference.py')):
        common.read(path,maximum=1<<20,modes=(0o600,0o700,0o644))
    spec=importlib.util.spec_from_file_location('pauk_activity_native_postgres',NATIVE_PROGRAM)
    pg=importlib.util.module_from_spec(spec);spec.loader.exec_module(pg)
    return pg


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--config',type=Path,required=True)
    args=parser.parse_args();os.umask(0o077)
    # This reader does not need the bridge secret. The same Root-owned public
    # configuration is validated structurally; only the service hashes its key.
    config=common.validate_configuration(common.document(args.config,maximum=16384))
    reader=pwd.getpwnam('vpnplatform-activity')
    if reader.pw_uid==0:raise ValueError('Observer reader must be isolated')
    print(json.dumps(refresh(config,native_reader(),reader.pw_gid)))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError):
        raise SystemExit('Subscription account mapping unavailable; no customer data or credentials printed') from None
