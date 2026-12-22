#!/usr/bin/env python3
"""Real isolated PostgreSQL, synthetic rows only; no application/Telegram startup."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
SUPPORT=ROOT/'distribution/0.12.113/support'


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def run(args,**kwargs):
    result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=180,**kwargs)
    if result.returncode:raise RuntimeError(Path(args[0]).name+' fixture command failed')
    return result.stdout


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--image',required=True)
    parser.add_argument('--uid',type=int,required=True)
    parser.add_argument('--gid',type=int,required=True)
    args=parser.parse_args()
    if os.geteuid()!=0:raise RuntimeError('Run in an isolated Linux root fixture')
    if not __import__('re').fullmatch(r'sha256:[a-f0-9]{64}',args.image):raise ValueError('Use an immutable local PostgreSQL image')
    if not all(1<=n<=65533 for n in [args.uid,args.gid]):raise ValueError('Invalid non-root image identity')
    os.umask(0o077)
    native=load('native_fixture',SUPPORT/'native_postgres_backup.py')
    bot=load('bot_fixture',SUPPORT/'bot_host_backup_v2.py')
    nonce=secrets.token_hex(24)
    name='pauk-reference-fixture-'+nonce[:16]
    base=Path(tempfile.mkdtemp(prefix='pauk-reference-fixture-',dir='/var/tmp'))
    label='org.pauk.reference-fixture'
    passed=False
    try:
        argv=['docker','create','--name',name,'--label',label+'='+nonce,
              '--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
              '--user',f'{args.uid}:{args.gid}','--memory','512m','--pids-limit','96',
              '--tmpfs',f'/restore:rw,nosuid,nodev,size=256m,uid={args.uid},gid={args.gid},mode=0700',
              '--tmpfs','/tmp:rw,nosuid,nodev,size=16m,mode=1777',
              '--tmpfs',f'/var/run/postgresql:rw,nosuid,nodev,size=8m,uid={args.uid},gid={args.gid},mode=0750',
              '-e','PGDATA=/restore/pgdata','-e','POSTGRES_USER=fixture','-e','POSTGRES_DB=fixture',
              '-e','POSTGRES_PASSWORD=synthetic-fixture-only']
        image=json.loads(run(['docker','image','inspect',args.image]))[0]
        for volume in image['Config'].get('Volumes') or {}:
            if not volume.startswith('/var/lib/postgresql') or '..' in Path(volume).parts:raise ValueError('Unexpected image volume')
            argv+=['--tmpfs',f'{volume}:rw,nosuid,nodev,size=8m,uid={args.uid},gid={args.gid},mode=0700']
        run(argv+[args.image,'postgres','-c','listen_addresses=127.0.0.1'])
        run(['docker','start',name])
        sql=['docker','exec','-i',name,'psql','-h','127.0.0.1','-X','-qAt','-v','ON_ERROR_STOP=1','-U','fixture','-d','fixture']
        for _ in range(150):
            try:
                if run(sql,input=b'SELECT 1;').strip()==b'1':break
            except RuntimeError:pass
            time.sleep(0.2)
        else:raise RuntimeError('Synthetic PostgreSQL not ready')
        required=native.REQUIRED_TABLES|bot.REQUIRED_TABLES
        queries=[]
        for table in sorted(required):
            queries+=['CREATE TABLE '+table+'(id bigint PRIMARY KEY,name text);',
                      "INSERT INTO "+table+" VALUES(1,'Synthetic client data');"]
        queries+=[r'''
CREATE SCHEMA billing;
CREATE TABLE billing.quota_schedules(id int,device_limit int,reset_strategy text);
INSERT INTO billing.quota_schedules VALUES(1,2,'MONTH_ROLLING');
CREATE SCHEMA "a.b";
CREATE TABLE "a.b".c(id int,value text);
INSERT INTO "a.b".c VALUES(1,'separate schema');
CREATE SCHEMA a;
CREATE TABLE a."b.c"(id int,value text);
INSERT INTO a."b.c" VALUES(1,'separate table');
CREATE SCHEMA "Upper";
CREATE TABLE "Upper"."Ta""ble"(id int,value text);
INSERT INTO "Upper"."Ta""ble" VALUES(1,'quoted name');
CREATE TABLE billing.events(id int) PARTITION BY RANGE(id);
CREATE TABLE billing.events_2026 PARTITION OF billing.events FOR VALUES FROM (0) TO (100);
INSERT INTO billing.events VALUES(1);
''']
        run(sql,input='\n'.join(queries).encode())
        source_before=json.loads(run(['docker','inspect',name]))[0]
        tables=bot.database_dump(name,base/'original.dump')
        assert required<=tables.keys() and len(tables)==len(required)+6
        assert {'"a.b".c','a."b.c"','"Upper"."Ta""ble"','billing.quota_schedules'}<=tables.keys()
        assert tables['billing.events']['count']==tables['billing.events_2026']['count']==1
        new_check=bot.verify_dump(base/'original.dump',args.image,args.uid,args.gid,tables)
        assert new_check['source_snapshot_matched'] and new_check['table_reference_policy']==2
        legacy=bot.database_dump(name,base/'legacy.dump',policy=1)
        assert set(legacy)==required
        old_check=bot.verify_dump(base/'legacy.dump',args.image,args.uid,args.gid,legacy,policy=1)
        assert old_check['table_reference_policy']==1

        # An auxiliary-row change committed after export must not enter this dump.
        session=native.Snapshot(name)
        try:
            exported=session.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SELECT pg_export_snapshot();')[0]
            expected=native.decode_tables(session.query(native.references.sql()))
            run(sql,input=b"UPDATE billing.quota_schedules SET device_limit=50; UPDATE a.\"b.c\" SET value='changed';")
            with (base/'consistent.dump').open('xb') as target:
                native.run(['docker','exec',name,'sh','-ec',
                            'exec pg_dump --format=custom --no-owner --no-privileges --snapshot="$1" -U "$POSTGRES_USER" -d "$POSTGRES_DB"',
                            'pauk-reference-test',exported],output=target)
        finally:session.close()
        assert expected==tables
        consistent=native.inspect_dump(base/'consistent.dump',args.image,args.uid,args.gid,expected)
        assert consistent['source_snapshot_matched'] and consistent['table_reference_policy']==2
        changed=native.database_dump(name,base/'changed.dump')
        assert changed['billing.quota_schedules']!=tables['billing.quota_schedules']
        for verifier in [bot.verify_dump,native.inspect_dump]:
            try:verifier(base/'changed.dump',args.image,args.uid,args.gid,tables)
            except RuntimeError:pass
            else:raise AssertionError('Auxiliary client/limit change escaped full comparison')
        # Historical copies remain readable with their explicitly narrower scope.
        assert bot.verify_dump(base/'changed.dump',args.image,args.uid,args.gid,legacy,policy=1)['source_snapshot_matched']
        assert native.inspect_dump(base/'changed.dump',args.image,args.uid,args.gid,changed)['source_snapshot_matched']
        source_after=json.loads(run(['docker','inspect',name]))[0]
        assert source_before['Id']==source_after['Id'] and source_before['State']['StartedAt']==source_after['State']['StartedAt']
        passed=True
        print(json.dumps({'passed':True,'tables':len(tables),'legacy_public_tables':len(legacy),
                          'checks':['all user schemas','quoted table identity collision','partition parent and child',
                                    'legacy public-only compatibility','snapshot consistency under concurrent write',
                                    'auxiliary row corruption rejected by both verifiers','source not restarted'],
                          'network':'none','production_data_accessed':False}))
    finally:
        result=subprocess.run(['docker','inspect',name],capture_output=True,timeout=15)
        if result.returncode==0:
            current=json.loads(result.stdout)[0]
            if current['Config'].get('Labels',{}).get(label)!=nonce:raise RuntimeError('Foreign fixture container left untouched')
            run(['docker','rm','-f','-v',name])
        if passed:
            if base.resolve().parent!=Path('/var/tmp') or not base.name.startswith('pauk-reference-fixture-'):
                raise RuntimeError('Unsafe fixture cleanup target')
            shutil.rmtree(base)
        else:print(json.dumps({'failed_fixture_retained':str(base)}))


if __name__=='__main__':main()
