#!/usr/bin/env python3
"""Private subscription-origin reports; no URL, token, IP or UA is persisted."""
import argparse
from contextlib import contextmanager
from datetime import datetime,timezone
import hmac
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import importlib.util
import json
import math
import os
from pathlib import Path
import pwd
import sqlite3
import stat
from threading import Lock,Thread
import time

spec=importlib.util.spec_from_file_location('pauk_activity_common',Path(__file__).with_name('common.py'))
common=importlib.util.module_from_spec(spec);spec.loader.exec_module(common)
VERSION='0.2.0'
MAX_LOG_FILES=16
MAX_LOG_BYTES=64<<20
BATCH_LIMIT=10000


class InvalidRecord(ValueError):pass


def check_event_log(info):
    # On a normal USR1 reopen Nginx gives its workers ownership of the new
    # file. The directory remains root-controlled. Require the exact worker
    # identity, observer group and mode both here and during detached replay.
    if (not stat.S_ISREG(info.st_mode) or info.st_gid != os.getegid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o640
            or info.st_size > MAX_LOG_BYTES):
        raise ValueError('Unsafe observer event log')
    if info.st_uid and (info.st_uid == os.geteuid() or info.st_uid != pwd.getpwnam('www-data').pw_uid):
        raise ValueError('Unexpected Nginx event writer')


SCHEMA='''
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY,value REAL NOT NULL);
CREATE TABLE IF NOT EXISTS offsets (file TEXT PRIMARY KEY,position INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1),tenant_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS observations (
 fingerprint TEXT NOT NULL,native TEXT NOT NULL,origin TEXT NOT NULL,
 first REAL NOT NULL,last REAL NOT NULL,account INTEGER,
 PRIMARY KEY(fingerprint,native,origin));
CREATE TABLE IF NOT EXISTS direct (
 account INTEGER NOT NULL,origin TEXT NOT NULL,first REAL NOT NULL,last REAL NOT NULL,
 PRIMARY KEY(account,origin));
'''


def stamp(value):return datetime.fromtimestamp(value,timezone.utc).isoformat()


class Observer:
    def __init__(self,config,secret):
        if os.geteuid()==0:raise ValueError('The subscription observer cannot run as Root')
        self.config,self.secret=config,secret
        self.directory=common.canonical(config['data_directory']);common.parents(self.directory.parent)
        info=self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or (info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))!=(os.geteuid(),os.getegid(),0o750):
            raise ValueError('Observer state directory ownership differs')
        self.database=self.directory/'activity.sqlite3';self.lock=Lock();self.last_collect=0
        self.batch_limit=BATCH_LIMIT
        self.log_directory=common.canonical(config['log_directory']);common.parents(self.log_directory)
        info=self.log_directory.lstat()
        if info.st_gid!=os.getegid() or stat.S_IMODE(info.st_mode) not in (0o750,0o751):
            raise ValueError('Observer log directory permissions differ')
        common.map_directory(config,os.getegid())

    @contextmanager
    def connection(self):
        if os.path.lexists(self.database):
            info=self.database.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1
                    or stat.S_IMODE(info.st_mode)!=0o640):raise ValueError('Unsafe observer database')
        db=sqlite3.connect(self.database,timeout=1.5)
        try:
            db.execute('PRAGMA busy_timeout=1500')
            with db:yield db
        finally:db.close()

    def identity(self,db):
        saved=db.execute('SELECT tenant_id FROM identity WHERE singleton=1').fetchone()
        if saved is None:db.execute('INSERT INTO identity VALUES(1,?)',(self.config['tenant_id'],))
        elif saved[0]!=self.config['tenant_id']:raise ValueError('Observer database belongs to another tenant')

    def initialize(self):
        existed=os.path.lexists(self.database)
        # The service owns this directory and runs unprivileged. Root never
        # creates or repairs worker-writable SQLite files.
        old=os.umask(0o027)
        try:
            with self.connection() as db:
                db.executescript(SCHEMA);db.execute('PRAGMA journal_mode=WAL')
                if db.execute('PRAGMA quick_check').fetchone()!=('ok',):raise ValueError('Observer database failed integrity check')
                self.identity(db);db.execute("INSERT OR IGNORE INTO meta VALUES('started_at',?)",(time.time(),))
        finally:os.umask(old)
        if not existed:
            info=self.database.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid():raise ValueError('Observer database changed during initialization')
            self.database.chmod(0o640)

    def ingest(self,db,event,mapping):
        if not isinstance(event,dict) or set(event)!={'t','h','n','origin'}:return
        fingerprint,native=event['h'],event['n'];origin,when=event['origin'],event['t']
        if not isinstance(fingerprint,str) or not common.HEX.fullmatch(fingerprint):return
        if not isinstance(native,str) or native and not common.HEX.fullmatch(native):return
        if origin not in ('current','legacy') or type(when) not in (int,float) or not math.isfinite(when) or not 0<when<=time.time()+60:return
        account=mapping.get('n:'+native) if native else None
        if account is None:account=mapping.get('h:'+fingerprint)
        db.execute('''INSERT INTO observations VALUES(?,?,?,?,?,?) ON CONFLICT(fingerprint,native,origin)
          DO UPDATE SET first=min(first,excluded.first),last=max(last,excluded.last),account=COALESCE(account,excluded.account)''',
          (fingerprint,native,origin,when,when,account))

    def collect_once(self):
        if not self.lock.acquire(timeout=1):raise RuntimeError('Observer collector is busy')
        try:return self.collect_locked()
        finally:self.lock.release()

    def collect_locked(self):
        document=common.mapping(self.config,os.getegid());mapping=document['accounts']
        files=sorted(self.log_directory.glob('events.log*'),key=lambda p:p.name)
        if len(files)>MAX_LOG_FILES:raise ValueError('Observer log rotation exceeds its configured bound')
        caught_up=True;identities=set()
        with self.connection() as db:
            self.identity(db)
            for file in files:
                fd=os.open(file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
                with os.fdopen(fd,'rb') as source:
                    info=os.fstat(source.fileno())
                    check_event_log(info)
                    identity=str(info.st_dev)+':'+str(info.st_ino);identities.add(identity)
                    saved=db.execute('SELECT position FROM offsets WHERE file=?',(identity,)).fetchone()
                    offset=saved[0] if saved and 0<=saved[0]<=info.st_size else 0
                    source.seek(offset)
                    for _ in range(self.batch_limit):
                        position=source.tell()
                        if position>=info.st_size:break
                        line=source.readline(min(4096,info.st_size-position))
                        if not line or not line.endswith(b'\n'):
                            source.seek(position);break
                        try:self.ingest(db,json.loads(line,object_pairs_hook=common.unique),mapping)
                        except (ValueError,TypeError,AttributeError):pass
                    db.execute('INSERT INTO offsets VALUES(?,?) ON CONFLICT(file) DO UPDATE SET position=excluded.position',(identity,source.tell()))
                    if source.tell()<info.st_size:caught_up=False
            for (identity,) in db.execute('SELECT file FROM offsets').fetchall():
                if identity not in identities:db.execute('DELETE FROM offsets WHERE file=?',(identity,))
            for fingerprint,native in db.execute('SELECT fingerprint,native FROM observations WHERE account IS NULL').fetchall():
                account=mapping.get('n:'+native) if native else None
                if account is None:account=mapping.get('h:'+fingerprint)
                if account is not None:db.execute('UPDATE observations SET account=? WHERE fingerprint=? AND native=? AND account IS NULL',(account,fingerprint,native))
        self.last_collect=time.monotonic()
        return {'caught_up':caught_up,'account_ids':set(mapping.values())}

    def report(self):
        snapshot=self.collect_once()
        if not snapshot['caught_up']:raise RuntimeError('Observer snapshot is incomplete')
        with self.connection() as db:
            self.identity(db)
            if time.monotonic()-self.last_collect>15:raise RuntimeError('Observer is unavailable')
            started=dict(db.execute('SELECT key,value FROM meta'))['started_at']
            rows=db.execute('''SELECT account,origin,min(first),max(last) FROM (
              SELECT account,origin,first,last FROM observations WHERE account IS NOT NULL
              UNION ALL SELECT account,origin,first,last FROM direct)
              GROUP BY account,origin''').fetchall()
        accounts={}
        if type(started) not in (int,float) or not math.isfinite(started) or not 0<started<=time.time()+60:
            raise ValueError('Invalid observer database time')
        for account,origin,first,last in rows:
            if account in snapshot['account_ids']:
                if (type(account) is not int or origin not in ('current','legacy')
                        or any(type(value) not in (int,float) or not math.isfinite(value) for value in [first,last])
                        or not 0<first<=last<=time.time()+60):raise ValueError('Invalid observer database observation')
                accounts.setdefault(str(account),{})[origin]={'first':stamp(first),'last':stamp(last)}
        return {'version':VERSION,'started_at':stamp(started),'tenant_id':self.config['tenant_id'],
                'observed_at':stamp(time.time()),'accounts':accounts}

    def record(self,account,origin):
        if type(account) is not int or not 0<account<=common.MAX_ID or origin not in ('current','legacy'):
            raise InvalidRecord('Invalid observer account or entry type')
        common.mapping(self.config,os.getegid())
        # A newly purchased account may precede the next mapping refresh. Keep
        # its authenticated observation, but export it only after the Root map
        # confirms that account belongs to this tenant.
        now=time.time()
        with self.connection() as db:
            self.identity(db)
            db.execute('''INSERT INTO direct VALUES(?,?,?,?) ON CONFLICT(account,origin)
                DO UPDATE SET last=max(last,excluded.last)''',(account,origin,now,now))

    def collect(self):
        while True:
            try:self.collect_once()
            except (OSError,ValueError,KeyError,RuntimeError,sqlite3.Error):pass
            time.sleep(1)


class Server(ThreadingHTTPServer):
    daemon_threads=True


class Handler(BaseHTTPRequestHandler):
    server_version='';sys_version=''
    def setup(self):super().setup();self.connection.settimeout(5)
    def log_message(self,*args):pass
    def send(self,status,payload):
        body=json.dumps(payload,separators=(',',':')).encode()
        self.send_response(status);self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','private, no-store');self.send_header('Content-Length',str(len(body)))
        self.end_headers();self.wfile.write(body)
    def authorized(self):
        values=self.headers.get_all('X-Pauk-Store-Directory-Key',[])
        return (self.path=='/_internal/subscription-activity' and len(values)==1
                and hmac.compare_digest(values[0].encode(),self.server.observer.secret.encode()))
    def do_GET(self):
        if not self.authorized():return self.send(404,{})
        try:result=self.server.observer.report()
        except (OSError,ValueError,KeyError,RuntimeError,sqlite3.Error):return self.send(503,{})
        self.send(200,result)
    def do_POST(self):
        if not self.authorized():return self.send(404,{})
        try:
            lengths=self.headers.get_all('Content-Length',[])
            if len(lengths)!=1 or self.headers.get('Transfer-Encoding'):raise ValueError()
            size=int(lengths[0])
            if not 0<size<=1024:raise ValueError()
            body=json.loads(self.rfile.read(size),object_pairs_hook=common.unique)
            if not isinstance(body,dict) or set(body)!={'account_id','origin'}:raise ValueError()
        except (OSError,ValueError,TypeError):return self.send(400,{})
        try:self.server.observer.record(body['account_id'],body['origin'])
        except InvalidRecord:return self.send(400,{})
        except (ValueError,TypeError):return self.send(503,{})
        except (OSError,KeyError,RuntimeError,sqlite3.Error):return self.send(503,{})
        self.send(200,{'recorded':True})


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--config',type=Path,required=True)
    args=parser.parse_args();secret=os.environ.get('PAUK_STORE_DIRECTORY_KEY','')
    config=common.configuration(args.config,secret);observer=Observer(config,secret);observer.initialize()
    server=Server(('127.0.0.1',config['port']),Handler);server.observer=observer
    Thread(target=observer.collect,daemon=True).start();server.serve_forever()


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError,sqlite3.Error):
        raise SystemExit('Subscription observer unavailable; inspect its protected installation state') from None
