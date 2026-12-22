#!/usr/bin/env python3
"""Real unprivileged HTTP/SQLite and private Nginx/njs; synthetic identities only.

No production service/config is changed. Only nonce-bound fixture processes,
loopback listeners and filesystem paths are created and removed.
"""
import base64
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import time
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import ProxyHandler,Request,build_opener

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'distribution/0.12.113/observer'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


common=module('activity_common_tested',SOURCE/'common.py')
mapper=module('activity_mapper_tested',SOURCE/'account_map.py')
TENANT='00000000-0000-4000-8000-000000000111'
OTHER='00000000-0000-4000-8000-000000000222'
UID=GID=65534


def free_port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux Root')
class ObserverTests(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        parent=Path('/var/lib/pauk-observer-tests')
        if not parent.exists():parent.mkdir(mode=0o755);parent.chmod(0o755)
        common.parents(parent)
        self.base=parent/secrets.token_hex(12);self.base.mkdir(mode=0o755);self.base.chmod(0o755)
        self.secret=secrets.token_urlsafe(32);self.children=[]
        self.code=self.base/'code';self.code.mkdir(mode=0o755);self.code.chmod(0o755)
        for p in SOURCE.iterdir():
            if p.is_file():target=self.code/p.name;target.write_bytes(p.read_bytes());target.chmod(0o644)
        self.state=self.base/'state';self.maps=self.base/'maps';self.logs=self.base/'logs'
        for p in [self.state,self.maps,self.logs]:p.mkdir(mode=0o750);p.chmod(0o750);os.chown(p,UID if p==self.state else 0,GID)
        self.config={'schema':1,'purpose':common.PURPOSE,'nonce':secrets.token_hex(24),'tenant_id':TENANT,
            'key_sha256':hashlib.sha256(self.secret.encode()).hexdigest(),'port':free_port(),
            'data_directory':str(self.state),'map_directory':str(self.maps),'log_directory':str(self.logs)}
        self.cfg=self.base/'config.json';self.write(self.cfg,json.dumps(self.config).encode(),0o644)
        self.marker=self.maps/'.pauk-owner.json'
        self.marker_bytes=json.dumps({'purpose':common.DIRECTORY_PURPOSE,'nonce':self.config['nonce'],'path':str(self.maps)}).encode()
        self.write(self.marker,self.marker_bytes,0o644,gid=GID)
        self.alias='fixture_alias_'+secrets.token_urlsafe(18)
        self.hash=hashlib.sha256(self.alias.encode()).hexdigest()
        self.native_raw=bytes(range(56));self.native=base64.urlsafe_b64encode(self.native_raw).decode().rstrip('=')
        self.native_hash=hashlib.sha256(self.native_raw).hexdigest()
        self.accounts={'h:'+self.hash:12,'n:'+self.native_hash:13}
        self.publish();self.log=self.logs/'events.log';self.write(self.log,b'',0o640,gid=GID)
        self.opener=build_opener(ProxyHandler({}))
        self.url='http://127.0.0.1:'+str(self.config['port'])+'/_internal/subscription-activity'

    def write(self,path,data,mode=0o640,gid=0):
        path.write_bytes(data);os.chown(path,0,gid);path.chmod(mode)

    def publish(self):
        value={'schema':1,'purpose':common.MAP_PURPOSE,'tenant_id':TENANT,'generated_at':time.time(),'accounts':self.accounts}
        mapper.publish(self.config,value,GID)

    def append(self,origin='current',when=None,fingerprint=None,native=''):
        value={'t':time.time() if when is None else when,'h':fingerprint or self.hash,'n':native,'origin':origin}
        with self.log.open('ab') as target:target.write(json.dumps(value).encode()+b'\n')

    def launch(self,*,batch=None,busy=False):
        command=['/usr/bin/python3','-I','-B',str(self.code/'service.py'),'--config',str(self.cfg)]
        if batch is not None or busy:
            # Private process instrumentation controls scheduling only. Actual
            # production Observer/Handler/Server and filesystem checks execute.
            driver=self.code/'fixture_driver.py'
            code="""import importlib.util,os,sys
from pathlib import Path
s=importlib.util.spec_from_file_location('real_observer',Path(__file__).with_name('service.py'))
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
secret=os.environ['PAUK_STORE_DIRECTORY_KEY'];c=m.common.configuration(Path(sys.argv[1]),secret)
o=m.Observer(c,secret);o.initialize()
"""
            if batch is not None:code+='o.batch_limit='+str(batch)+'\n'
            if busy:code+='o.lock.acquire()\n'
            code+="server=m.Server(('127.0.0.1',c['port']),m.Handler);server.observer=o;server.serve_forever()\n"
            self.write(driver,code.encode(),0o644)
            command=['/usr/bin/python3','-I','-B',str(driver),str(self.cfg)]
        child=subprocess.Popen(command,user=UID,group=GID,extra_groups=[],cwd='/',
            env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','PAUK_STORE_DIRECTORY_KEY':self.secret},
            stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.children.append(child)
        deadline=time.monotonic()+8
        while True:
            if child.poll() is not None:raise AssertionError('Owned unprivileged observer exited; private diagnostic retained by child only')
            try:
                # Unauthorized readiness must be404 even for a busy collector.
                status,_=self.request(auth=False)
                if status==404:break
            except OSError:pass
            if time.monotonic()>deadline:raise AssertionError('Owned observer did not bind its private loopback listener')
            time.sleep(.05)
        return child

    def request(self,body=None,*,auth=True,raw=None):
        data=raw if raw is not None else json.dumps(body).encode() if body is not None else None
        headers={'Content-Type':'application/json'}
        if auth:headers['X-Pauk-Store-Directory-Key']=self.secret
        try:
            with self.opener.open(Request(self.url,headers=headers,data=data),timeout=4) as response:
                self.assertEqual(response.headers['Cache-Control'],'private, no-store')
                return response.status,json.load(response)
        except HTTPError as error:
            with error:return error.code,json.load(error)

    def stop(self,child):
        if child.poll() is None:child.terminate()
        try:child.communicate(timeout=8)
        except subprocess.TimeoutExpired:child.kill();child.communicate(timeout=5)

    def tearDown(self):
        for child in reversed(self.children):self.stop(child)
        self.assertTrue(all(child.poll() is not None for child in self.children))
        assert self.base.resolve().parent==Path('/var/lib/pauk-observer-tests')
        shutil.rmtree(self.base)

    def test_actual_unprivileged_api_records_fingerprints_and_keeps_unknown_accounts_private(self):
        child=self.launch();self.append('legacy',when=time.time()-4);self.append('current')
        self.append('current',fingerprint='a'*64,native=self.native_hash)
        self.assertEqual(self.request(auth=False),(404,{}))
        status,result=self.request();self.assertEqual(status,200);self.assertEqual(set(result['accounts']),{'12','13'})
        self.assertEqual(set(result['accounts']['12']),{'current','legacy'})
        for secret in [self.alias,self.native,self.secret,'127.0.0.1','INCY']:
            self.assertNotIn(secret,json.dumps(result))
        self.assertEqual(self.request({'account_id':14,'origin':'current'})[0],200)
        self.assertNotIn('14',self.request()[1]['accounts'])
        self.accounts['h:'+'b'*64]=14;self.publish()
        before=self.request()[1];self.assertIn('14',before['accounts'])
        self.stop(child);self.launch();after=self.request()[1]
        self.assertEqual(before['started_at'],after['started_at']);self.assertEqual(before['accounts'],after['accounts'])
        self.assertEqual((self.state/'activity.sqlite3').stat().st_uid,UID)

    def test_partial_records_and_backlog_refuse_a_stale_success_then_catch_up(self):
        self.launch(batch=1);self.append('legacy');self.append('current')
        self.assertEqual(self.request()[0],503)
        self.assertEqual(self.request()[0],200)
        with self.log.open('ab') as out:out.write(json.dumps({'t':time.time(),'h':self.hash,'n':'','origin':'legacy'}).encode())
        self.assertEqual(self.request()[0],503)
        with self.log.open('ab') as out:out.write(b'\n')
        self.assertEqual(self.request()[0],200)

    def test_busy_collector_returns_bounded_unavailable(self):
        self.launch(busy=True);before=time.monotonic();self.assertEqual(self.request()[0],503)
        self.assertLess(time.monotonic()-before,2.5)

    def test_stale_or_foreign_mapping_and_duplicate_json_are_unavailable(self):
        self.launch();path=self.maps/'accounts.json';original=path.read_bytes()
        for key,value in [('generated_at',time.time()-181),('tenant_id',OTHER)]:
            bad=json.loads(original);bad[key]=value;self.write(path,json.dumps(bad).encode(),gid=GID)
            self.assertEqual(self.request()[0],503)
            self.assertEqual(self.request({'account_id':12,'origin':'current'})[0],503)
        duplicate=original.rstrip()[:-1]+b',"tenant_id":"'+TENANT.encode()+b'"}'
        self.write(path,duplicate,gid=GID);self.assertEqual(self.request()[0],503)
        self.write(path,original,gid=GID);self.assertEqual(self.request()[0],200)

    def test_rotation_unsafe_log_and_tenant_bound_database(self):
        child=self.launch();self.append('legacy',when=time.time()-10);self.assertEqual(self.request()[0],200)
        self.log.rename(self.logs/'events.log.1');self.write(self.log,b'',gid=GID);self.append('current')
        self.assertEqual(set(self.request()[1]['accounts']['12']),{'current','legacy'})
        target=self.base/'honeypot';target.write_bytes(b'untouched');self.log.unlink();self.log.symlink_to(target)
        self.assertEqual(self.request()[0],503);self.assertEqual(target.read_bytes(),b'untouched')
        self.log.unlink();os.mkfifo(self.log,0o640);os.chown(self.log,0,GID)
        self.assertEqual(self.request()[0],503)
        self.log.unlink();self.write(self.log,b'',gid=GID)
        code="import sqlite3,sys;d=sqlite3.connect(sys.argv[1]);d.execute('UPDATE identity SET tenant_id=?',(sys.argv[2],));d.commit();d.close()"
        changed=subprocess.run(['/usr/bin/python3','-I','-c',code,str(self.state/'activity.sqlite3'),OTHER],
            user=UID,group=GID,extra_groups=[],capture_output=True,timeout=5)
        self.assertEqual(changed.returncode,0);self.assertEqual(self.request()[0],503)

    def test_malformed_record_and_duplicate_authorization_are_refused(self):
        self.launch()
        for body in [{'account_id':True,'origin':'current'},{'account_id':0,'origin':'current'},
                     {'account_id':12,'origin':'other'},{'account_id':12,'origin':'current','extra':1}]:
            self.assertEqual(self.request(body)[0],400)
        self.assertEqual(self.request(raw=b'{"account_id":12,"account_id":13,"origin":"current"}')[0],400)
        client=http.client.HTTPConnection('127.0.0.1',self.config['port'],timeout=3)
        try:
            client.putrequest('GET','/_internal/subscription-activity')
            client.putheader('X-Pauk-Store-Directory-Key',self.secret)
            client.putheader('X-Pauk-Store-Directory-Key',self.secret);client.endheaders()
            response=client.getresponse();self.assertEqual(response.status,404);response.read()
        finally:client.close()

    def test_root_publisher_preserves_unsafe_destination_and_never_follows_fixed_temp_name(self):
        target=self.base/'honeypot';target.write_bytes(b'untouched')
        trap=self.maps/'accounts.json.tmp';trap.symlink_to(target);os.lchown(trap,UID,GID)
        self.publish();self.assertEqual(target.read_bytes(),b'untouched')
        path=self.maps/'accounts.json';path.unlink();path.symlink_to(target)
        with self.assertRaises((OSError,ValueError)):self.publish()
        self.assertEqual(target.read_bytes(),b'untouched');path.unlink()
        os.chown(self.maps,UID,GID)
        with self.assertRaises(ValueError):self.publish()
        self.assertFalse(path.exists());os.chown(self.maps,0,GID)

    def test_exporter_hashes_aliases_refuses_conflicts_and_has_explicit_read_tenant(self):
        rows=[json.dumps(['h:'+self.hash,12]),json.dumps(['n:'+self.native_hash,13])]
        mapping={};mapper.add_rows(mapping,rows)
        self.assertEqual(mapping,self.accounts);self.assertNotIn(self.alias,json.dumps(mapping))
        with self.assertRaises(ValueError):mapper.add_rows(mapping,[json.dumps(['h:'+self.hash,14])])
        with self.assertRaises(ValueError):mapper.add_rows(mapping,[json.dumps([self.alias,12])])
        with self.assertRaises(ValueError):mapper.query("' OR true;--")
        self.assertEqual(mapper.query(TENANT).count(TENANT),2)
        self.assertIn("sha256(convert_to(a.alias,'UTF8'))",mapper.query(TENANT))

    def test_mapper_uses_actual_snapshot_row_protocol_and_refuses_changed_sources(self):
        class Snapshot:
            def __init__(inner,name):inner.fetches=0;inner.closed=False;self.assertEqual(name,'vpn-platform-postgres');pg.snapshot=inner
            def query(inner,sql,**kwargs):
                if sql.startswith('BEGIN '):self.assertIn('READ ONLY',sql);return []
                if sql=='SHOW transaction_read_only;':return ['on']
                if sql=='SHOW transaction_isolation;':return ['repeatable read']
                if sql.startswith('SELECT tenant_id::text'):return [TENANT]
                if sql.startswith('DECLARE '):self.assertIn('NO SCROLL CURSOR',sql);return []
                if sql.startswith('FETCH '):
                    inner.fetches+=1
                    return [json.dumps(['h:'+self.hash,12])] if inner.fetches==1 else []
                raise AssertionError('Unexpected observer SQL shape')
            def close(inner):inner.closed=True
        class PG:
            def __init__(inner):inner.calls=0;inner.changed=False
            def database_source_identity(inner,**kwargs):
                self.assertEqual(kwargs,{'require_controller':True});inner.calls+=1
                return {'source':'changed' if inner.changed and inner.calls%2==0 else 'same'}
        PG.Snapshot=Snapshot
        pg=PG();result=mapper.refresh(self.config,pg,GID)
        self.assertTrue(result['readonly_snapshot']);self.assertTrue(pg.snapshot.closed)
        self.assertEqual(common.mapping(self.config,GID)['accounts'],{'h:'+self.hash:12})
        before=(self.maps/'accounts.json').read_bytes();pg.changed=True
        with self.assertRaises(ValueError):mapper.refresh(self.config,pg,GID)
        self.assertTrue(pg.snapshot.closed);self.assertEqual((self.maps/'accounts.json').read_bytes(),before)

    def test_root_cli_and_invalid_public_configuration_fail_without_touching_worker_database(self):
        result=subprocess.run(['/usr/bin/python3','-I','-B',str(self.code/'service.py'),'--config',str(self.cfg)],
            env={'PATH':'/usr/bin:/bin','PAUK_STORE_DIRECTORY_KEY':self.secret},capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0);self.assertFalse((self.state/'activity.sqlite3').exists())
        self.assertNotIn(self.secret.encode(),result.stdout+result.stderr)
        for key,value in [('nonce',True),('key_sha256',12),('port',True),('data_directory',None)]:
            bad=dict(self.config);bad[key]=value
            with self.assertRaises(ValueError):common.validate_configuration(bad)

    def test_mapper_loader_uses_the_two_installed_native_files(self):
        private=self.base/'native';private.mkdir(mode=0o700)
        program=private/'native_postgres_backup.py'
        reference=private/'postgres_reference.py'
        for item in (program,reference):
            self.write(item,(SOURCE.parent/'support'/item.name).read_bytes(),0o600)
        with patch.object(mapper,'NATIVE_PROGRAM',program):
            for mode in (0o600,0o644,0o700):
                program.chmod(mode);reference.chmod(mode)
                self.assertTrue(callable(mapper.native_reader().Snapshot))
            for item in (program,reference):
                item.chmod(0o660)
                with self.assertRaises(ValueError):mapper.native_reader()
                item.chmod(0o600)
            self.assertEqual(program.stat().st_mode & 0o777,0o600)
            self.assertEqual(reference.stat().st_mode & 0o777,0o600)

    def test_mapper_main_with_private_native_modules(self):
        # Isolate only the user lookup and database connection. Invoke the
        # actual argument parser, loader, read-only mapping and publication.
        private=self.base/'native';private.mkdir(mode=0o700)
        program=private/'native_postgres_backup.py'
        self.write(private/'postgres_reference.py',b'# test reference\n',0o600)
        fixture="""def database_source_identity(*,require_controller):
    assert require_controller
    return {'fixture':True}

class Snapshot:
    def __init__(self,name):
        assert name=='vpn-platform-postgres'
        self.rows=['["h:HASH",42]']
    def query(self,sql,**options):
        if sql.startswith('BEGIN '):
            assert 'READ ONLY' in sql
            return []
        if sql=='SHOW transaction_read_only;':return ['on']
        if sql=='SHOW transaction_isolation;':return ['repeatable read']
        if sql.startswith('SELECT tenant_id::text'):return ['TENANT']
        if sql.startswith('DECLARE '):return []
        if sql.startswith('FETCH '):
            rows,self.rows=self.rows,[]
            return rows
        raise AssertionError('unexpected query')
    def close(self):pass
"""
        self.write(program,fixture.replace('TENANT',TENANT).replace('HASH',self.hash).encode(),0o600)
        harness="""import importlib.util,pwd,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location('cli',sys.argv[1])
cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
cli.NATIVE_PROGRAM=Path(sys.argv[2])
reader=pwd.getpwuid(65534)
assert reader.pw_gid==65534
lookup=pwd.getpwnam
cli.pwd.getpwnam=lambda name:reader if name=='vpnplatform-activity' else lookup(name)
sys.argv=[sys.argv[1],*sys.argv[3:]]
cli.main()
"""
        result=subprocess.run(['/usr/bin/python3','-I','-B','-c',harness,str(self.code/'account_map.py'),
                              str(program),'--config',str(self.cfg)],capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout),{'status':'ready','fingerprints':1,
                         'readonly_snapshot':True,'customer_mutations':False})
        self.assertEqual(common.mapping(self.config,GID)['accounts'],{'h:'+self.hash:42})
        self.assertFalse((self.state/'activity.sqlite3').exists())
        self.assertEqual(program.stat().st_mode & 0o777,0o600)

    @unittest.skipUnless(shutil.which('nginx'),'Requires actual Nginx')
    def test_commerce_proxy_binds_entry_to_hostname_and_overwrites_forged_proofs(self):
        config=module('activity_commerce_config_tested',ROOT/'distribution/0.12.113/support/commerce_config.py')
        class Backend(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                value={'entry':self.headers.get('X-Pauk-Subscription-Entry'),
                    'proof_sha256':hashlib.sha256(self.headers.get('X-Pauk-Subscription-Proof','').encode()).hexdigest(),
                    'proxy_sha256':hashlib.sha256(self.headers.get('X-Pauk-Proxy-Secret','').encode()).hexdigest(),
                    'hwid':self.headers.get('X-Hwid')}
                body=json.dumps(value).encode();self.send_response(200);self.send_header('Content-Length',str(len(body)))
                self.end_headers();self.wfile.write(body)
        backend=ThreadingHTTPServer(('127.0.0.1',0),Backend);Thread(target=backend.serve_forever,daemon=True).start()
        folder=self.base/'proxy';folder.mkdir(mode=0o700);front=free_port();plain=free_port()
        self.assertNotEqual(front,plain)
        proxy_secret=secrets.token_urlsafe(32);headerfile=folder/'headers.conf'
        self.write(headerfile,config.proxy_headers(proxy_secret,activity_key=self.secret),0o600)
        site=config.nginx_site('https://shop.example.test','/fixture-cert.pem','/fixture-key.pem',subscription_activity=True)
        self.assertEqual(site.count('listen 443 ssl http2;'),1);self.assertEqual(site.count('include /etc/pauk-commerce/nginx-proxy-headers.conf;'),1)
        site=site.replace('listen 443 ssl http2;','listen 127.0.0.1:'+str(front)+';')
        site=site.replace('listen 80;','listen 127.0.0.1:'+str(plain)+';')
        site=site.replace('/etc/pauk-commerce/nginx-proxy-headers.conf',str(headerfile))
        site=site.replace('http://127.0.0.1:8088','http://127.0.0.1:'+str(backend.server_port))
        site='\n'.join(line for line in site.splitlines() if not line.strip().startswith(('ssl_certificate ','ssl_certificate_key ')))
        text=f'''user nobody nogroup;
pid {folder}/pid;
lock_file {folder}/lock;
error_log {folder}/error.log crit;
events {{ worker_connections 32; }}
http {{
access_log off;
client_body_temp_path {folder}/body;
proxy_temp_path {folder}/proxy;
fastcgi_temp_path {folder}/fastcgi;
uwsgi_temp_path {folder}/uwsgi;
scgi_temp_path {folder}/scgi;
{site}
}}
'''
        path=folder/'nginx.conf';self.write(path,text.encode(),0o600)
        child=subprocess.Popen(['nginx','-p',str(folder)+'/', '-c',str(path),'-g','daemon off; master_process on;'],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE);self.children.append(child)
        try:
            deadline=time.monotonic()+5
            while True:
                if child.poll() is not None:raise AssertionError('Private commerce proxy rejected its own configuration; credentials withheld')
                try:
                    with socket.create_connection(('127.0.0.1',front),timeout=.2):break
                except OSError:pass
                if time.monotonic()>deadline:raise AssertionError('Private commerce proxy did not bind')
                time.sleep(.05)
            for host,expected in [('shop.example.test','current'),('old.example.test','legacy')]:
                client=http.client.HTTPConnection('127.0.0.1',front,timeout=3)
                try:
                    client.request('GET','/s/fixture-not-a-real-subscription',headers={'Host':host,'X-Hwid':'fixture-device',
                        'X-Pauk-Subscription-Entry':'current','X-Pauk-Subscription-Proof':'forged','X-Pauk-Proxy-Secret':'forged'})
                    response=client.getresponse();self.assertEqual(response.status,200);value=json.loads(response.read())
                finally:client.close()
                self.assertEqual(value['entry'],expected);self.assertEqual(value['hwid'],'fixture-device')
                self.assertEqual(value['proof_sha256'],hashlib.sha256(self.secret.encode()).hexdigest())
                self.assertEqual(value['proxy_sha256'],hashlib.sha256(proxy_secret.encode()).hexdigest())
        finally:
            self.stop(child);backend.shutdown();backend.server_close()

    @unittest.skipUnless(shutil.which('nginx') and Path('/usr/lib/nginx/modules/ngx_http_js_module.so').is_file(),'Requires actual Nginx njs module')
    def test_actual_private_nginx_njs_logs_only_successful_profile_fingerprints(self):
        folder=self.base/'nginx';folder.mkdir(mode=0o700);port=free_port()
        conf=f'''load_module /usr/lib/nginx/modules/ngx_http_js_module.so;
user nobody nogroup;
pid {folder}/pid;
lock_file {folder}/lock;
error_log {folder}/error.log crit;
events {{ worker_connections 32; }}
http {{
    client_body_temp_path {folder}/body;
    proxy_temp_path {folder}/proxy;
    fastcgi_temp_path {folder}/fastcgi;
    uwsgi_temp_path {folder}/uwsgi;
    scgi_temp_path {folder}/scgi;
    js_import activity from {self.code}/activity.js;
    js_set $pauk_subscription_activity activity.event;
    map "$server_port:$host" $pauk_activity_origin {{ default ""; "{port}:current.example.test" current; "{port}:legacy.example.test" legacy; }}
    map $http_x_pauk_subscription_relay $pauk_activity_relay {{ default 0; "{self.secret}" 1; }}
    map $pauk_subscription_activity $pauk_activity_loggable {{ "" 0; default 1; }}
    log_format private_event escape=none '$pauk_subscription_activity';
    server {{
        listen 127.0.0.1:{port};
        access_log {self.log} private_event if=$pauk_activity_loggable;
        location ~ /(browser|info)$ {{ default_type text/html; return 200 '<html></html>'; }}
        location ~ /image$ {{ default_type image/svg+xml; return 200 '<svg/>'; }}
        location = /sub/rejected_fixture_token {{ return 404; }}
        location / {{ default_type application/json; return 200 '{{"outbounds":[]}}'; }}
    }}
}}
'''
        config=folder/'nginx.conf';self.write(config,conf.encode(),0o600)
        child=subprocess.Popen(['nginx','-p',str(folder)+'/', '-c',str(config),'-g','daemon off; master_process on;'],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE);self.children.append(child)
        deadline=time.monotonic()+5
        while True:
            if child.poll() is not None:raise AssertionError('Private fixture Nginx rejected its own configuration; credentials withheld')
            try:
                with socket.create_connection(('127.0.0.1',port),timeout=.2):break
            except OSError:pass
            if time.monotonic()>deadline:raise AssertionError('Private Nginx did not become ready')
            time.sleep(.05)
        def get(path,headers=None,method='GET'):
            client=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
            try:
                client.request(method,path,headers={'Host':'current.example.test','User-Agent':'INCY fixture',**(headers or {})})
                result=client.getresponse();status=result.status;result.read();return status
            finally:client.close()
        self.assertEqual(get('/sub/'+self.alias),200)
        self.assertEqual(get('/sub/'+self.alias,{'Host':'legacy.example.test'}),200)
        self.assertEqual(get('/sub/'+self.native),200)
        for path,headers,method in [('/sub/'+self.alias,{'X-Pauk-Subscription-Relay':self.secret},'GET'),
                ('/sub/'+self.alias,{'User-Agent':'PAUK-Health'},'GET'),
                ('/sub/'+self.alias,{'User-Agent':'Browser','Accept':'text/html'},'GET'),
                ('/sub/'+self.alias,{},'POST'),('/sub/'+self.alias+'/browser',{},'GET'),
                ('/sub/'+self.alias+'?format=info',{},'GET'),('/sub/'+self.alias+'/image',{},'GET'),
                ('/not-a-subscription/'+self.alias,{},'GET'),('/sub/rejected_fixture_token',{},'GET')]:get(path,headers,method)
        self.stop(child)
        raw=self.log.read_bytes();events=[json.loads(line) for line in raw.splitlines()]
        self.assertEqual(len(events),3)
        self.assertEqual({row['origin'] for row in events},{'current','legacy'})
        self.assertEqual(events[-1]['n'],self.native_hash)
        for secret in [self.alias,self.native,self.secret,'127.0.0.1','INCY','/sub/']:self.assertNotIn(secret.encode(),raw)


if __name__=='__main__':unittest.main(verbosity=2)
