"""Protected root fixture, real Unix socket, fake Docker/SQL/process metadata."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import unittest
from urllib.parse import quote

source=Path(__file__).resolve().parents[1]/'distribution/0.12.113/support/native_postgres_backup.py'
spec=importlib.util.spec_from_file_location('source_identity_test',source);pg=importlib.util.module_from_spec(spec);spec.loader.exec_module(pg)


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires an isolated Linux root runner')
class DatabaseSourceTests(unittest.TestCase):
    def setUp(self):
        self.root=Path('/var/lib/pauk-source-identity-tests')/secrets.token_hex(10)
        self.root.mkdir(mode=0o700,parents=True)
        self.config=self.root/'control-plane.env'
        self.secret='fixture: password@encoded'
        self.sockets=self.root/'socket';self.sockets.mkdir(mode=0o755)
        self.socket=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        # Keep below Linux's AF_UNIX path length limit.
        self.socket.bind(str(self.sockets/'.s.PGSQL.5432'))
        os.chown(self.sockets,70,70);os.chmod(self.sockets,0o3775)
        os.chown(self.sockets/'.s.PGSQL.5432',70,70)
        self.proc=self.root/'proc';(self.proc/'123').mkdir(parents=True)
        self.pid=123;self.commands=[];self.inspect_count=0;self.foreign=False;self.changed=False;self.reorder=False
        self.native={'Id':'fixture-native-pg','Image':'sha256:'+'a'*64,
            'State':{'Running':True,'StartedAt':'fixture-epoch'},
            'Config':{'Env':['POSTGRES_DB=fixture','POSTGRES_USER=fixture_superuser','POSTGRES_PASSWORD=another-root-secret']},
            'HostConfig':{'NetworkMode':'none','PortBindings':{}},'NetworkSettings':{'Networks':{'none':{}}},
            'Mounts':[{'Type':'bind','Source':str(self.sockets),'Destination':'/var/run/postgresql','RW':True}]}
        self.configure('unix')

    def tearDown(self):
        self.socket.close()
        assert self.root.parent==Path('/var/lib/pauk-source-identity-tests')
        shutil.rmtree(self.root)

    def configure(self,transport):
        authority='app_role:'+quote(self.secret,safe='')+'@'
        if transport=='unix':
            self.uri='postgres://'+authority+'/fixture?host='+str(self.sockets)+'&sslmode=disable'
        else:
            self.uri='postgres://'+authority+'127.0.0.1:5432/fixture?sslmode=disable'
            self.native['HostConfig']={'NetworkMode':'bridge','PortBindings':{'5432/tcp':[{'HostIp':'127.0.0.1','HostPort':'5432'}]}}
            self.native['NetworkSettings']={'Networks':{'bridge':{}}};self.native['Mounts']=[]
        self.config.write_text('DATABASE_URL="'+self.uri+'"\n');self.config.chmod(0o600)
        (self.proc/'123/environ').write_bytes(('DATABASE_URL='+self.uri+'\0SAFE_TEST=1\0').encode())

    def command(self,args,*,stdin=None):
        self.commands.append((args,stdin))
        if args==['docker','inspect','vpn-platform-postgres']:
            self.inspect_count+=1
            value=copy.deepcopy(self.native)
            if self.changed and self.inspect_count>1:value['State']['StartedAt']='replacement-epoch'
            if self.reorder and self.inspect_count>1:value['Mounts'].reverse()
            return json.dumps([value]).encode()
        if args[:4]==['docker','exec','vpn-platform-postgres','id']:return b'70\n'
        if args[:4]==['docker','exec','vpn-platform-postgres','stat']:
            info=(self.sockets/'.s.PGSQL.5432').stat();return f'{info.st_dev}:{info.st_ino}\n'.encode()
        if args==['systemctl','show','vpn-platform-control-plane.service','-p','MainPID','--value']:return str(self.pid).encode()+b'\n'
        if args[:6]==['docker','exec','-i','vpn-platform-postgres','sh','-ec']:
            auth='pauk-source-proof' in args
            if auth:
                index=args.index('pauk-source-proof')
                self.assertEqual(args[index+2],'app_role')
                if stdin!=(self.secret+'\n').encode():raise RuntimeError('Fixture credential rejected')
            return json.dumps({'database':'fixture','oid':999 if self.foreign and auth else 123,'started':1000.25}).encode()
        self.fail('Unexpected command: fixture may not access real services')

    def identity(self,**options):
        return pg.database_source_identity(self.config,command=self.command,proc_root=self.proc,**options)

    def test_both_transports_authenticate_an_independent_application_role(self):
        for transport in ['unix','tcp']:
            self.configure(transport);value=self.identity(require_controller=True)
            self.assertEqual(value['database'],'fixture')
            self.assertEqual(value['transport'],'unix-socket' if transport=='unix' else 'loopback-tcp')
            self.assertNotIn(self.secret,json.dumps(value));self.assertNotIn(self.uri,json.dumps(value))
            for command,_ in self.commands:self.assertNotIn(self.secret,' '.join(command))

    def test_stopped_controller_can_be_backed_up_but_not_updated(self):
        self.pid=0
        self.assertEqual(self.identity()['controller_pid'],0)
        with self.assertRaisesRegex(RuntimeError,'not running'):self.identity(require_controller=True)

    def test_different_live_controller_configuration_is_refused(self):
        (self.proc/'123/environ').write_bytes(b'DATABASE_URL=postgres://different\0')
        with self.assertRaisesRegex(RuntimeError,'runtime database differs'):self.identity()

    def test_duplicate_database_configuration_and_query_overrides_are_refused(self):
        original=self.config.read_bytes()
        self.config.write_bytes(original+original)
        with self.assertRaisesRegex(RuntimeError,'specified once'):self.identity()
        for query in ['&hostaddr=192.0.2.1','&port=5433','&user=someone','&host=/another/socket']:
            self.configure('tcp');self.config.write_text('DATABASE_URL="'+self.uri+query+'"\n')
            with self.assertRaises(RuntimeError):self.identity()

    def test_another_database_or_restart_during_proof_is_refused(self):
        self.foreign=True
        with self.assertRaisesRegex(RuntimeError,'different databases'):self.identity()
        self.foreign=False;self.changed=True;self.inspect_count=0
        with self.assertRaisesRegex(RuntimeError,'changed'):self.identity()

    def test_password_refusal_never_falls_back_to_the_superuser(self):
        self.config.write_text('DATABASE_URL="'+self.uri.replace(quote(self.secret,safe=''),'wrong')+'"\n')
        (self.proc/'123/environ').write_bytes(('DATABASE_URL='+self.uri.replace(quote(self.secret,safe=''),'wrong')+'\0').encode())
        with self.assertRaisesRegex(RuntimeError,'credential rejected'):self.identity()
        root_queries=[command for command,_ in self.commands if command==pg.source_psql('vpn-platform-postgres')]
        self.assertEqual(root_queries,[])

    def test_exposed_or_ambiguous_socket_bind_is_refused(self):
        self.native['NetworkSettings']['Networks']['bridge']={}
        with self.assertRaises(RuntimeError):self.identity()
        del self.native['NetworkSettings']['Networks']['bridge']
        self.native['Mounts'].append(dict(self.native['Mounts'][0]))
        with self.assertRaisesRegex(RuntimeError,'ambiguous'):self.identity()

    def test_socket_without_sticky_protection_is_refused(self):
        os.chmod(self.sockets,0o2775)
        with self.assertRaisesRegex(RuntimeError,'unsafe replacement'):self.identity()

    def test_mount_list_order_does_not_change_source_identity(self):
        self.native['Mounts'].append({'Type':'bind','Source':str(self.root/'data'),
                                     'Destination':'/var/lib/postgresql','RW':True})
        self.reorder=True
        self.assertEqual(self.identity(require_controller=True)['transport'],'unix-socket')

    def test_unprotected_special_configuration_is_refused_without_reading(self):
        raw=self.config.read_bytes();self.config.unlink();os.mkfifo(self.config,0o600)
        with self.assertRaises(RuntimeError):self.identity()
        self.config.unlink();other=self.root/'other';other.write_bytes(raw);other.chmod(0o600)
        os.link(other,self.config)
        with self.assertRaises(RuntimeError):self.identity()
        self.config.unlink();self.config.symlink_to(other)
        with self.assertRaises(RuntimeError):self.identity()


if __name__=='__main__':unittest.main(verbosity=2)
