#!/usr/bin/env python3
"""Closed peer wire schema and actual unprivileged receiver fixtures."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import subprocess
import sys
import time
import unittest

ROOT=Path(__file__).resolve().parents[1];BACKUP=ROOT/'distribution/0.12.113/backup'
spec=importlib.util.spec_from_file_location('vault_health_tested',BACKUP/'vault-panel/vault_health.py')
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)


def evidence(role):
    record={'state':'verified','id':'20261122T170000Z-aabbccdd','created_at':'2026-11-22T17:00:00+00:00',
        'verified_at':'2026-11-22T17:01:00+00:00','manifest_sha256':'a'*64,'size_bytes':1024,'tables':107}
    job={'state':'idle','started_at':None,'finished_at':None,'next_at':None,'scheduled':True}
    return {'schema':1,'role':role,'generated_at':'2026-11-22T17:01:00+00:00','local':copy.deepcopy(record),
            'vault':{**record,'copies':1},'blocked':False,'jobs':{n:copy.deepcopy(job) for n in ['backup','sync','audit']}}


class SchemaTests(unittest.TestCase):
    def test_valid_both_roles_and_missing_backups(self):
        for role in ['bot','panel']:
            v=evidence(role);self.assertEqual(h.validate(v,role),v)
            for field in ['local','vault']:
                v[field].update({'state':'missing','id':None,'manifest_sha256':None,'created_at':None,'verified_at':None,'tables':0,'size_bytes':0})
            self.assertEqual(h.validate(v,role),v)

    def test_unknown_keys_secrets_types_roles_and_incomplete_proofs_rejected(self):
        changes=[lambda x:x.update(secret='never forward this'),lambda x:x['local'].update(token='private'),
            lambda x:x['jobs']['sync'].update(stderr='private path'),lambda x:x.update(schema=True),
            lambda x:x.update(role='panel'),lambda x:x['local'].update(tables=True),
            lambda x:x['vault'].update(copies=513),lambda x:x['local'].update(id='../../private-key'),
            lambda x:x['local'].update(manifest_sha256='secret'),lambda x:x['local'].update(verified_at=None),
            lambda x:x['jobs']['backup'].update(scheduled=1),lambda x:x['jobs']['backup'].update(started_at='not a date')]
        for change in changes:
            value=evidence('bot');change(value)
            with self.assertRaises(ValueError):h.validate(value,'bot')


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux Root')
class ReceiverTests(unittest.TestCase):
    def setUp(self):
        try:self.upload=pwd.getpwnam('pauk-panel-upload');self.other=pwd.getpwnam('vpnplatform-backup-check')
        except KeyError:self.skipTest('Create the isolated vault fixture identities first')
        self.root=Path('/var/lib/pauk-vault-health-tests')/secrets.token_hex(12)
        self.root.mkdir(mode=0o755,parents=True);self.root.chmod(0o755)
        if self.root.parent.is_symlink() or self.root.parent.stat().st_uid!=0 or self.root.parent.stat().st_mode&0o022:
            raise RuntimeError('Unsafe existing fixture parent preserved')
        self.layouts={}
        for name,peer in [('vault-panel','bot'),('vault-bot','panel')]:
            base=self.root/name;base.mkdir(mode=0o755);code=base/'code';code.mkdir(mode=0o755)
            for module in ['common.py','vault_health.py','vault_transport.py','receive.py']:
                target=code/module;target.write_bytes((BACKUP/name/module).read_bytes());target.chmod(0o644)
            fs=base/'filesystem';fs.mkdir(mode=0o755)
            export=fs/h.PORTABLE[peer].lstrip('/');export.parent.mkdir(mode=0o755,parents=True)
            export.write_text(json.dumps(evidence(peer)));os.chown(export,0,self.upload.pw_gid);export.chmod(0o640)
            cfg=base/'receiver.json';cfg.write_text(json.dumps({'upload_user':self.upload.pw_name,'health_export':'portable-v1','status':str(base/'status')}));cfg.chmod(0o644)
            status=base/'status';status.mkdir(mode=0o755)
            runner=base/'runner.py';runner.write_text('import sys\nfrom pathlib import Path\nsys.path.insert(0,'+repr(str(code))+')\nimport receive,vault_health\nvault_health.FILESYSTEM_ROOT=Path('+repr(str(fs))+')\nreceive.main(Path('+repr(str(cfg))+'))\n');runner.chmod(0o644)
            secret=base/'private-recovery-key';secret.write_bytes(b'never-expose-this-private-fixture-key');secret.chmod(0o600)
            self.layouts[name]={'base':base,'peer':peer,'export':export,'config':cfg,'runner':runner,'secret':secret}

    def tearDown(self):
        if not hasattr(self,'root'):return
        assert self.root.resolve().parent==Path('/var/lib/pauk-vault-health-tests');shutil.rmtree(self.root)

    def invoke(self,name,command='health-v1',user=None,stdin=b''):
        who=user or self.upload
        r=subprocess.run(['python3','-I',str(self.layouts[name]['runner'])],input=stdin,capture_output=True,
            user=who.pw_uid,group=who.pw_gid,extra_groups=[],timeout=5,
            env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','SSH_ORIGINAL_COMMAND':command},cwd='/')
        self.assertLessEqual(len(r.stdout),h.LIMIT)
        self.assertNotIn(b'never-expose-this-private-fixture-key',r.stdout+r.stderr)
        return r,json.loads(r.stdout)

    def rejected(self,name,**kwargs):
        r,v=self.invoke(name,**kwargs);self.assertNotEqual(r.returncode,0);self.assertEqual(set(v),{'status','reason'});self.assertEqual(v['status'],'rejected')

    def test_real_upload_uid_reads_only_bounded_root_export_for_both_roles(self):
        for name,data in self.layouts.items():
            r,v=self.invoke(name);self.assertEqual(r.returncode,0);self.assertEqual(v,evidence(data['peer']))

    def test_root_is_never_an_upload_identity_even_if_named_in_root_configuration(self):
        for name,data in self.layouts.items():
            value=json.loads(data['config'].read_bytes());value['upload_user']='root'
            data['config'].write_text(json.dumps(value));data['config'].chmod(0o644)
            self.rejected(name,user=pwd.getpwnam('root'))
            denied=subprocess.run(['test','-r',str(data['secret'])],user=self.upload.pw_uid,group=self.upload.pw_gid,extra_groups=[],capture_output=True)
            self.assertNotEqual(denied.returncode,0)
            self.rejected(name,user=self.other)

    def test_no_capability_or_unknown_command_never_reads_arbitrary_file(self):
        for name,data in self.layouts.items():
            original=data['config'].read_bytes();cfg=json.loads(original)
            for layout in [None,'../../private-recovery-key','other-protocol']:
                cfg['health_export']=layout;data['config'].write_text(json.dumps(cfg));self.rejected(name)
            data['config'].write_bytes(original)
            for command in ['health-v1 '+str(data['secret']),'health-v1; id','cat '+str(data['secret']),'health-v1\nstatus-v1 x','status-v1 ../../private-recovery-key']:
                self.rejected(name,command=command)

    def test_export_symlinks_fifo_hardlinks_untrusted_owner_and_permissions_refused(self):
        for name,data in self.layouts.items():
            p=data['export'];original=p.read_bytes()
            p.unlink();p.symlink_to(data['secret']);self.rejected(name);p.unlink()
            os.mkfifo(p);before=time.monotonic();self.rejected(name);self.assertLess(time.monotonic()-before,2);p.unlink()
            p.write_bytes(original);os.chown(p,0,self.upload.pw_gid);p.chmod(0o640)
            link=p.with_name('hardlink');os.link(p,link);self.rejected(name);link.unlink()
            os.chown(p,self.upload.pw_uid,self.upload.pw_gid);self.rejected(name);os.chown(p,0,self.upload.pw_gid)
            p.chmod(0o660);self.rejected(name);p.chmod(0o640)
            p.parent.chmod(0o777);self.rejected(name);p.parent.chmod(0o755)
            p.write_bytes(b'x'*(h.LIMIT+1));self.rejected(name)

    def test_malformed_or_secret_bearing_export_cannot_escape_the_schema(self):
        for name,data in self.layouts.items():
            p=data['export'];v=evidence(data['peer'])
            for raw in [json.dumps(v|{'token':'do not leak'}),'{}','{"schema":1,"schema":1}','{"schema":NaN}']:
                p.write_text(raw);self.rejected(name)

    def test_receiver_configuration_is_not_writable_or_replaceable_by_service_accounts(self):
        for name,data in self.layouts.items():
            p=data['config'];raw=p.read_bytes()
            p.chmod(0o666);self.rejected(name);p.chmod(0o644)
            os.chown(p,self.upload.pw_uid,self.upload.pw_gid);self.rejected(name);os.chown(p,0,0)
            p.unlink();p.symlink_to(data['secret']);self.rejected(name);p.unlink();p.write_bytes(raw);p.chmod(0o644)

    def test_existing_status_and_rejected_bad_upload_still_use_original_protocol(self):
        for name,data in self.layouts.items():
            identifier='20261122T170000Z-'+('aabbccdd' if name=='vault-panel' else 'aabbccddeeff')
            record={'status':'verified','id':identifier,'manifest_sha256':'a'*64}
            p=data['base']/'status'/(identifier+'.json');p.write_text(json.dumps(record));os.chown(p,0,self.upload.pw_gid);p.chmod(0o640)
            r,v=self.invoke(name,command='status-v1 '+identifier);self.assertEqual(r.returncode,0);self.assertEqual(v,record)
            p.chmod(0o660);self.rejected(name,command='status-v1 '+identifier);p.chmod(0o640)
            p.parent.chmod(0o777);self.rejected(name,command='status-v1 '+identifier);p.parent.chmod(0o755)
            self.rejected(name,command='receive-v1',stdin=b'not-json\n')


if __name__=='__main__':unittest.main(verbosity=2)
