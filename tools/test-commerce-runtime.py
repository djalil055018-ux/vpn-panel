#!/usr/bin/env python3
"""Installed startup must not adopt or recreate another installation's data."""
import copy,importlib.util,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch

path=Path(__file__).parents[1]/'distribution/0.12.113/support/commerce_runtime.py'
spec=importlib.util.spec_from_file_location('runtime_tested',path)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Requires isolated Linux root')
class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='pauk-commerce-runtime-test-',dir='/run')
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.nonce='a'*48;self.project='pauk-runtime-fixture'
        self.file=self.root/'installed.env';self.file.write_text('VALUE=private fixture\n');self.file.chmod(0o600)
        labels={m.LABEL:self.nonce,'com.docker.compose.project':self.project}
        containers=[]
        for i,name in enumerate(['postgres','redis','bot']):
            containers.append({'Id':str(i+1)*64,'Name':'/'+self.project+'-'+name+'-1','Image':'sha256:'+str(i+4)*64,
                'Config':{'User':'10001:10001','Labels':labels|{'com.docker.compose.service':name}},
                'HostConfig':{'ReadonlyRootfs':True,'Privileged':False},'Mounts':[],
                'State':{'Running':True,'Health':{'Status':'healthy'}}})
        volume_root=self.root/'volumes/data/_data';volume_root.mkdir(mode=0o700,parents=True)
        self.values={'container':containers,'volume':[{'Name':self.project+'_data','Driver':'local','Options':None,
                'Mountpoint':str(volume_root),'CreatedAt':'fixture-created','Labels':labels}],
                'network':[{'Id':'n'*64,'Name':self.project+'_private','Driver':'bridge','Internal':True,'IPAM':{},'Options':{},'Labels':labels}]}
        self.patchers=[patch.object(m,'objects',side_effect=lambda project,kind:copy.deepcopy(self.values[kind])),
                       patch.object(m,'PENDING',self.root/'maintenance/pending.json')]
        for p in self.patchers:p.start()
        self.state=m.capture(self.nonce,self.project,[self.file])

    def tearDown(self):
        for p in reversed(self.patchers):p.stop()
        self.temp.cleanup()

    def test_start_uses_only_bound_container_ids(self):
        with patch.object(m,'run',return_value=b'') as commands,patch.object(m,'wait_service'),patch.object(m,'health'):
            m.start(self.state)
        self.assertEqual([c.args for c in commands.call_args_list],
                         [('docker','start',str(i)*64) for i in [1,2,3]])

    def test_missing_data_volume_is_not_silently_created(self):
        self.values['volume']=[]
        with patch.object(m,'run') as commands:
            with self.assertRaises(RuntimeError):m.start(self.state)
        commands.assert_not_called()

    def test_replaced_image_or_commands_prevent_start(self):
        self.values['container'][2]['Config']['Cmd']=['unapproved-command']
        with patch.object(m,'run') as commands:
            with self.assertRaises(RuntimeError):m.start(self.state)
        commands.assert_not_called()

    def test_docker_mount_response_order_is_not_a_configuration_change(self):
        mounts=[{'Destination':'/app/backups','Type':'volume','Source':'/fixture/data'},
                {'Destination':'/fixture/ca.pem','Type':'bind','Source':'/fixture/certificate'}]
        self.values['container'][2]['Mounts']=mounts
        state=m.capture(self.nonce,self.project,[self.file])
        self.values['container'][2]['Mounts']=list(reversed(mounts))
        m.validate(state)

    def test_foreign_resource_is_not_adopted(self):
        self.values['network'][0]['Labels'][m.LABEL]='b'*48
        with self.assertRaises(RuntimeError):m.validate(self.state)

    def test_modified_host_configuration_prevents_start(self):
        self.file.write_text('VALUE=changed\n')
        with patch.object(m,'run') as commands:
            with self.assertRaises(RuntimeError):m.start(self.state)
        commands.assert_not_called()

    def test_pending_update_prevents_start_without_removing_marker(self):
        m.PENDING.parent.mkdir(mode=0o700);m.PENDING.write_text('foreign pending transaction');m.PENDING.chmod(0o600)
        with patch.object(m,'run') as commands:
            with self.assertRaises(RuntimeError):m.start(self.state)
        commands.assert_not_called();self.assertEqual(m.PENDING.read_text(),'foreign pending transaction')

    def test_stop_only_uses_bound_ids_in_dependency_order(self):
        with patch.object(m,'run',return_value=b'') as commands:m.stop(self.state)
        self.assertEqual([c.args[:4] for c in commands.call_args_list],
                         [('docker','stop','--time','25')]*3)
        self.assertEqual([c.args[4] for c in commands.call_args_list],[str(i)*64 for i in [3,2,1]])

    def test_adopted_bot_retains_database_resources_and_stops_only_application(self):
        for kind,values in self.values.items():
            for obj in values:m.labels(obj,kind).pop(m.LABEL,None)
        self.values['container'][2]['Config']['Labels']['org.pauk.commerce-update']=self.nonce
        state=m.capture(self.nonce,self.project,[self.file],ownership='adopted-bot')
        with patch.object(m,'run',return_value=b'') as commands:m.stop(state)
        self.assertEqual([c.args for c in commands.call_args_list],[('docker','stop','--time','25','3'*64)])
        self.values['volume'][0]['CreatedAt']='new-empty-volume'
        with self.assertRaises(RuntimeError):m.validate(state)

    def test_adoption_rejects_a_bot_owned_by_another_update(self):
        self.values['container'][2]['Config']['Labels']['org.pauk.commerce-update']='b'*48
        with self.assertRaises(RuntimeError):m.capture(self.nonce,self.project,[self.file],ownership='adopted-bot')


if __name__=='__main__':unittest.main(verbosity=2)
