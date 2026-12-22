#!/usr/bin/env python3
"""CLI routing for staged history. Replace host access with synthetic adapters."""
from contextlib import ExitStack, nullcontext, redirect_stdout, redirect_stderr
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
from types import ModuleType
import unittest
from unittest.mock import patch, Mock

TOOLS=Path(__file__).resolve().parent
TENANT='00000000-0000-4000-8000-000000000311'
PIN='a'*64+'.'+'b'*64
RECEIVER='c'*64


def load(name):
    spec=importlib.util.spec_from_file_location('test_'+name,TOOLS/(name+'.py'))
    entry=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(entry)
    return entry


with patch.dict(sys.modules, {k:ModuleType(k) for k in ('fcntl','pwd','grp')} if os.name=='nt' else {}):
    activity=load('subscription-activity')
    shop=load('commerce-pair')


class Routing(unittest.TestCase):
    def invoke(self, entry, *args):
        with patch.object(sys,'argv',['test',*args]), patch.object(entry.os,'geteuid',return_value=0,create=True), \
                patch.object(entry.os,'umask'), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            entry.main()
        return json.loads(out.getvalue())

    def test_invalid_args_before_host_work(self):
        for command in [('install','--tenant',TENANT), ('check-legacy',),
                        ('check-rollback','--tenant',TENANT),
                        ('verify-rollback','--tenant',TENANT,'--legacy-history',PIN),
                        ('verify-rollback','--tenant',TENANT,'--legacy-history',PIN,'--rollback-history','bad'),
                        ('stage-rollback','--tenant',TENANT,'--legacy-history',PIN,'--rollback-history',PIN),
                        ('install','--rollback-history',PIN),
                        ('stage-rollback','--legacy-history',PIN),
                        ('stage-rollback','--tenant',TENANT,'--legacy-history',PIN,'--receiver-sha256',RECEIVER),
                        ('check-rollback','--tenant',TENANT,'--legacy-history','x'),
                        ('check-legacy','--tenant',TENANT,'--receiver-sha256',RECEIVER),
                        ('stage-legacy','--tenant',TENANT,'--legacy-history',PIN),
                        ('check','--legacy-history','x'),('restore-log-access','--legacy-history',PIN)]:
            with patch.object(activity,'operation') as call, self.assertRaises(SystemExit):
                self.invoke(activity,*command)
            call.assert_not_called()
        for cmd in [('apply','--legacy-history',PIN), ('recover','--with-activity','--legacy-history',PIN),
                    ('apply','--with-activity','--legacy-history','bad')]:
            with patch.object(shop.safety,'lock') as lock, self.assertRaises(SystemExit):
                self.invoke(shop,*cmd,'--input','/synthetic')
            lock.assert_not_called()

    def test_legacy_dispatch_cannot_start_service(self):
        stage=Mock()
        stage.stage.return_value={'activated':False}
        libs={name:Mock() for name in ('observer_recovery','observer_legacy_inputs','commerce_backup_setup')}
        libs['observer_legacy_stage']=stage
        safety=Mock()
        safety.lock.side_effect=lambda *a:nullcontext()
        with patch.object(activity,'support',side_effect=libs.__getitem__),patch.object(activity,'load',return_value=safety):
            for command in ('check-legacy','stage-legacy'):
                self.assertFalse(self.invoke(activity,command,'--tenant',TENANT)['activated'])
                self.assertEqual(stage.stage.call_args.args[-1],TENANT)
                self.assertEqual(stage.stage.call_args.kwargs['publish'],command=='stage-legacy')
        self.assertEqual(stage.stage.call_count,2)

    def test_reverse_dispatch_uses_staging_only(self):
        safety=Mock()
        safety.lock.side_effect=lambda *a:nullcontext()
        libs={name:Mock() for name in ('observer_prerequisites','observer_setup','observer_layout',
             'observer_recovery','observer_host','observer_legacy_import','observer_legacy_stage',
             'observer_reverse_inputs','observer_reverse_stage','native_postgres_backup','observer_nginx',
             'commerce_backup_setup','seller_link_state','seller_link_nginx')}
        libs['seller_link_state'].wait_for_backup.side_effect=lambda acquire:acquire()
        stage=libs['observer_reverse_stage'].stage
        stage.return_value={'activated':False}
        with patch.object(activity,'support',side_effect=libs.__getitem__),patch.object(activity,'load',return_value=safety):
            for command in ('check-rollback','stage-rollback','verify-rollback'):
                options = ('--rollback-history',PIN) if command=='verify-rollback' else ()
                data=self.invoke(activity,command,'--tenant',TENANT,'--legacy-history',PIN,*options)
                self.assertFalse(data['activated'])
                self.assertEqual(stage.call_args.args[-2:],(TENANT,PIN))
                self.assertEqual(stage.call_args.kwargs['publish'],command=='stage-rollback')
                self.assertEqual(stage.call_args.kwargs['verify_pin'],PIN if options else None)
        self.assertEqual(stage.call_count,3)
        self.assertEqual(libs['seller_link_state'].wait_for_backup.call_count,3)
        self.assertEqual(safety.lock.call_count,9)
        libs['observer_setup'].Setup.return_value.apply.assert_not_called()
        libs['observer_prerequisites'].check.assert_not_called()

    def test_combined_pairing_forwards_options_after_lock_release(self):
        with ExitStack() as edits:
            def replace(obj,key,**kwargs):
                return edits.enter_context(patch.object(obj,key,**kwargs))
            lock=replace(shop.safety,'lock')
            replace(shop.native,'LocalAPI')
            replace(shop,'validate_input',return_value={})
            replace(shop,'probe')
            replace(shop,'probe_runtime')
            workflow=replace(shop.pairing,'Pairing').return_value
            workflow.apply.return_value={'changed':False}
            def launch(command,**kwargs):
                self.assertEqual(lock.return_value.__exit__.call_count,2)
                self.assertEqual(command[1:],['-I','-B',str(TOOLS/'subscription-activity.py'),'install',
                                            '--receiver-sha256',RECEIVER,'--legacy-history',PIN])
                return Mock(returncode=0,stdout=b'{"history_imported":true}')
            replace(shop.subprocess,'run',side_effect=launch)
            result=self.invoke(shop,'apply','--input','/synthetic','--with-activity',
                              '--legacy-history',PIN,'--receiver-sha256',RECEIVER)
            self.assertTrue(result['activity']['history_imported'])
            workflow.recover.assert_not_called()


if __name__=='__main__':
    unittest.main()
