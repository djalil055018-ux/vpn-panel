#!/usr/bin/env python3
"""Offline status and recovery checks for managed PAUK HTTPS endpoints."""
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import Mock, patch

cli = runpy.run_path(str(Path(__file__).with_name('commerce-tls.py')))
tls = cli['tls']
SHOP = 'pauk-commerce.service'
NGINX = 'nginx.service'
WEB = 'vpn-platform-web.service'
CONTROL = 'vpn-platform-control-plane.service'


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.data = dict(expires_unix=100, changed=True, recovery='rolled-back')
        freeze = patch.object(tls.time, 'time', return_value=101)
        freeze.start()
        self.addCleanup(freeze.stop)

    def pending(self, services=(SHOP,), days=7, candidate=False, status='active'):
        with patch.object(tls, 'service_state',
                          side_effect=lambda u: status.get(u,'active') if isinstance(status,dict) else status):
            return tls.pending_action(self.data, services, days, candidate)

    def test_expired_keeps_recovery_outcome(self):
        self.assertEqual(self.pending(), dict(self.data,status='renewal-required',renewal_required=True))

    def test_expired_can_be_replaced(self):
        self.assertIsNone(self.pending(candidate=True))

    def test_paused_and_expired(self):
        self.assertEqual(self.pending(status={SHOP:'inactive'}),
                         dict(self.data,status='runtime-required',services_required=[SHOP],renewal_required=True))

    def test_paused_application_and_proxy(self):
        self.data['expires_unix']=2000000
        self.assertEqual(self.pending(status='failed'),
                         dict(self.data,status='runtime-required',services_required=[NGINX,SHOP],renewal_required=False))

    def test_paused_does_not_allow_apply(self):
        self.assertEqual(self.pending(status='activating',candidate=True)['status'],'runtime-required')

    def test_still_valid_but_below_shop_minimum(self):
        self.data['expires_unix']=101+7*86400
        self.assertTrue(self.pending()['renewal_required'])
        self.assertIsNone(self.pending(candidate=True))
        self.data['expires_unix']+=1
        self.assertIsNone(self.pending())

    def test_panel_has_no_shop_threshold(self):
        self.data['expires_unix']=102
        self.assertIsNone(self.pending((WEB,CONTROL),0))
        self.data['expires_unix']=101
        self.assertTrue(self.pending((WEB,CONTROL),0)['renewal_required'])

    def test_panel_control_unavailable(self):
        self.assertEqual(self.pending((WEB,CONTROL),0,status={CONTROL:'failed'})['services_required'],[CONTROL])

    def test_exit_codes(self):
        self.assertEqual(tls.EXIT_STATUS,{'ready':0,'backup-required':2,'runtime-required':3,'renewal-required':4})
        self.assertIs(cli['panel'].tls, tls)

    def test_repeated_outcome_is_not_a_second_change(self):
        self.data = dict(expires_unix=10,changed=False)
        self.assertNotIn('recovery',self.pending())
        self.assertFalse(self.pending()['changed'])

    def test_active_reload(self):
        reload = Mock()
        with patch.object(tls,'service_state',return_value='active'),patch.object(tls.subprocess,'run') as command:
            tls.restore_site(reload)
        command.assert_not_called()
        reload.assert_called_once_with()

    def test_paused_only_validates(self):
        for state in ('failed','inactive'):
            reload = Mock()
            with patch.object(tls,'service_state',return_value=state),patch.object(tls.subprocess,'run') as command:
                tls.restore_site(reload)
            reload.assert_not_called()
            self.assertEqual(command.call_count,1)
            self.assertEqual(command.call_args.args[0],['nginx','-t'])
            self.assertTrue(command.call_args.kwargs['check'])

    def test_bad_config_does_not_start_proxy(self):
        reload = Mock()
        with patch.object(tls,'service_state',return_value='inactive'), \
                patch.object(tls.subprocess,'run',side_effect=subprocess.CalledProcessError(1,'nginx')), \
                self.assertRaises(subprocess.CalledProcessError):
            tls.restore_site(reload)
        reload.assert_not_called()

    def test_transient_service_waits(self):
        for state in ('activating','reloading','deactivating'):
            with patch.object(tls,'service_state',return_value=state),self.assertRaises(ValueError):
                tls.restore_site(self.fail)

    def test_invalid_service(self):
        with patch.object(tls.subprocess,'run') as cmd,self.assertRaises(ValueError):
            tls.service_state('unrelated.service')
        cmd.assert_not_called()

    def test_unknown_unit_not_treated_as_paused(self):
        for raw in (b'LoadState=not-found\nActiveState=inactive\n', b'LoadState=loaded\nActiveState=unknown\n',
                    b'LoadState=loaded\nActiveState=failed\nActiveState=inactive\n'):
            with patch.object(tls.subprocess,'run',return_value=Mock(stdout=raw)),self.assertRaises(ValueError):
                tls.service_state(SHOP)

    def test_systemd_failure_is_not_a_pause(self):
        with patch.object(tls.subprocess,'run',side_effect=subprocess.TimeoutExpired('systemctl',12)), \
                self.assertRaises(subprocess.TimeoutExpired):
            tls.service_state(SHOP)

    def test_real_state_not_assumed_from_exit_code(self):
        with patch.object(tls.subprocess,'run',return_value=Mock(stdout=b'ActiveState=failed\nLoadState=loaded\n')):
            self.assertEqual(tls.service_state(SHOP),'failed')


if __name__=='__main__':
    unittest.main()
