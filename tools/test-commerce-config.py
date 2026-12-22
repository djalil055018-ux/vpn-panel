"""Pure configuration/publication validation; no packages or root required."""
import importlib.util
from pathlib import Path
import unittest
from uuid import uuid4

path=Path(__file__).parents[1]/"distribution/0.12.113/support/commerce_config.py"
spec=importlib.util.spec_from_file_location("commerce_config",path)
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)


class ConfigurationTests(unittest.TestCase):
    def values(self):
        return {"BOT_TOKEN":"123456789:"+"a"*35,"ADMIN_IDS":[900000001,900000002],
                "VPN_PLATFORM_BASE_URL":"https://panel.vendor.example","VPN_PLATFORM_API_TOKEN":"vpt1_"+"a"*43,
                "VPN_PLATFORM_TENANT_ID":str(uuid4()),"PUBLIC_BASE_URL":"https://shop.vendor.example",
                "SUBSCRIPTION_PUBLIC_URL":"https://sub.vendor.example"}

    def test_own_origins_and_separate_generated_credentials(self):
        source=self.values();values=c.validate_input(source);a,b=c.environment(values),c.environment(values)
        self.assertEqual(a['SELLER_CABINET_PUBLIC_URL'],source['VPN_PLATFORM_BASE_URL'])
        self.assertEqual(a['CUSTOMER_PORTAL_PUBLIC_URL'],source['VPN_PLATFORM_BASE_URL']+'/sub/')
        self.assertEqual(a['SUBSCRIPTION_PUBLIC_URL'],source['SUBSCRIPTION_PUBLIC_URL'])
        self.assertNotIn('*',a['WEB_PORTAL_ALLOWED_ORIGINS'])
        self.assertEqual(len({a[k] for k in c.GENERATED|c.PAIRED}),6)
        self.assertTrue(all(a[k]!=b[k] for k in c.GENERATED|c.PAIRED))
        self.assertNotIn('DATABASE_URL',source)

    def test_root_credential_and_env_injection_rejected(self):
        for change in [{'DATABASE_URL':'postgres://external/db'},{'WEB_PROXY_SECRET':'x'*48},
                       {'VPN_PLATFORM_API_TOKEN':'root-admin-secret'},{'BOT_NAME':'Brand\nDATABASE_URL=wrong'},
                       {'WEB_PORTAL_ALLOWED_ORIGINS':'*'},{'ADMIN_IDS':[0]}]:
            with self.assertRaises(ValueError):c.validate_input(self.values()|change)

    def test_unsafe_urls_and_same_panel_origin_rejected(self):
        for url in ['http://shop.vendor.example','https://user:password@shop.vendor.example',
                    'https://shop.vendor.example/path','https://shop.vendor.example/?token=x',
                    'https://shop.vendor.example:8443','https://shop.vendor.example;include-file',
                    'https://panel.vendor.example:443']:
            with self.assertRaises(ValueError):c.validate_input(self.values()|{'PUBLIC_BASE_URL':url})

    def test_own_access_groups_and_manual_pairing_are_preserved(self):
        group=str(uuid4());key='k'*48
        v=c.environment(c.validate_input(self.values()|{'DEFAULT_SQUAD_UUIDS':[group],
            'PAUK_STORE_DIRECTORY_KEY':key,'CUSTOMER_PORTAL_PUBLIC_URL':'https://panel.vendor.example/sub/'}))
        self.assertEqual(v['DEFAULT_SQUAD_UUIDS'],group)
        self.assertEqual(v['PAUK_STORE_DIRECTORY_KEY'],key)
        self.assertEqual(v['CUSTOMER_PORTAL_PUBLIC_URL'],'https://panel.vendor.example/sub/')

    def test_raw_env_and_nginx_do_not_publish_secrets(self):
        v=c.environment(c.validate_input(self.values()|{'BOT_NAME':'Мой $VPN # "бренд"'}))
        raw=c.env_bytes(v).decode()
        self.assertIn('BOT_NAME=Мой $VPN # "бренд"\n',raw)
        site=c.nginx_site(v['PUBLIC_BASE_URL'],'/etc/pauk-commerce/tls/cert.pem','/etc/pauk-commerce/tls/key.pem')
        self.assertNotIn(v['WEB_PROXY_SECRET'],site)
        self.assertIn('include /etc/pauk-commerce/nginx-proxy-headers.conf;',site)
        self.assertIn('proxy_set_header X-Pauk-Client-IP $remote_addr;',c.proxy_headers(v['WEB_PROXY_SECRET']).decode())
        self.assertNotIn('X-Frame-Options',site)  # App keeps Telegram Mini App framing policy.
        self.assertIn('return 301 https://shop.vendor.example$request_uri;',site)

    def test_subscription_entry_is_host_bound_and_legacy_templates_are_unchanged(self):
        proxy,activity='p'*48,'a'*48
        old=c.proxy_headers(proxy)
        self.assertEqual(old,(f'proxy_set_header X-Pauk-Proxy-Secret "{proxy}";\n'
            'proxy_set_header X-Pauk-Client-IP $remote_addr;\n').encode())
        before=c.nginx_site('https://shop.vendor.example','/cert.pem','/key.pem')
        self.assertNotIn('pauk_commerce_subscription_entry',before)
        after=c.nginx_site('https://shop.vendor.example','/cert.pem','/key.pem',subscription_activity=True)
        self.assertIn('default legacy;',after);self.assertIn('"shop.vendor.example" current;',after)
        self.assertNotIn(activity,after)
        headers=c.proxy_headers(proxy,activity_key=activity).decode()
        self.assertIn('X-Pauk-Subscription-Entry $pauk_commerce_subscription_entry;',headers)
        self.assertIn('X-Pauk-Subscription-Proof',headers)
        for bad in ['short','x'*43+'\ninclude /etc/passwd;','"'+'x'*45]:
            with self.assertRaises(ValueError):c.proxy_headers(proxy,activity_key=bad)


if __name__=='__main__':unittest.main(verbosity=2)
