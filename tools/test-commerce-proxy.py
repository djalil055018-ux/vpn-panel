"""Stateless route changes; daemon parsing is covered by the Linux fixture."""
import importlib.util
from pathlib import Path
import unittest

file=Path(__file__).parents[1]/'distribution/0.12.113/support/commerce_proxy.py'
spec=importlib.util.spec_from_file_location('proxy',file)
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)


class ProxyTests(unittest.TestCase):
    def test_caddy_shorthand_preserves_other_routes(self):
        text='other.example {\n    respond "untouched"\n}\nshop.example {\n    reverse_proxy 127.0.0.1:8088\n}\n'
        changed=p.patch(text,'caddy','s'*64)
        self.assertIn('other.example {\n    respond "untouched"\n}',changed)
        self.assertIn('header_up X-Pauk-Client-IP {http.request.remote.host}',changed)
        self.assertIn('header_up X-Pauk-Proxy-Secret "'+'s'*64+'"',changed)
        self.assertEqual(changed.count(p.MARKER),1)

    def test_caddy_existing_transport_and_placeholders_preserved(self):
        text='shop.example {\n reverse_proxy localhost:8088 {\n  header_up Host {host}\n  transport http {\n   read_timeout 90s\n  }\n }\n}\n'
        changed=p.patch(text,'caddy','s'*64)
        self.assertIn('header_up Host {host}',changed)
        self.assertIn('read_timeout 90s',changed)

    def test_nginx_route_injection_is_scoped(self):
        text='location / {\n  proxy_pass http://127.0.0.1:8088;\n}\nlocation /other { proxy_pass http://127.0.0.1:3000; }\n'
        changed=p.patch(text,'nginx','s'*64)
        self.assertIn('proxy_set_header X-Pauk-Client-IP $remote_addr;',changed)
        self.assertTrue(changed.endswith('location /other { proxy_pass http://127.0.0.1:3000; }\n'))

    def test_ambiguous_and_existing_auth_are_not_overwritten(self):
        for text in ['reverse_proxy 127.0.0.1:8088\n'*2,'reverse_proxy 127.0.0.1:3000\n',
                     'reverse_proxy 127.0.0.1:8088 {\n','reverse_proxy 127.0.0.1:8088\n'+p.MARKER]:
            with self.assertRaises(ValueError):p.patch(text,'caddy','s'*64)

    def test_injection_and_crlf_handling(self):
        with self.assertRaises(ValueError):p.patch('reverse_proxy 127.0.0.1:8088\n','caddy','s'*64+'\nattack')
        changed=p.patch('shop.example {\r\n reverse_proxy 127.0.0.1:8088\r\n}\r\n','caddy','s'*64)
        self.assertNotIn('\n',changed.replace('\r\n',''))


if __name__=='__main__':unittest.main(verbosity=2)
