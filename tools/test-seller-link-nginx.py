#!/usr/bin/env python3
"""Offline renderer tests plus a disposable Linux loopback HTTPS rehearsal."""
from contextlib import contextmanager
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import time
from types import SimpleNamespace
import unittest


SUPPORT = Path(__file__).resolve().parents[1] / 'distribution/0.12.113/support'
SPEC = importlib.util.spec_from_file_location('fixture_seller_links', SUPPORT / 'seller_link_nginx.py')
route = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(route)
PANEL, CURRENT, OLD, SHOP = ('panel.example.test', 'sub.example.test', 'old.example.test', 'shop.example.test')
KEY, PROXY = 'a' * 48, 'P' * 48
BINDING = dict(panel_origin='https://' + PANEL, subscription_origin='https://' + CURRENT,
               commerce_origin='https://' + SHOP, key=KEY)
TOKEN = 'synthetic_' + 'Z' * 33
URL = '/s/' + TOKEN + '?format=browser&check=1%2B2'
DEVICE = {'Accept': '*/*', 'Accept-Language': 'ru', 'User-Agent': 'INCY fixture', 'X-Hwid': 'fixture',
          'X-Device-OS': 'test', 'X-Device-Model': 'fixture', 'X-Device-Name': 'model', 'X-Client-Version': '1'}
IGNORED = {'Authorization': 'unused', 'Cookie': 'unused=1', 'X-Pauk-Seller-Source': 'untrusted',
           'X-Pauk-Subscription-Relay': 'untrusted', 'X-Pauk-Store-Directory-Key': 'untrusted',
           'X-Pauk-Subscription-Entry': 'legacy', 'X-Pauk-Subscription-Proof': 'untrusted',
           'X-Pauk-Proxy-Secret': 'untrusted', 'X-Pauk-Client-IP': 'untrusted', 'X-Extra': 'unused'}


def pair(**changes):
    values = BINDING | changes
    return (route.panel(SimpleNamespace(**values), [OLD]).decode(),
            route.merchant(**values, proxy_secret=PROXY).decode())


def forwarded(site, raw):
    """Project synthetic HTTP headers using the generated explicit $http_* lines."""
    parsed = http.client.parse_headers(io.BytesIO(raw))
    source = {'$http_' + k.lower().replace('-', '_'): v for k, v in parsed.items()}
    return {name: source[var] for name, var in re.findall(r'proxy_set_header (\S+) (\$http_\w+);', site)}


class Renderer(unittest.TestCase):
    def test_synthetic_headers_and_raw_uri(self):
        raw = ''.join(f'{k}: {v}\r\n' for k, v in (DEVICE | IGNORED).items()).encode() + b'\r\n'
        for site in pair():
            self.assertEqual(forwarded(site, raw), DEVICE)
            self.assertIn('proxy_pass_request_headers off;', site)
            self.assertIn('proxy_pass_request_body off;', site)
            self.assertIn('proxy_cache off;', site)
            self.assertNotIn('/sub/', site)
            self.assertIn('if ($request_method != GET)', site)
            pattern = re.search(r'if \(\$request_uri !~ "(.*?)"\)', site)[1]
            for path in ['/s/', URL, '/s/' + 'a' * 32, '/s/' + '-' * 80 + '?x=2']:
                self.assertRegex(path, pattern)
            for path in ['/s', '/s/?x', '/s/' + 'a' * 31, '/s/' + 'a' * 81,
                         '/s/' + TOKEN + '/', '/s/' + TOKEN + '%2f', '/s/extra/' + TOKEN]:
                self.assertNotRegex(path, pattern)

    def test_hmac_classes_and_canonical_hosts(self):
        front, shop = pair()
        tags = dict(re.findall(r'if \(\$host = "([^"]+)"\) \{ set \$pauk_seller_source "([a-f0-9]+)";', front))
        self.assertEqual(set(tags), {PANEL, OLD, CURRENT})
        self.assertEqual(tags[PANEL], tags[OLD])
        self.assertNotEqual(tags[OLD], tags[CURRENT])
        for host, kind in [(CURRENT, 'current'), (OLD, 'legacy')]:
            data = '\0'.join(['PAUK-seller-link-v1', 'https://' + PANEL, 'https://' + SHOP,
                              'https://' + CURRENT, kind]).encode()
            self.assertEqual(tags[host], hmac.digest(KEY.encode(), data, 'sha256').hex())
            self.assertIn(f'if ($http_x_pauk_seller_source = "{tags[host]}")', shop)
        self.assertNotIn(KEY, front)
        self.assertNotIn(PROXY, front)
        self.assertNotIn('proxy_set_header X-Pauk-Seller-Source', shop)
        self.assertIn(f'proxy_set_header X-Pauk-Subscription-Proof "{KEY}";', shop)
        self.assertIn(f'proxy_set_header X-Pauk-Proxy-Secret "{PROXY}";', shop)
        self.assertEqual(front, route.panel(SimpleNamespace(**BINDING), [OLD.upper(), PANEL, OLD]).decode())
        self.assertEqual((front, shop), pair(panel_origin='https://' + PANEL.upper() + ':443/'))
        for changes in (dict(key='b'*48), dict(panel_origin='https://other.example.test'),
                        dict(subscription_origin='https://another.example.test'),
                        dict(commerce_origin='https://newshop.example.test')):
            self.assertNotIn(tags[CURRENT], pair(**changes)[1])
        same, _ = pair(subscription_origin='https://' + PANEL)
        self.assertEqual(same.count(f'if ($host = "{PANEL}")'), 1)

    def test_invalid_inputs(self):
        for bad in ['http://' + SHOP, 'https://not_valid.example', 'https://host.example:444',
                    'https://site.test/a', 'https://name.test?query', 'https://host.test\n', None]:
            for field in ('panel_origin', 'subscription_origin', 'commerce_origin'):
                with self.assertRaises(ValueError):
                    pair(**{field: bad})
        for bad in ([CURRENT], ['invalid name'], ['https://' + OLD], OLD, None):
            with self.assertRaises(ValueError):
                route.panel(SimpleNamespace(**BINDING), bad)
        for bad in ('k' * 42, 'k' * 129, KEY + '\n', None):
            with self.assertRaises(ValueError):
                pair(key=bad)
            with self.assertRaises(ValueError):
                route.merchant(**BINDING, proxy_secret=bad)
        with self.assertRaises(ValueError):
            pair(commerce_origin=BINDING['panel_origin'])


def certificates(directory):
    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=directory, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=True)

    openssl('req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=Seller Fixture CA', '-addext', 'basicConstraints=critical,CA:TRUE',
            '-keyout', 'ca.key', '-out', 'ca.pem')
    for serial, (name, hosts) in enumerate([('shop', [SHOP]), ('panel', [PANEL, CURRENT, OLD, 'other.test'])], 1):
        (directory/'extensions').write_text('subjectAltName=' + ','.join('DNS:' + h for h in hosts) + '\n')
        openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + hosts[0],
                '-keyout', name + '.key', '-out', name + '.csr')
        openssl('x509', '-req', '-days', '1', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
                '-set_serial', str(serial), '-extfile', 'extensions', '-out', name + '.pem')
    return ssl.create_default_context(cafile=str(directory / 'ca.pem'))


def ports():
    with socket.socket() as a, socket.socket() as b, socket.socket() as c:
        for sock in (a, b, c):
            sock.bind(('127.0.0.1', 0))
        return [sock.getsockname()[1] for sock in (a, b, c)]


@contextmanager
def nginx(directory, app_port):
    front, store, mismatch = ports()
    panel, shop = pair()
    panel = panel.replace('https://' + SHOP + ':443;', f'https://127.0.0.1:{store};')
    panel = panel.replace('/etc/ssl/certs/ca-certificates.crt', str(directory/'ca.pem'))
    shop = shop.replace('127.0.0.1:8088;', f'127.0.0.1:{app_port};')
    wrong = panel.replace('proxy_ssl_name ' + SHOP + ';', 'proxy_ssl_name other.test;')
    if 'https://127.0.0.1:' not in panel or wrong == panel:
        raise AssertionError('Expected fixed loopback fixture routes')
    servers = []
    for port, cert, text in [(front, 'panel', panel), (store, 'shop', shop), (mismatch, 'panel', wrong)]:
        path = directory / f'{port}.conf'
        path.write_text(text)
        path.chmod(0o600)
        check_sni = f'if ($ssl_server_name != "{SHOP}") {{ return 421; }}' if cert == 'shop' else ''
        servers.append(f'''server {{
    listen 127.0.0.1:{port} ssl;
    server_name {SHOP if cert == 'shop' else PANEL};
    ssl_certificate {directory}/{cert}.pem;
    ssl_certificate_key {directory}/{cert}.key;
    {check_sni}
    include {path};
    location / {{ return 418; }}
}}''')
    config = directory / 'nginx.conf'
    config.write_text(f'''pid {directory}/nginx.pid;
lock_file {directory}/lock;
error_log stderr crit;
events {{ worker_connections 64; }}
http {{
    client_body_temp_path {directory}/body;
    proxy_temp_path {directory}/proxy;
    fastcgi_temp_path {directory}/fastcgi;
    uwsgi_temp_path {directory}/uwsgi;
    scgi_temp_path {directory}/scgi;
    access_log off;
    {chr(10).join(servers)}
}}
''')
    with (directory/'diagnostics').open('xb') as sink:
        child = subprocess.Popen(['nginx', '-p', str(directory)+'/', '-e', 'stderr', '-c', str(config),
                                  '-g', 'daemon off;'], stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
    try:
        until = time.monotonic() + 8
        while child.poll() is None and time.monotonic() < until:
            try:
                with socket.create_connection(('127.0.0.1', front), timeout=.2):
                    break
            except OSError:
                time.sleep(.04)
        else:
            raise RuntimeError('Private Nginx fixture failed to bind')
        yield front, store, mismatch
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=10)


@unittest.skipUnless(sys.platform == 'linux' and shutil.which('nginx') and shutil.which('openssl'),
                     'Requires Linux, Nginx TLS and OpenSSL on isolated loopback')
class Integration(unittest.TestCase):
    def test_real_https_chain_and_private_probe(self):
        calls = []

        class App(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                calls.append((self.path, self.headers))
                redirect = self.path.endswith('?redirect')
                self.send_response(302 if redirect else 200)
                if redirect:
                    self.send_header('Location', '/elsewhere')
                self.send_header('Cache-Control', 'private, no-store')
                self.end_headers()
                self.wfile.write(b'synthetic')

        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(('127.0.0.1', 0), App) as app:
            directory = Path(tmp)
            tls = certificates(directory)

            def get(port, name, path, headers=None, method='GET'):
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    conn.connect()
                    conn.sock = tls.wrap_socket(conn.sock, server_hostname=name)
                    conn.request(method, path, headers={'Host': name, **(headers or {})})
                    response = conn.getresponse()
                    return response.status, response.headers, response.read()
                finally:
                    conn.close()

            thread = Thread(target=app.serve_forever, daemon=True)
            thread.start()
            try:
                with nginx(directory, app.server_port) as (front, store, mismatch):
                    for port, host, expected in [(store, SHOP, 'shop'), (front, CURRENT, 'current'),
                                                 (front, OLD, 'legacy'), (front, PANEL, 'legacy')]:
                        code, headers, body = get(port, host, '/s/')
                        self.assertEqual((code, headers.get('X-Pauk-Seller-Route'), body), (204, expected, b''))
                    self.assertEqual(get(mismatch, CURRENT, '/s/')[0], 502)
                    self.assertEqual(get(front, 'other.test', URL)[0], 404)
                    self.assertEqual(get(store, SHOP, URL, IGNORED)[0], 404)
                    for port, host in [(front, CURRENT), (store, SHOP)]:
                        for path in ('/s', '/s/?test', '/s/short', '/s/' + 'a'*81, '/s/' + TOKEN + '/'):
                            self.assertEqual(get(port, host, path)[0], 404)
                        for method in ('POST', 'HEAD'):
                            self.assertEqual(get(port, host, URL, method=method)[0], 405)
                        self.assertEqual(get(port, host, '/sub/fixture')[0], 418)
                    self.assertFalse(calls)
                    for port, host, expected in [(front, CURRENT, 'current'), (front, OLD, 'legacy'),
                                                 (store, SHOP, 'current'), (store, OLD, 'legacy')]:
                        headers = DEVICE | IGNORED if port == front else DEVICE | {'Host': host}
                        code, _, body = get(port, SHOP if port == store else host, URL, headers)
                        self.assertEqual((code, body), (200, b'synthetic'))
                        path, received = calls[-1]
                        self.assertEqual(path, URL)
                        self.assertEqual(received.get('Host'), SHOP if port == front else host)
                        private = {'X-Pauk-Subscription-Entry': expected, 'X-Pauk-Subscription-Proof': KEY,
                                   'X-Pauk-Proxy-Secret': PROXY, 'X-Pauk-Client-IP': '127.0.0.1'}
                        for field, value in private.items():
                            self.assertEqual(received.get_all(field), [value])
                        for field, value in DEVICE.items():
                            self.assertEqual(received.get(field), value)
                        for field in IGNORED.keys() - private.keys():
                            self.assertNotIn(field, received)
                    self.assertEqual(len(calls), 4)
                    self.assertEqual(get(front, CURRENT, '/s/' + TOKEN + '?redirect')[0], 502)
            finally:
                app.shutdown()
                thread.join(timeout=3)
            for value in (TOKEN, KEY, PROXY):
                self.assertNotIn(value.encode(), (directory/'diagnostics').read_bytes())


if __name__ == '__main__':
    unittest.main()
