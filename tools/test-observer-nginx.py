#!/usr/bin/env python3
"""Exercise the published native site on loopback with only synthetic data.

For integration, run in a private Linux namespace with nginx, njs, OpenSSL,
www-data and a root-owned /var/lib/pauk-observer-tests (0755).
"""
import base64
from contextlib import contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
from threading import Thread
import time
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
PARENT = Path('/var/lib/pauk-observer-tests')
DIST = ROOT / 'distribution/0.12.113'
PANEL = 'panel.example.test'
ORIGIN = 'https://' + PANEL
CURRENT = 'subscriptions.example.test'
OLD = 'old.example.test'
API = '/_internal/subscription-activity'


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def write(path, data, mode=0o600):
    with path.open('xb') as f:
        f.write(data)
        os.fchmod(f.fileno(), mode)


@contextmanager
def scratch():
    if (os.geteuid() != 0 or PARENT.resolve() != PARENT or PARENT.stat().st_uid
            or stat.S_IMODE(PARENT.stat().st_mode) != 0o755):
        raise RuntimeError('Expected an isolated Linux test directory')
    old = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(dir=PARENT) as tmp:
            directory = Path(tmp)
            directory.chmod(0o711)
            yield directory
    finally:
        os.umask(old)


@contextmanager
def nginx(directory, site, front, *, njs=True):
    load = 'load_module /usr/lib/nginx/modules/ngx_http_js_module.so;' if njs else ''
    config = directory / 'nginx.conf'
    # A named error_log is reopened and may be chowned by the Nginx master
    # on USR1. No device file should be opened for logging in this test.
    def device():
        s = Path('/dev/null').stat()
        return s.st_uid, s.st_gid, s.st_mode, s.st_ino, s.st_ctime_ns

    before = device()
    write(config, f'''{load}
user www-data www-data;
pid {directory}/nginx.pid;
worker_processes 1;
lock_file {directory}/lock;
error_log {directory}/error.log crit;
events {{ worker_connections 64; }}
http {{
    client_body_temp_path {directory}/body;
    proxy_temp_path {directory}/proxy;
    fastcgi_temp_path {directory}/fastcgi;
    uwsgi_temp_path {directory}/uwsgi;
    scgi_temp_path {directory}/scgi;
    access_log off;
    {site}
}}
'''.encode())
    if b'/dev/null' in config.read_bytes():
        raise RuntimeError('Unexpected named device in the fixture configuration')
    with (directory/'diagnostics').open('xb') as sink:
        child = subprocess.Popen(['nginx', '-p', str(directory)+'/', '-c', str(config),
                                  '-g', 'daemon off; master_process on;'],
                                 stdin=subprocess.PIPE, stdout=sink, stderr=sink)
        child.stdin.close()
    try:
        deadline = time.monotonic() + 6
        while child.poll() is None:
            try:
                with socket.create_connection(('127.0.0.1', front), timeout=.2):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    raise RuntimeError('Fixture did not bind')
                time.sleep(.04)
        else:
            raise RuntimeError('Nginx rejected the synthetic fixture')
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=10)
        if device() != before:
            raise RuntimeError('Device metadata changed during the fixture run')


def log_files(directory, search, worker_owned):
    import pwd
    group = pwd.getpwnam('nobody').pw_gid
    worker = pwd.getpwnam('www-data').pw_uid
    if not worker or not group or group in os.getgrouplist('www-data', pwd.getpwnam('www-data').pw_gid):
        raise RuntimeError('Fixture accounts overlap')
    folder = directory/'events'
    folder.mkdir()
    folder.chmod(search)
    os.chown(folder, 0, group)
    log = folder/'events.log'

    def create():
        write(log, b'', 0o640)
        os.chown(log, worker if worker_owned else 0, group)

    create()
    return log, create, worker


def reopen_probe(search, worker_owned):
    with scratch() as directory:
        log, create, worker = log_files(directory, search, worker_owned)
        front = port()
        site = f'''server {{
            listen 127.0.0.1:{front};
            access_log {log} combined;
            location / {{ return 200 'ok'; }}
        }}'''

        def fetch():
            conn = http.client.HTTPConnection('127.0.0.1', front, timeout=3)
            try:
                conn.request('GET', '/fixture')
                res = conn.getresponse()
                if res.status != 200 or res.read() != b'ok':
                    raise RuntimeError('Fixture did not serve a request')
            finally:
                conn.close()

        with nginx(directory, site, front, njs=False) as process:
            fetch()
            time.sleep(.1)
            before = log.stat()
            if not before.st_size:
                raise RuntimeError('No initial log record')
            old = log.with_name('events.log.1')
            log.rename(old)
            create()
            process.send_signal(signal.SIGUSR1)
            time.sleep(.4)
            fetch()
            time.sleep(.2)
            af = log.stat()
            return dict(directory=oct(search), initial_worker=worker_owned,
                        final_worker=af.st_uid == worker, final_root=af.st_uid == 0,
                        same_group=af.st_gid == before.st_gid, mode=oct(stat.S_IMODE(af.st_mode)),
                        new_log_received=bool(af.st_size), old_log_grew=old.stat().st_size > before.st_size)


if __name__ == '__main__' and sys.argv[1:] == ['--probe-reopen']:
    print(json.dumps([reopen_probe(*p) for p in [(0o750, False), (0o751, False), (0o751, True)]]))
    raise SystemExit(0)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


route = module('native_activity_site', DIST/'support/observer_nginx.py')


def published(*, acme=False, domain=PANEL):
    """Render the actual public installer template without running the installer."""
    shell = (ROOT/'install.sh').read_text(encoding='utf-8')
    marker = 'cat > "$TLS_CONFIG" <<EOF\n'
    if shell.count(marker) != 1:
        raise RuntimeError('The public TLS template has changed')
    source = shell.partition(marker)[2].partition('EOF\n')[0]
    folder = '/etc/letsencrypt/live/' + domain if acme else '/etc/vpn-platform/tls'
    source = source.replace('$DOMAIN', domain).replace('$CERT_DIR', folder).replace('\\$', '$')
    # The installer imports these POSIX modules even for its pure string renderer.
    optional = {} if os.name == 'posix' else {k: types.ModuleType(k) for k in ('fcntl', 'grp')}
    with patch.dict(sys.modules, optional):
        upgrade = module('stock_upgrade', ROOT/'tools/0103-upgrade.py')
        return upgrade.nginx_config(source).encode()


class SitePlan(unittest.TestCase):
    def test_domain_case_from_the_original_bootstrap_preserves_the_certificate_path(self):
        source = published(acme=True, domain='Panel.Example.test')
        site = route.render(source, ORIGIN)
        self.assertIn(b'/etc/letsencrypt/live/Panel.Example.test/fullchain.pem', site)
        self.assertEqual(site.count(b'server_name Panel.Example.test;'), 2)
        self.assertEqual(route.render(site, 'https://PANEL.EXAMPLE.TEST'), site)

    def test_seller_and_migration_routes_survive_either_certificate_layout(self):
        for acme in (False, True):
            with self.subTest(acme=acme):
                source = published(acme=acme)
                site = route.render(source, ORIGIN)
                self.assertEqual(route.render(site, ORIGIN + ':443/'), site)
                self.assertEqual(site.count(b'server_name panel.example.test;'), 2)
                self.assertIn(b'"~^panel[.]example[.]test$" current;', site)
                self.assertNotIn(b'" legacy;', site)
                self.assertEqual(site.count(b'location = /_internal/subscription-activity'), 1)
                self.assertEqual(site.count(b'/events.log pauk_profile_event'), 2)
                self.assertNotIn(b'/dev/null', site)
                self.assertEqual(site.count(b'error_log stderr crit;'), 3)
                self.assertEqual(site.count(b'add_header announce $pauk_seller_announce;'), 1)
                self.assertIn(b'proxy_pass http://$pauk_subscription_upstream;', site)
                self.assertIn(b'migrations/remnawave/(capture|snapshot)', site)
                marker = b'    location ~ "^/migrations'
                self.assertEqual(site[site.index(marker):], source[source.index(marker):])
                for line in source.splitlines():
                    if line.strip().startswith((b'ssl_', b'listen ', b'server_name ')):
                        self.assertIn(line, site)

    def test_split_origin_and_previous_names_are_pinned_without_adding_a_vhost(self):
        first = route.render(published(), ORIGIN, 18232, [OLD], current_host=CURRENT)
        second = route.render(first, ORIGIN, 18232, [PANEL, OLD.upper()], current_host=CURRENT)
        self.assertEqual(first, second)
        self.assertIn(b'"~^subscriptions[.]example[.]test$" current;', first)
        self.assertIn(b'"~^panel[.]example[.]test$" legacy;', first)
        self.assertIn(b'"~^old[.]example[.]test$" legacy;', first)
        self.assertNotIn(b'server_name subscriptions.', first)
        self.assertIn(b'proxy_pass http://127.0.0.1:18232;', first)
        self.assertIn(b'if ($host != "panel.example.test")', first)

    def test_public_site_never_contains_the_merchant_key(self):
        key = 'A' + secrets.token_urlsafe(34)
        site = route.render(published(), ORIGIN)
        self.assertNotIn(key.encode(), site)
        self.assertIn(b'include /etc/vpn-platform/observer-v2/nginx-relay.conf;', site)
        private = route.relay(key)
        self.assertIn(b'~^' + key.encode() + b'$', private)
        self.assertNotIn(b'~*', private)
        self.assertIn(b'proxy_pass_request_headers off;', site)
        for k in ['', 'z'*42, 'x'*129, key + '\n', 'x.'*32, None, b'a'*44]:
            with self.assertRaises(ValueError):
                route.relay(k)

    def test_unrecognized_sites_and_drift_remain_untouched(self):
        source = published()
        site = route.render(source, ORIGIN)
        for candidate in (source + b'\n', source.replace(b'127.0.0.1:8080', b'127.0.0.1:8181'),
                          source.replace(b'/etc/vpn-platform/tls', b'/etc/custom'),
                          site.replace(b'19449', b'19450'), site.replace(b'location = /_', b'location /_'),
                          site.replace(b'/events.log', b'/other.log'), site + site):
            with self.assertRaises(ValueError):
                route.render(candidate, ORIGIN)
        for origin in ('https://other.example.test', 'https://panel.example.test:8080',
                       'http://panel.example.test', ORIGIN + '/anything', ORIGIN + '\n'):
            with self.assertRaises(ValueError):
                route.render(source, origin)
        for options in [dict(port=p) for p in (True, 80, 8080, 65536, '18080')] + [
                dict(current_host='crazy;.test'), dict(legacy_hosts=[CURRENT], current_host=CURRENT),
                dict(legacy_hosts=['$host.example.test']), dict(legacy_hosts=[PANEL]),
                dict(legacy_hosts=OLD), dict(legacy_hosts=['a'*64 + '.test'])]:
            with self.assertRaises(ValueError):
                route.render(source, ORIGIN, **options)


@contextmanager
def upstream(browser=False):
    class Source(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if any(key in self.headers for key in ['X-Pauk-Subscription-Relay',
                    'X-Pauk-Store-Directory-Key', 'X-Pauk-Subscription-Proof',
                    'X-Pauk-Subscription-Entry']):
                self.send_error(400)
                return
            body = b'<html>cabinet</html>' if browser else b'profile'
            self.send_response(404 if self.path.endswith('/missing') else 200)
            self.send_header('Content-Type', 'text/html' if browser else 'text/plain')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('announce', 'upstream')
            self.send_header('X-Fixture-Device', self.headers.get('X-Hwid', 'none'))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(('127.0.0.1', 0), Source) as server:
        thread = Thread(target=server.serve_forever, kwargs=dict(poll_interval=.05), daemon=True)
        thread.start()
        try:
            yield '127.0.0.1:' + str(server.server_port)
        finally:
            server.shutdown()
            thread.join(timeout=3)


@contextmanager
def observer(directory, log, secret, api_port, accounts):
    import pwd
    reader = pwd.getpwnam('nobody')
    config = directory/'config.json'
    data, mapping = directory/'db', directory/'mapping'
    for name in ['service.py', 'common.py']:
        write(directory/name, (DIST/'observer'/name).read_bytes(), 0o644)
    for folder, uid in [(data, reader.pw_uid), (mapping, 0)]:
        folder.mkdir()
        os.chown(folder, uid, reader.pw_gid)
        folder.chmod(0o750)
    tenant = '00000000-0000-4000-8000-000000000123'
    nonce = secrets.token_hex(24)
    write(config, json.dumps(dict(schema=1, purpose='pauk-subscription-activity-v2', nonce=nonce,
          tenant_id=tenant, port=api_port, data_directory=str(data), map_directory=str(mapping),
          log_directory=str(log.parent), key_sha256=hashlib.sha256(secret.encode()).hexdigest())).encode(), 0o644)
    for name, value in [
            ('.pauk-owner.json', dict(purpose='pauk-subscription-activity-map-directory-v2',
                                     nonce=nonce, path=str(mapping))),
            ('accounts.json', dict(schema=1, purpose='pauk-subscription-activity-map-v2',
                                   tenant_id=tenant, accounts=accounts, generated_at=time.time()))]:
        write(mapping/name, json.dumps(value).encode(), 0o644 if name == '.pauk-owner.json' else 0o640)
        os.chown(mapping/name, 0, reader.pw_gid)
    child = subprocess.Popen(['/usr/bin/python3', '-I', '-B', str(directory/'service.py'), '--config', str(config)],
                             cwd='/', env={'LANG':'C.UTF-8', 'PAUK_STORE_DIRECTORY_KEY':secret},
                             user=reader.pw_uid, group=reader.pw_gid, extra_groups=[], umask=0o027)
    try:
        until = time.monotonic() + 6
        while child.poll() is None:
            try:
                with socket.create_connection(('127.0.0.1', api_port), timeout=.2):
                    break
            except OSError:
                if time.monotonic() > until:
                    raise RuntimeError('Private observer did not bind')
                time.sleep(.04)
        else:
            raise RuntimeError('Private observer rejected the fixture configuration')
        yield
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=6)


def private_tls(directory, site, log, front, controller, web, secret):
    cert = directory/'fullchain.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(directory/'privkey.pem'), '-out', str(cert),
                    '-days', '1', '-subj', '/CN=' + PANEL, '-addext',
                    'subjectAltName=' + ','.join('DNS:' + h for h in (PANEL, CURRENT, OLD, 'unknown.example.test'))],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=15)
    announcement = ROOT/'checkpoints/pauk-0.12.103/support/announcement/nginx-announcement.js'
    js = announcement.read_text().replace('/var/lib/pauk-subscription-announcement/announce.b64',
                                         str(directory/'announce.b64'))
    write(directory/'announce.b64', b'base64:SGVsbG8=', 0o644)
    write(directory/'announce.js', js.encode(), 0o644)
    write(directory/'activity.js', (DIST/'observer/activity.js').read_bytes(), 0o644)
    write(directory/'relay.conf', route.relay(secret))
    plain = port()
    while plain == front:
        plain = port()
    # Restrict both listeners to loopback. Keep the actual modules, HTTP maps,
    # locations, certificate verification, forwarding and logging directives.
    for source, target in [
            ('listen 80;', f'listen 127.0.0.1:{plain};'),
            ('listen [::]:80;', ''), ('listen [::]:443 ssl http2;', ''),
            ('listen 443 ssl http2;', f'listen 127.0.0.1:{front} ssl http2;'),
            ('127.0.0.1:8080', controller), ('127.0.0.1:3000', web),
            ('/etc/vpn-platform/tls/', str(directory) + '/'),
            (str(route.RELAY), str(directory/'relay.conf')),
            ('/etc/nginx/pauk-seller-announcement.js', str(directory/'announce.js')),
            ('/usr/local/share/pauk-subscription-activity/activity.js', str(directory/'activity.js')),
            ('/var/lib/pauk-subscription-activity-logs/events.log', str(log))]:
        if source not in site:
            raise RuntimeError('The native fixture contains an unexpected route')
        site = site.replace(source, target)
    return site, ssl.create_default_context(cafile=str(cert))


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux Root')
class NativeNginx(unittest.TestCase):
    def test_reopen_preserves_worker_and_moves_new_events_to_current_log(self):
        result = reopen_probe(0o751, True)
        self.assertTrue(result['final_worker'])
        self.assertTrue(result['same_group'])
        self.assertEqual(result['mode'], '0o640')
        self.assertTrue(result['new_log_received'])
        self.assertFalse(result['old_log_grew'])

    def test_real_https_njs_and_unprivileged_history_after_rotation(self):
        with scratch() as directory, upstream() as controller, upstream(True) as web:
            key = 'A' + secrets.token_urlsafe(38)
            log, create, worker = log_files(directory, 0o751, True)
            alias, branded = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
            raw = secrets.token_bytes(56)
            native = base64.urlsafe_b64encode(raw).decode().rstrip('=')
            accounts = {'h:' + hashlib.sha256(alias.encode()).hexdigest(): 11,
                        'n:' + hashlib.sha256(raw).hexdigest(): 12,
                        'h:' + hashlib.sha256(branded.encode()).hexdigest(): 13}
            api_port, front = port(), port()
            while api_port == front:
                front = port()
            rendered = route.render(published(), ORIGIN, api_port, [OLD], current_host=CURRENT)
            site, tls = private_tls(directory, rendered.decode(), log, front, controller, web, key)

            def request(path, host=PANEL, headers=None, method='GET', body=None):
                connection = http.client.HTTPConnection('127.0.0.1', front, timeout=4)
                try:
                    connection.connect()
                    connection.sock = tls.wrap_socket(connection.sock, server_hostname=host)
                    hdr = {'Host':host, 'User-Agent':'INCY fixture', **(headers or {})}
                    connection.request(method, path, body=body, headers=hdr)
                    result = connection.getresponse()
                    return result.status, result.headers, result.read()
                finally:
                    connection.close()

            auth = {'X-Pauk-Store-Directory-Key':key}
            wrong = 'a' + key[1:]
            with nginx(directory, site, front) as process:
                with observer(directory, log, key, api_port, accounts):
                    for path, host, headers, method in [
                            (API, PANEL, {}, 'GET'), (API, PANEL, auth, 'DELETE'),
                            (API, PANEL, {'X-Pauk-Store-Directory-Key':wrong}, 'GET'),
                            (API, CURRENT, auth, 'GET'), (API + '?data=1', PANEL, auth, 'GET')]:
                        self.assertEqual(request(path, host, headers, method)[0], 404)
                    status, headers, body = request(API, headers=auth)
                    self.assertEqual(status, 200)
                    self.assertEqual(json.loads(body)['accounts'], {})
                    self.assertEqual(headers['Cache-Control'], 'private, no-store')
                    # The upstream refuses forwarded private headers and echoes a
                    # public device header. Both response and log attribution matter.
                    headers = {'X-Pauk-Subscription-Relay':wrong, 'X-Hwid':'fixture-device',
                               'X-Pauk-Subscription-Entry':'legacy', 'X-Pauk-Subscription-Proof':'irrelevant', **auth}
                    status, got, body = request('/sub/' + alias, CURRENT, headers)
                    self.assertEqual((status, body), (200, b'profile'))
                    self.assertEqual(got['X-Fixture-Device'], 'fixture-device')
                    self.assertEqual(got['announce'], 'base64:SGVsbG8=')
                    status, _, body = request('/sub/' + alias, CURRENT,
                                              {'Accept':'text/html', 'User-Agent':'Browser'})
                    self.assertEqual((status, body), (200, b'<html>cabinet</html>'))
                    self.assertEqual(request('/sub/' + alias, 'unknown.example.test')[0], 200)
                    self.assertEqual(request('/sub/' + alias + '/missing', OLD)[0], 404)
                    self.assertEqual(request('/sub/' + branded, PANEL,
                                             {'X-Pauk-Subscription-Relay':key})[0], 200)
                    self.assertEqual(request(API, PANEL, auth, 'POST',
                                             b'{"account_id":13,"origin":"current"}')[0], 200)
                    first = json.loads(request(API, headers=auth)[2])['accounts']
                    self.assertEqual(set(first), {'11', '13'})
                    self.assertEqual(set(first['11']), {'current'})
                    self.assertEqual(set(first['13']), {'current'})
                    old = log.with_name('events.log.1')
                    log.rename(old)
                    create()
                    process.send_signal(signal.SIGUSR1)
                    time.sleep(.5)
                    self.assertEqual(request('/api/v1/public/imported-subscriptions/' + native, CURRENT)[0], 200)
                    self.assertEqual(request('/sub/' + alias, OLD)[0], 200)
                    self.assertEqual(request('/sub/' + alias, PANEL)[0], 200)
                    status, _, body = request(API, headers=auth)
                    self.assertEqual(status, 200)
                    final = json.loads(body)['accounts']
                    self.assertEqual(set(final), {'11', '12', '13'})
                    self.assertEqual(set(final['11']), {'current', 'legacy'})
                    self.assertEqual(set(final['12']), {'current'})
                    self.assertEqual(first['13'], final['13'])
                    self.assertEqual(log.stat().st_uid, worker)
                    self.assertEqual(len(old.read_bytes().splitlines()), 1)
                    self.assertEqual(len(log.read_bytes().splitlines()), 3)
                # The profile does not depend on observer uptime.
                self.assertEqual(request(API, headers=auth)[0], 502)
                self.assertEqual(request('/sub/' + alias, CURRENT)[2], b'profile')
            contents = old.read_bytes() + log.read_bytes()
            diagnostics = (directory/'diagnostics').read_bytes() + (directory/'error.log').read_bytes()
            self.assertEqual(len(contents.splitlines()), 5)
            self.assertEqual([json.loads(r)['origin'] for r in contents.splitlines()],
                             ['current', 'current', 'legacy', 'legacy', 'current'])
            for item in [alias, native, key, branded, '127.0.0.1', 'INCY', 'fixture-device', '/sub/']:
                self.assertNotIn(item.encode(), contents)
            for item in [alias, native, key, branded, 'fixture-device']:
                self.assertNotIn(item.encode(), diagnostics)


if __name__ == '__main__':
    unittest.main(verbosity=2)
