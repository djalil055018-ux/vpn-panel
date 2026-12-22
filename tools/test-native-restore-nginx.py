#!/usr/bin/env python3
"""Round-trip the public panel site and announcement through an isolated Nginx.

Run as root on Linux with nginx, libnginx-mod-http-js, a private network
namespace and a writable /var/lib/pauk-nginx-restore-tests (root, 0755).
"""
import base64
import http.client
import importlib.util
import os
from pathlib import Path
import pwd
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'distribution/0.12.113/support/platform-backup-isolated-public.py'
JS = ROOT / 'checkpoints/pauk-0.12.103/support/announcement/nginx-announcement.js'
PARENT = Path('/var/lib/pauk-nginx-restore-tests')
SITE = 'etc/nginx/sites-available/pauk-platform'
ENABLED = 'etc/nginx/sites-enabled/pauk-platform'
TARGET = '../sites-available/pauk-platform'
SCRIPT = 'etc/nginx/pauk-seller-announcement.js'
STATE = 'var/lib/pauk-subscription-announcement'
ANNOUNCE = STATE + '/announce.b64'


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o644)


def synthetic_site(port):
    # A local upstream supplies a fallback header. A missing/unreadable JS
    # input must not be mistaken for an intentionally blank announcement.
    return (r'''# PAUK self-hosted site: restore.example.test; managed by the versioned installer.
js_import seller_announce from /etc/nginx/pauk-seller-announcement.js;
js_set $pauk_seller_announce_value seller_announce.value;
map "$http_user_agent|$upstream_status|$upstream_http_content_type" $pauk_seller_announce {
    default $upstream_http_announce;
    "~*INCY[^|]*\|200\|(?!text/html)" $pauk_seller_announce_value;
}
server {
    listen 127.0.0.1:PORT;
    server_name restore.example.test;
    location = /source/test {
        default_type text/plain;
        add_header announce fallback;
        return 200 'profile';
    }
    location ^~ /sub/ {
        proxy_pass http://127.0.0.1:PORT/source/;
        proxy_hide_header announce;
        add_header announce $pauk_seller_announce;
    }
}
''').replace('PORT', str(port)).encode()


class RestoreNginx(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0)
        self.assertEqual(PARENT.resolve(), PARENT)
        self.assertEqual(PARENT.stat().st_uid, 0)
        self.assertEqual(stat.S_IMODE(PARENT.stat().st_mode), 0o755)
        self.nginx = shutil.which('nginx')
        self.assertIsNotNone(self.nginx)
        self.assertTrue(Path('/usr/lib/nginx/modules/ngx_http_js_module.so').is_file())
        self.reader = pwd.getpwnam('www-data')
        try:
            self.web = pwd.getpwnam('vpnplatform-web')
        except KeyError:
            self.web = pwd.getpwnam('nobody')
        self.assertNotIn(0, {self.reader.pw_uid, self.web.pw_uid})
        self.assertNotEqual(self.reader.pw_uid, self.web.pw_uid)
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        case = tempfile.TemporaryDirectory(dir=PARENT)
        self.addCleanup(case.cleanup)
        self.base = Path(case.name)
        self.base.chmod(0o711)
        self.source = self.base / 'source'
        (self.source / 'etc/systemd/system').mkdir(parents=True)
        self.restored = self.base / 'restored'
        self.restored.mkdir()
        spec = importlib.util.spec_from_file_location('public_restore_backup', HELPER)
        self.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.helper)
        self.helper.FILESYSTEM_ROOT = self.source
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]

    def round_trip(self, text):
        header = b'base64:' + base64.b64encode(text.encode()) if text else b''
        site = synthetic_site(self.port)
        script = JS.read_bytes()
        write(self.source / SITE, site)
        (self.source / ENABLED).parent.mkdir()
        (self.source / ENABLED).symlink_to(TARGET)
        write(self.source / SCRIPT, script)
        write(self.source / ANNOUNCE, header)
        pending = self.source / (ANNOUNCE + '.00000000-0000-4000-8000-000000000001')
        write(pending, b'not published')
        pending.chmod(0o600)
        for path in (pending, self.source / ANNOUNCE, self.source / STATE):
            os.chown(path, self.web.pw_uid, self.web.pw_gid)

        packet = self.base / 'configuration.tgz'
        lookup = pwd.getpwnam
        with patch.object(pwd, 'getpwnam', lambda name: self.web if name == 'vpnplatform-web' else lookup(name)):
            required = self.helper.write_configuration(packet, 'control-plane')
            self.helper.verify_archive(packet, required)
        # This archive was built from a five-entry fixture. Verify its complete
        # allowlist and sole link before extracting to a new, empty prefix.
        with tarfile.open(packet, 'r:gz') as archive:
            self.assertCountEqual(archive.getnames(), [SITE, ENABLED, SCRIPT, STATE, ANNOUNCE])
            self.assertTrue(archive.getmember(ENABLED).issym())
            self.assertEqual(archive.getmember(ENABLED).linkname, TARGET)
            self.assertTrue(archive.getmember(STATE).isdir())
            for name in (SITE, SCRIPT, ANNOUNCE):
                self.assertTrue(archive.getmember(name).isfile())
            archive.extractall(self.restored, numeric_owner=True, filter='tar')
        self.assertEqual((self.restored / ENABLED).readlink(), Path(TARGET))
        self.assertEqual((self.restored / ENABLED).resolve(strict=True), self.restored / SITE)
        self.assertEqual((self.restored / SITE).read_bytes(), site)
        self.assertEqual((self.restored / SCRIPT).read_bytes(), script)
        self.assertEqual(list((self.restored / STATE).iterdir()), [self.restored / ANNOUNCE])
        self.assertEqual((self.restored / ANNOUNCE).read_bytes(), header)
        for name in (SITE, SCRIPT, STATE, ANNOUNCE):
            restored, original = (p / name for p in (self.restored, self.source))
            a, b = restored.stat(), original.stat()
            self.assertEqual((a.st_uid, a.st_gid, a.st_mode), (b.st_uid, b.st_gid, b.st_mode))
        self.serve(header)

    def serve(self, header):
        # Rebase only the absolute paths inside these synthetic restored files.
        for name, reference in [(SITE, SCRIPT), (SCRIPT, ANNOUNCE)]:
            path = self.restored / name
            data = path.read_bytes()
            old = ('/' + reference).encode()
            self.assertEqual(data.count(old), 1)
            path.write_bytes(data.replace(old, os.fsencode(self.restored / reference)))
        run = self.base / 'runtime'
        run.mkdir(mode=0o700)
        os.chown(run, self.reader.pw_uid, self.reader.pw_gid)
        config = self.base / 'nginx.conf'
        write(config, f'''load_module /usr/lib/nginx/modules/ngx_http_js_module.so;
daemon off;
master_process off;
pid {run}/pid;
lock_file {run}/lock;
error_log stderr;
events {{ worker_connections 32; }}
http {{
    access_log off;
    client_body_temp_path {run}/body;
    proxy_temp_path {run}/proxy;
    fastcgi_temp_path {run}/fastcgi;
    uwsgi_temp_path {run}/uwsgi;
    scgi_temp_path {run}/scgi;
    include {self.restored / ENABLED};
}}
'''.encode())
        child = subprocess.Popen([self.nginx, '-p', str(run) + '/', '-e', 'stderr', '-c', str(config)],
                                 user=self.reader.pw_uid, group=self.reader.pw_gid, extra_groups=[],
                                 cwd='/', stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 6
            while True:
                if child.poll() is not None:
                    self.fail(child.stderr.read(2048).decode(errors='replace'))
                try:
                    with socket.create_connection(('127.0.0.1', self.port), timeout=.2):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        self.fail('Private Nginx did not start')
                    time.sleep(.05)
            for agent, expected in [('Browser', ['fallback']), ('INCY', [header.decode()] if header else [])]:
                client = http.client.HTTPConnection('127.0.0.1', self.port, timeout=3)
                try:
                    client.request('GET', '/sub/test', headers={'Host': 'restore.example.test', 'User-Agent': agent})
                    response = client.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(), b'profile')
                    self.assertEqual(response.headers.get_all('announce', []), expected)
                finally:
                    client.close()
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate(timeout=5)

    def test_restored_cyrillic_message(self):
        self.round_trip('Обновите подписку. Проверка связи 🔔')

    def test_restored_disabled_message(self):
        self.round_trip('')


if __name__ == '__main__':
    unittest.main(verbosity=2)
