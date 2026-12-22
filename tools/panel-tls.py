#!/usr/bin/env python3
"""Check or renew an operator-supplied certificate on a managed PAUK panel."""
import argparse
from contextlib import contextmanager
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tarfile
import time
from types import SimpleNamespace

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT/'distribution/0.12.113/support'
SERVICE = 'vpn-platform-managed-backup.service'
LOCK = Path('/run/lock/pauk-0113-upgrade.lock')


def module(path, pin):
    if path.resolve() != path or hashlib.sha256(path.read_bytes()).hexdigest() != pin:
        raise ValueError('Incomplete release')
    spec = importlib.util.spec_from_file_location(path.stem, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


tls = module(SUPPORT/'panel_tls.py', '761c41ab7f72a5d702fbb563e8e6a5e3177d57b6de3eb8ec4f261ac43c938b53')
route = module(ROOT/'tools/seller-links.py', '499510aafcd44e809050f630be2dc1f7a0fc4de84f54a4c7203802087a0111a0')


def probe(host, leaf, timeout=20):
    """Match the live SNI leaf and require the protected HTTPS site to be ready."""
    trust = ssl.create_default_context()
    deadline = time.monotonic() + timeout
    while True:
        try:
            for path in ('/healthz', '/login', '/seller'):
                client = http.client.HTTPSConnection(host, 443, timeout=4, context=trust)
                client._create_connection = lambda *a, **k: socket.create_connection(('127.0.0.1', 443), timeout=4)
                try:
                    client.connect()
                    tls.require(tls.digest(client.sock.getpeercert(binary_form=True)) == leaf)
                    client.request('GET', path, headers={'Connection':'close', 'User-Agent':'PAUK-Health'})
                    response = client.getresponse()
                    tls.require(response.status == 200)
                    if path == '/healthz':
                        doc = json.loads(response.read(65536))
                        tls.require(doc.get('status') == 'ok' and doc.get('version') == '0.1.178')
                finally:
                    client.close()
            return
        except (OSError, ValueError, http.client.HTTPException):
            if time.monotonic() >= deadline:
                raise RuntimeError('HTTPS did not confirm the requested certificate') from None
            time.sleep(.5)


class Panel:
    def __init__(self):
        state = route.support('seller_link_state')
        renderer = route.support('seller_link_nginx')
        self.io = io = route.controller(state, renderer)
        raw, mode = io.check_site()
        matches = re.findall(rb'^# PAUK self-hosted site: ([A-Za-z0-9.-]+);', raw, re.MULTILINE)
        tls.require(len(matches) == 1)
        self.host = state.domains([matches[0].decode('ascii')])[0]
        tls.require(b'ssl_certificate /etc/vpn-platform/tls/fullchain.pem;' in raw and
                    b'ssl_certificate_key /etc/vpn-platform/tls/privkey.pem;' in raw)
        if io.receipt() or state.insertion('native') in raw:
            binding, base, mode = route.native_site(io, renderer, state, recovering=True)
            tls.require(self.host == binding.panel_host)
        else:
            io.nginx._require_original(raw.decode(), self.host)
            binding, base = SimpleNamespace(sha256=tls.digest(raw)), raw
        self.links = state.Links(io, 'native', binding, renderer)
        self.names = self.links.profile()
        self.site = self.links.baseline(base, mode, self.names)
        self.check_site()
        identity = tls.digest(tls.encode(dict(host=self.host, site=tls.digest(raw), mode=mode,
                                              binding=binding.sha256, names=self.names)))
        self.tx = tls.Rotation(io, self.links.pending, identity, self.check_site, self.confirm)

    def check_site(self):
        self.links.assert_files(self.site)

    def confirm(self, pair):
        self.check_site()
        tls.require(self.tx.pair() == pair)
        probe(self.host, tls.leaf_info(pair[0])['leaf_sha256'])
        if self.names is not None:
            route.confirm(self.links.binding, 'native', self.names, True)
        self.check_site()
        tls.require(self.tx.pair() == pair)

    def covered(self, pair):
        tls.require(self.tx.pair() == pair)
        expected = dict(self.site)
        for name, value in zip(tls.FILES, pair):
            expected[tls.ROOT/name] = (value, 0o600)
        return route.support('seller_link_backup').covered(
            self.io, route.support('backup_health'), self.links, expected)


@contextmanager
def backup_lock():
    state, vault = route.support('seller_link_state'), route.support('vault_pair')
    fd = state.wait_for_backup(lambda: vault.backup_lock('native'))
    try:
        yield
    finally:
        os.close(fd)


def run(args):
    route.sources()
    health = route.tool('backup-health')
    safety = health.safety
    with safety.lock(LOCK):
        with backup_lock():
            panel = Panel()
            tx = panel.tx
            result = dict(host=panel.host, changed=False, recovery_copy=None,
                          seller_links=panel.names is not None, independent_copy_verified=False)
            if args.action == 'recover' and os.path.lexists(tx.pending):
                outcome = tx.recover(restore=tls.restore_site)
                result.update(recovery=outcome, changed=True)
            safety.no_pending()
            before = tx.pair()
            result.update(tls.leaf_info(before[0]))
            waiting = tls.pending_action(result, ('vpn-platform-web.service', 'vpn-platform-control-plane.service'),
                                         0, bool(args.tls_fullchain))
            if waiting:
                return waiting
            health.anchor('native')
            safety.ready('0.12.113', upgraded=True)
            wanted = before
            if args.tls_fullchain:
                wanted = tls.inputs(panel.io, args.tls_fullchain, args.tls_key)
                proposed = tls.validate(wanted, panel.host, args.min_days)
                result.update(proposed=proposed, needs_change=wanted != before)
            # Do not require the old certificate to still be valid to replace it.
            if wanted == before:
                panel.confirm(before)
            saved = panel.covered(before)
            if args.action == 'check':
                if saved:
                    return dict(result, status='ready', **saved)
                return dict(result, status='backup-required')
        if not saved and wanted != before:
            health.run('systemctl', 'start', SERVICE, timeout=1850)
        if wanted != before:
            with backup_lock():
                safety.no_pending()
                panel.check_site()
                saved = panel.covered(before)
                tls.require(saved)
                tls.require(tls.inputs(panel.io, args.tls_fullchain, args.tls_key) == wanted)
                tls.validate(wanted, panel.host, args.min_days)
                tx.apply(before, wanted)
                result.update(changed=True, needs_change=False, previous_copy=saved['recovery_copy'],
                              **tls.leaf_info(wanted[0]))
                saved = None
        if not saved:
            # Release the source lock for the managed service. A backup failure
            # must not roll back a confirmed certificate. Re-apply only retries
            # the copy if the current bytes already match the request.
            try:
                health.run('systemctl', 'start', SERVICE, timeout=1850)
                with backup_lock():
                    safety.no_pending()
                    panel.confirm(wanted)
                    saved = panel.covered(wanted)
            except (OSError, ValueError, RuntimeError, tarfile.TarError,
                    subprocess.SubprocessError, http.client.HTTPException):
                saved = None
            if not saved:
                return dict(result, status='backup-required')
        return dict(result, status='ready', **saved)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['check', 'apply', 'recover'])
    parser.add_argument('--tls-fullchain', type=Path)
    parser.add_argument('--tls-key', type=Path)
    parser.add_argument('--min-days', type=int, default=0,
                        help='Require this many days of remaining validity on the new leaf.')
    args = parser.parse_args()
    pair = (args.tls_fullchain is not None, args.tls_key is not None)
    if (pair[0] != pair[1] or (args.action == 'apply' and not pair[0])
            or (args.action == 'recover' and pair[0]) or not 0 <= args.min_days <= 3650
            or (args.min_days and not pair[0])):
        parser.error('Supply both files for apply or an optional candidate check. Recover uses no files.')
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        parser.error('Run with sudo on the managed native panel.')
    os.umask(0o077)
    result = run(args)
    print(json.dumps(result, sort_keys=True))
    if result['status'] != 'ready':
        raise SystemExit(tls.EXIT_STATUS[result['status']])


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, AttributeError, TypeError, RuntimeError, KeyError, IndexError,
            OverflowError, RecursionError, tarfile.TarError, subprocess.SubprocessError,
            http.client.HTTPException):
        raise SystemExit('Panel certificate operation stopped. Check the managed Nginx site, backups, '
                         'file permissions and certificate chain. Preserve pending state. Use recover '
                         'only for an interrupted panel certificate operation.') from None
