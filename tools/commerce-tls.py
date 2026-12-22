#!/usr/bin/env python3
"""Check, apply or recover supplied HTTPS certificates on a PAUK commerce server."""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tarfile
import time
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
PANEL = ROOT/'tools/panel-tls.py'
if PANEL.resolve()!=PANEL or hashlib.sha256(PANEL.read_bytes()).hexdigest()!='45f7fd9264b485905f43529bea8b1db43622ff3540ac8f3be7809cf7c12c1e38':
    raise SystemExit('Incomplete renewal package')
spec = importlib.util.spec_from_file_location('panel_cli', PANEL)
panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(panel)
route, tls = panel.route, panel.tls
renew = panel.module(panel.SUPPORT/'commerce_renew.py', '2929859679042d3e99045e69c4f06d30069ac1f5f0b3372a825cf9776986bdbd')
SERVICE = 'pauk-commerce-backup.service'


def probe(host, leaf, timeout=22):
    deadline = time.monotonic()+timeout
    trust = ssl.create_default_context()
    while True:
        client = http.client.HTTPSConnection(host, 443, timeout=5, context=trust)
        client._create_connection = lambda *a, **k: socket.create_connection(('127.0.0.1',443),timeout=5)
        try:
            client.connect()
            tls.require(tls.digest(client.sock.getpeercert(binary_form=True))==leaf)
            client.request('GET','/health',headers={'Connection':'close','User-Agent':'PAUK-Health'})
            response = client.getresponse()
            tls.require(response.status==200)
            data = json.loads(response.read(16384))
            tls.require(data.get('status')=='ok' and data.get('version')=='2.1.26')
            return
        except (OSError,ValueError,http.client.HTTPException):
            if time.monotonic()>=deadline:
                raise RuntimeError('Shop HTTPS verification failed') from None
            time.sleep(.5)
        finally:
            client.close()


@contextmanager
def source_lock(health):
    with health.runtime.lock('pauk-commerce'):
        fd = route.support('seller_link_state').wait_for_backup(
            lambda: route.support('vault_pair').backup_lock('commerce'))
        try:
            yield
        finally:
            os.close(fd)


class Shop:
    def __init__(self):
        self.state = route.support('seller_link_state')
        self.renderer = route.support('seller_link_nginx')
        self.store = route.support('seller_link_shop')
        self.commerce = route.tool('commerce')
        self.io = route.controller(self.state,self.renderer)
        self.files = renew.Receipts(self.io,tls)
        self.tx = renew.transaction(self.files,self.confirm)
        self.host = urlsplit(self.files.merchant['public_origin']).hostname
        self.vault = route.support('vault_pair').Pair('commerce') if self.files.pair else None

    def bindings(self, pair, *, replacing=False):
        self.files.assert_pair(pair)
        resolve = self.store.resolve_for_renewal if replacing else self.store.resolve
        binding = resolve(self.commerce,self.renderer)
        links = self.state.Links(self.io,'commerce',binding,self.renderer)
        names = links.profile()
        tls.require((names is not None)==(self.files.links is not None))
        expected = links.baseline(binding.site,binding.mode,names)
        links.assert_files(expected)
        if self.vault:
            self.vault.check()
        return binding,links,expected

    def confirm(self, pair):
        tls.require(self.tx.pair()==pair)
        binding,links,expected = self.bindings(pair)
        probe(self.host,tls.leaf_info(pair[0])['leaf_sha256'])
        if self.files.links is not None:
            route.confirm(binding,'commerce',None,True)
        links.assert_files(expected)
        self.files.assert_pair(pair)
        tls.require(self.tx.pair()==pair)

    def covered(self, pair, *, replacing=False):
        tls.require(self.tx.pair()==pair)
        _,links,expected = self.bindings(pair,replacing=replacing)
        for name,value in zip(renew.FILES,pair):
            expected[self.files.live/name] = (value,renew.MODES[name])
        for path,raw in self.files.documents().items():
            expected[path] = None if raw is None else (raw,0o600)
        return route.support('seller_link_backup').covered(
            self.io,route.support('backup_health'),links,expected)


def run(args):
    route.sources()
    health = route.tool('backup-health')
    with ExitStack() as locks:
        for name in ('pauk-commerce-install','pauk-vault-prepare','pauk-vault-pair'):
            locks.enter_context(health.safety.lock(Path('/run/lock')/(name+'.lock')))
        with source_lock(health):
            shop = Shop()
            tx = shop.tx
            result = dict(host=shop.host, changed=False, recovery_copy=None,
                          seller_links=shop.files.links is not None, paired=shop.vault is not None,
                          independent_copy_verified=False)
            if args.action=='recover' and os.path.lexists(tx.pending):
                result.update(recovery=tx.recover(restore=tls.restore_site),changed=True)
            health.runtime.maintenance_clear()
            before = tx.pair()
            shop.files.assert_pair(before)
            result.update(tls.leaf_info(before[0]))
            waiting = tls.pending_action(result, ('pauk-commerce.service',), 7, bool(args.tls_fullchain))
            if waiting:
                return waiting
            health.anchor('commerce')
            wanted = before
            if args.tls_fullchain:
                wanted = tls.inputs(shop.io,args.tls_fullchain,args.tls_key)
                proposed = tls.validate(wanted,shop.host,args.min_days)
                result.update(proposed=proposed, needs_change=wanted!=before)
            changing = wanted!=before
            if not changing:
                shop.confirm(before)
            saved = shop.covered(before,replacing=changing)
            if args.action=='check':
                if saved:
                    return dict(result,status='ready',**saved)
                return dict(result,status='backup-required')
        if changing and not saved:
            health.run('systemctl','start',SERVICE,timeout=950)
        if changing:
            with source_lock(health):
                health.runtime.maintenance_clear()
                health.anchor('commerce')
                saved = shop.covered(before,replacing=True)
                tls.require(saved)
                tls.require(tls.inputs(shop.io,args.tls_fullchain,args.tls_key)==wanted)
                tls.validate(wanted,shop.host,args.min_days)
                tx.apply(before,wanted)
                result.update(changed=True, needs_change=False, previous_copy=saved['recovery_copy'],
                              **tls.leaf_info(wanted[0]))
                saved = None
        if not saved:
            try:
                health.run('systemctl','start',SERVICE,timeout=950)
                with source_lock(health):
                    health.runtime.maintenance_clear()
                    health.anchor('commerce')
                    shop.confirm(wanted)
                    saved = shop.covered(wanted)
            except (OSError,ValueError,RuntimeError,tarfile.TarError,
                    subprocess.SubprocessError,http.client.HTTPException):
                saved = None
            if not saved:
                return dict(result,status='backup-required')
        return dict(result,status='ready',**saved)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['check','apply','recover'])
    parser.add_argument('--tls-fullchain',type=Path)
    parser.add_argument('--tls-key',type=Path)
    parser.add_argument('--min-days',type=int,help='Minimum remaining lifetime of the replacement, at least 7 days.')
    args = parser.parse_args()
    pair = args.tls_fullchain is not None, args.tls_key is not None
    if (pair[0]!=pair[1] or (args.action=='apply' and not pair[0]) or (args.action=='recover' and pair[0])
            or (args.min_days is not None and (not pair[0] or not 7<=args.min_days<=3650))):
        parser.error('Use both files for apply or an optional candidate check. Recover uses no files.')
    args.min_days = args.min_days or 7
    if not hasattr(os,'geteuid') or os.geteuid()!=0:
        parser.error('Run with sudo on the managed commerce server.')
    os.umask(0o077)
    result = run(args)
    print(json.dumps(result,sort_keys=True))
    if result['status']!='ready':
        raise SystemExit(tls.EXIT_STATUS[result['status']])


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,AttributeError,TypeError,RuntimeError,KeyError,IndexError,
            OverflowError,RecursionError,tarfile.TarError,subprocess.SubprocessError,http.client.HTTPException):
        raise SystemExit('Shop HTTPS operation stopped. Keep all existing settings and pending records. '
                         'Check the managed site, input files, merchant, backups and vault. Use recover '
                         'only for an interrupted shop certificate replacement.') from None
