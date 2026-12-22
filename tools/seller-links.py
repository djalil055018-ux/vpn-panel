#!/usr/bin/env python3
"""Check, enable, disable or recover paired seller subscription URLs."""
import argparse
import base64
from contextlib import ExitStack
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

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT/'distribution/0.12.113'
SUPPORT = DIST/'support'
PIN = '2fa1e5b949f5e1f884c8c5bf8f58d22a8b5a5cbd34818562a1479dd8eeeaaa9e'
sys.dont_write_bytecode = True


def sources():
    raw = (DIST/'seller-links-source.json').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PIN:
        raise ValueError('Seller link manifest changed')
    for name,digest in json.loads(raw)['files'].items():
        p=ROOT/name
        if p.resolve()!=p or not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest()!=digest:
            raise ValueError('Incomplete seller link distribution')


def load(path):
    spec=importlib.util.spec_from_file_location('link_'+path.stem,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def support(name):
    return load(SUPPORT/(name+'.py'))


def tool(name):
    return load(ROOT/'tools'/(name+'.py'))


def route(origin, host, expected, *, timeout=18):
    """Only the fixed empty path is checked. No customer subscription is used."""
    name=urlsplit(origin).hostname
    trust=ssl.create_default_context()
    deadline=time.monotonic()+timeout
    while True:
        c=http.client.HTTPSConnection(name,443,timeout=4,context=trust)
        c._create_connection=lambda *a,**k:socket.create_connection(('127.0.0.1',443),timeout=4)
        try:
            c.request('GET','/s/',headers={'Host':host,'Connection':'close','User-Agent':'PAUK-Health'})
            r=c.getresponse()
            marker=r.getheader('X-Pauk-Seller-Route')
            if expected is None:
                if marker is None and r.status<500:
                    return
            elif r.status==204 and marker==expected and not r.read(1):
                return
        except (OSError,http.client.HTTPException):
            pass
        finally:
            c.close()
        if time.monotonic()>=deadline:
            raise RuntimeError('HTTPS route did not confirm the requested origin.')
        time.sleep(.4)


def confirm(binding,role,names,enabled):
    if role=='commerce':
        route(binding.commerce_origin,urlsplit(binding.commerce_origin).hostname,
              'shop' if enabled else None)
        return
    if not enabled:
        route(binding.panel_origin,binding.panel_host,None)
        return
    route(binding.panel_origin,binding.subscription_host,'current')
    for old in sorted(({binding.panel_host}|set(names or []))-{binding.subscription_host}):
        route(binding.panel_origin,old,'legacy')


def native_site(io, renderer, state, recovering):
    receipt=io.receipt()
    if receipt and receipt['phase']!='ready':
        raise ValueError('Finish subscription history setup first.')
    binding=support('observer_binding').resolve(
        tenant=receipt['tenant'] if receipt else None,
        expected_sha256=receipt['binding_sha256'] if receipt else None)
    if not recovering:
        io.host.verify_panel(binding)
    site,mode=io.check_site()
    if state.insertion('native') in site:
        site=state.strip_overlay('native',site)
    if not recovering:
        receiver, _ = io.receiver(receipt)
    if receipt is None:
        if any(os.path.lexists('/'+name) for name in support('observer_setup').LEGACY):
            raise ValueError('The previous deployment has a custom site.')
        io.nginx._require_original(site.decode(),binding.panel_host)
    else:
        raw=base64.b64decode(receipt['site_before'],validate=True)
        generated=io.nginx.render(raw,binding.panel_origin,current_host=binding.subscription_host)
        if (site!=generated or mode!=receipt['site_mode']
                or receipt['site_sha256']!=state.digest(site)):
            raise ValueError('An edited observer site was preserved.')
        if not recovering:
            proof=support('observer_prerequisites').check(
                receiver_sha256=receiver)
            io.prepare(binding,proof,receipt)
            io.host.verify(binding,require_active=False)
    return binding,site,mode


def controller(state, renderer):
    engine=support('observer_setup')
    layout=support('observer_layout')
    rec=support('observer_recovery')
    safety=tool('0113-update')
    host=support('observer_host').Panel(layout,rec,support('native_postgres_backup'),safety)
    history=support('observer_legacy_import').History(None,rec,support('observer_legacy_stage'),
                                                       load(DIST/'observer/account_map.py'))
    return engine.Setup(source=DIST/'observer',layout=layout,nginx=support('observer_nginx'),
                        host=host,recovery=rec,rename_new=support('commerce_backup_setup').rename_new,
                        history=history,seller=(state,renderer))


def run(args):
    sources()
    state=support('seller_link_state')
    renderer=support('seller_link_nginx')
    coverage=support('seller_link_backup')
    collector=support('backup_health')
    health=tool('backup-health')
    vault=support('vault_pair')
    role=args.layout
    io=controller(state,renderer)
    native=role=='native'
    lock='pauk-0113-upgrade.lock' if native else 'pauk-commerce-install.lock'
    with health.safety.lock(Path('/run/lock')/lock):
        recovering=args.action=='recover' and os.path.lexists(state.FENCES[role])
        with ExitStack() as locks:
            if not native:
                locks.enter_context(health.runtime.lock('pauk-commerce'))
            locks.callback(os.close,state.wait_for_backup(lambda: vault.backup_lock(role)))
            if not recovering:
                if os.path.lexists(state.FENCES[role]):
                    raise ValueError('Resolve the pending operation first.')
                health.anchor(role)
            if native:
                binding,site,mode=native_site(io,renderer,state,recovering)
            else:
                shop=support('seller_link_shop')
                binding=(shop.resolve_recovery if recovering else shop.resolve)(tool('commerce'),renderer)
                site,mode=binding.site,binding.mode
            links=state.Links(io,role,binding,renderer)
            if recovering:
                previous=state.decode(links.actual(links.pending)[0]).get('before')
            else:
                previous=links.profile()
            requested=previous if args.previous_host is None else args.previous_host
            if args.clear_previous:
                requested=[]
            def verify(active):
                # When rolling back, confirm the exact origin set being restored.
                selected=requested
                if active and previous is not None and links.actual(links.private)==links.parts(previous)[links.private]:
                    selected=previous
                confirm(binding,role,selected,active)
            result=links.operate(args.action,site,mode,requested if native and args.action=='enable' else None,
                                 io.host.reload,verify)
            result.update(layout=role,status='ready')
            names=links.profile()
            expected=links.baseline(site,mode,names)
            links.assert_files(expected)
            if native:
                result['previous_hosts']=names or []
            if result.get('recovered'):
                # An interrupted boot may still need the regular shop runtime
                # started after its own maintenance fence has been removed.
                return dict(result,status='recovered',recovery_copy=None)
            saved=coverage.covered(io,collector,links,expected) if not result['changed'] else None
        if not saved and args.action in ('enable','disable'):
            # Both source locks must be released before starting the managed
            # job. Keep the installer lock and verify archived bytes afterward.
            service='vpn-platform-managed-backup.service' if native else 'pauk-commerce-backup.service'
            try:
                health.run('systemctl','start',service,timeout=1850 if native else 950)
                with ExitStack() as locks:
                    locks.callback(os.close,state.wait_for_backup(lambda: vault.backup_lock(role)))
                    saved=coverage.covered(io,collector,links,expected)
            except (OSError,ValueError,RuntimeError,tarfile.TarError,subprocess.SubprocessError):
                saved=None
        if not saved:
            return dict(result,status='backup-required',recovery_copy=None)
        return dict(result,**saved)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['check','enable','disable','recover'])
    parser.add_argument('--layout',required=True,choices=['native','commerce'])
    group=parser.add_mutually_exclusive_group()
    group.add_argument('--previous-host',action='append',help='Previous subscription hostname, repeat for each.')
    group.add_argument('--clear-previous',action='store_true',help='Remove the configured previous hostname list.')
    args=parser.parse_args()
    if (args.previous_host is not None or args.clear_previous) and (
            args.layout!='native' or args.action!='enable'):
        parser.error('Previous origins can only be selected when enabling the native route.')
    if not hasattr(os,'geteuid') or os.geteuid()!=0:
        parser.error('Run with sudo on the appropriate managed server.')
    os.umask(0o077)
    result=run(args)
    print(json.dumps(result,sort_keys=True))
    if result['status']=='backup-required':
        raise SystemExit(2)


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,TypeError,AttributeError,KeyError,IndexError,RuntimeError,tarfile.TarError,
            subprocess.SubprocessError,OverflowError,RecursionError,http.client.HTTPException):
        raise SystemExit('Seller link operation stopped. Check the managed HTTPS sites, paired origins, '
                         'runtime and backup readiness. Enable the shop first. Preserve existing settings '
                         'and use recover only for a pending seller link transition.') from None
