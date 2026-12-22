#!/usr/bin/env python3
"""Prepare, pair, verify or explicitly update an owned portable vault."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1];SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


health=module('vault_source_health',ROOT/'tools/backup-health.py')
bootstrap=module('vault_prepare_implementation',SUPPORT/'vault_bootstrap.py')
peers=module('vault_public_peer',SUPPORT/'vault_peer.py')
pairs=module('vault_portable_pair',SUPPORT/'vault_pair.py')
safety,runtime=health.safety,health.runtime


def export_public(worker,target):
    if target.resolve()!=target or target.is_relative_to(ROOT) or target.is_relative_to(worker.paths['root']):
        raise RuntimeError('Export the public peer bundle outside the checkout and private key directory without symlinks')
    safety.safe_parents(target.parent)
    raw,metadata=runtime.read(worker.paths['root']/'peer.json')
    if metadata['mode']!=0o600:raise RuntimeError('Unsafe prepared peer export')
    if os.path.lexists(target):
        current,meta=runtime.read(target)
        if current!=raw or meta!={'uid':0,'gid':0,'mode':0o600}:raise RuntimeError('Another existing export was preserved')
    else:
        fd,tmp=tempfile.mkstemp(dir=target.parent,prefix='.pauk-vault-export-')
        try:
            with os.fdopen(fd,'wb') as f:f.write(raw);os.fchmod(f.fileno(),0o600);f.flush();os.fsync(f.fileno())
            health.backup.rename_new(Path(tmp),target);safety.fsync_dir(target.parent)
        finally:Path(tmp).unlink(missing_ok=True)


def recovery_copy(worker,layout):
    collector=module('vault_prepare_evidence',SUPPORT/'backup_health.py')
    path=worker.paths.get('state',worker.paths.get('journal'))
    state=worker.private(path) if hasattr(worker,'private') else worker.load()
    ready=datetime.fromisoformat(state['ready_at'])
    role='panel' if layout=='native' else 'bot'
    def current():
        value=collector.local_backup(role)
        if value['state']!='verified':return None
        stamp=datetime.fromisoformat(value['created_at'].replace('Z','+00:00'))
        age=(datetime.now(timezone.utc)-stamp).total_seconds()
        return value if stamp>=ready and -30<=age<=36*3600 else None
    value=current()
    if value is None:
        name='vpn-platform-managed-backup.service' if layout=='native' else 'pauk-commerce-backup.service'
        health.run('systemctl','start',name,timeout=1850 if layout=='native' else 950)
        value=current()
        if value is None:raise RuntimeError('No verified current copy includes prepared keys; inspect the same backup job')
    return value['id']


def pair_coverage(worker,identifier):
    state=worker.check();env=worker.paths['environment']
    paths={str(worker.paths['journal']),str(worker.paths['recover']),
           str(worker.paths['prepared']/'.pauk-owner.json')}
    paths|={name for name in state['blueprint']['source_files'] if Path(name).is_relative_to(env)}
    expected={}
    for name in paths:
        raw,meta=pairs.read(worker.path(name))
        expected[name.lstrip('/')]=(pairs.digest(raw),len(raw),meta['gid'],meta['mode'])
    root=worker.path('/var/backups/vpn-platform/managed/control-plane' if worker.layout=='native' else '/var/lib/pauk-bot-backups')
    found=set()
    with tarfile.open(root/identifier/'configuration.tgz','r|gz') as archive:
        for member in archive:
            if member.name in expected:
                if (member.name in found or not member.isfile() or member.uid!=0
                        or (member.size,member.gid,member.mode)!=expected[member.name][1:]):
                    raise RuntimeError('Vault recovery file has unsafe archive metadata')
                import hashlib
                checksum=hashlib.sha256()
                with archive.extractfile(member) as source:
                    for chunk in iter(lambda:source.read(1<<20),b''):checksum.update(chunk)
                if checksum.hexdigest()!=expected[member.name][0]:raise RuntimeError('Vault recovery bytes differ from the verified copy')
                found.add(member.name)
            archive.members.clear()
    if found!=set(expected):raise RuntimeError('The current verified copy lacks the full vault recovery inputs')
    return len(found)


def upgrade(paired, worker, *, apply):
    """Preparation and pairing locks are already held. Never unpause a schedule."""
    revision=module('vault_explicit_revision',SUPPORT/'vault_revision.py').Revision(paired,ROOT)
    layout=paired.layout

    def check_origin(anchor):
        state=paired.load()
        plan=state['blueprint']
        if anchor!=plan['anchor']:
            raise RuntimeError('The source installation changed. Keep the existing vault and keys')
        # Fail before preparation checks if the bound host, container or key files changed.
        paired.verify_source(state)
        public=worker.private(worker.paths['root']/'peer.json')['payload']
        if public!=plan['own'] or public['source_anchor_sha256']!=pairs.digest(pairs.encoded(anchor)):
            raise RuntimeError('The prepared public bundle no longer matches this pair')
        host_key=safety.read_file(paired.path('/etc/ssh/ssh_host_ed25519_key.pub'),limit=4096)
        worker.check(anchor,host_key)
        health.worker(layout).check(anchor)

    fd=pairs.backup_lock(layout,paired.root)
    try:
        interrupted=os.path.lexists(revision.pending)
        if interrupted:
            # A commerce cold boot may defer container startup while fenced.
            # Prove marker ownership and all old/new bytes first. Container
            # identities can still be checked without starting anything.
            review=revision.run(apply=False)
            if not apply:
                return review
            check_origin(paired.load()['blueprint']['anchor'])
        else:
            check_origin(health.anchor(layout))
        result=revision.run(apply=apply)
        if apply:
            try:
                check_origin(health.anchor(layout))
            except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as error:
                raise RuntimeError('Vault files are committed and the maintenance marker is clear. '
                                   'Check the existing services after startup, then repeat upgrade --layout '
                                   +layout+' to verify the local archive') from error
    finally:
        os.close(fd)
    if apply:
        # The local job takes the same lock. A timeout leaves the committed
        # receipt intact. A retry reuses it and inspects the same backup job.
        try:
            identifier=recovery_copy(paired,layout)
            result.update(local_recovery_copy=identifier,recovery_archive_inputs=pair_coverage(paired,identifier))
        except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired,tarfile.TarError,EOFError) as error:
            raise RuntimeError('Vault files are committed. Inspect the existing local backup job and its archive, '
                               'then repeat upgrade --layout '+layout+'. Independent verification is still required') from error
    return result


@contextmanager
def verification_lock(worker, timeout=120):
    """Wait for the existing source reader/writer, preserving the original lock inode."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            fd = pairs.backup_lock(worker.layout, worker.root)
            break
        except BlockingIOError as error:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError('Backup source is busy. Inspect the running backup and sync jobs') from error
            time.sleep(min(0.5, remaining))
    try:
        yield
    finally:
        os.close(fd)


def sync_window(unit, requested_us, timeout=1700):
    """Join a scheduled oneshot, even if it ended during the source checks."""
    deadline = time.monotonic() + timeout
    properties = ('LoadState,ActiveState,Result,ExecMainStartTimestampMonotonic,'
                  'ExecMainExitTimestampMonotonic')
    observed = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError('Timed out observing the existing vault sync. Inspect the same job')
        raw = health.run('systemctl', 'show', unit, '-p', properties, timeout=min(20, remaining))
        status = dict(line.split('=', 1) for line in raw.decode().splitlines())
        if status['LoadState'] != 'loaded':
            raise RuntimeError('The configured vault sync service is unavailable')
        state = status['ActiveState']
        if state in ('activating', 'active', 'deactivating'):
            observed = True
            time.sleep(min(1, remaining))
            continue
        start = int(status['ExecMainStartTimestampMonotonic'])
        end = int(status['ExecMainExitTimestampMonotonic'])
        if state not in ('inactive', 'failed'):
            raise RuntimeError('Unexpected vault sync service state')
        if observed or end >= requested_us:
            if state != 'inactive' or status['Result'] != 'success' or not 0 < start <= end or end < requested_us:
                raise RuntimeError('Vault sync did not finish successfully. Inspect the same job')
            return start, end
        # The unit was idle throughout preflight. Start at most once, without
        # holding the source lock that the sender itself needs.
        observed = True
        health.run('systemctl', 'start', unit, timeout=max(1, deadline - time.monotonic()))


def verified_receipt(value, local, window, checked):
    receipt = value.get('receipt')
    # The sender publishes checked_at on each successful sync, including
    # already-present copies. A busy sender can exit zero without publishing.
    offset = time.time() - time.monotonic()
    start, end = window
    if checked is None or not start / 1e6 - 0.05 <= checked - offset <= end / 1e6 + 0.05:
        raise RuntimeError('No fresh receipt from the observed vault sync')
    if (local['state'] != 'verified' or value.get('status') != 'verified'
            or not isinstance(receipt, dict) or receipt.get('status') != 'verified'
            or value.get('id') != local['id'] or receipt.get('id') != local['id']
            or receipt.get('manifest_sha256') != local['manifest_sha256']
            or any(receipt.get(flag) is not True for flag in ('encrypted', 'signature_verified', 'source_snapshot_matched'))
            or type(receipt.get('tables')) is not int or receipt['tables'] != local['tables']):
        raise RuntimeError('No independent restore receipt matches the latest verified source copy')
    return receipt


def verify_pair(worker, requested_us):
    unit = 'pauk-' + worker.paths['own'] + '-vault-sync.service'
    window = sync_window(unit, requested_us)
    collector = module('vault_verification_evidence', SUPPORT/'backup_health.py')
    with verification_lock(worker):
        value = pairs.private(worker.path(worker.paths['runtime']/'sender/replication.json'))
        local = collector.local_backup(worker.paths['own'])
        receipt = verified_receipt(value, local, window, collector.timestamp(value.get('checked_at')))
        inputs = pair_coverage(worker, local['id'])
    return {'status':'verified','layout':worker.layout,'peer_connected':True,'services_activated':True,
            'independent_copy_verified':True,'id':local['id'],'manifest_sha256':receipt['manifest_sha256'],
            'tables':receipt['tables'],'recovery_archive_inputs':inputs}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','check','export','validate-peer','pair','check-pair','verify',
                                          'check-upgrade','upgrade'])
    parser.add_argument('--layout',required=True,choices=['native','commerce'])
    parser.add_argument('--host',help='This server public IPv4 or DNS name; no network connection is made')
    parser.add_argument('--ssh-port',type=int,default=22)
    parser.add_argument('--export',type=Path,help='Root-owned public bundle destination outside the checkout')
    parser.add_argument('--peer',type=Path,help='Root-owned public bundle copied from the other prepared server')
    parser.add_argument('--peer-sha256',help='Bundle SHA256 obtained from the other server over a trusted channel')
    parser.add_argument('--peer-host-fingerprint',help='SSH host fingerprint independently obtained from the other server')
    parser.add_argument('--allow-peer-from',help='Actual inbound source IPv4 CIDR of the peer, prefix24 or narrower')
    parser.add_argument('--refresh-unfinished-recovery',action='store_true',help='Explicitly refresh only an unpublished recovery program in prepared state')
    args=parser.parse_args()
    if os.geteuid()!=0:raise RuntimeError('Run with sudo')
    upgrading=args.action in {'check-upgrade','upgrade'}
    if upgrading and (args.export or args.host or args.ssh_port!=22):
        parser.error('Vault upgrades preserve the host, peer and export settings')
    if args.action=='prepare' and not args.host:parser.error('prepare requires --host')
    if args.action=='export' and not args.export:parser.error('export requires --export')
    if args.action in {'validate-peer','pair'} and not all([args.peer,args.peer_sha256,args.peer_host_fingerprint]):
        parser.error('This action requires --peer, --peer-sha256 and --peer-host-fingerprint')
    if args.action not in {'validate-peer','pair'} and any([args.peer,args.peer_sha256,args.peer_host_fingerprint]):
        parser.error('Peer inputs apply only to validate-peer or pair')
    if args.action=='pair' and not args.allow_peer_from:parser.error('pair requires --allow-peer-from')
    if args.action!='pair' and args.allow_peer_from:parser.error('--allow-peer-from applies only to pair')
    if args.action!='pair' and args.refresh_unfinished_recovery:parser.error('--refresh-unfinished-recovery applies only to pair')
    if args.action in {'validate-peer','pair','check-pair','verify'} and args.export:parser.error('This action does not write an export')
    os.umask(0o077)
    requested_us = time.monotonic_ns() // 1000
    with safety.lock(Path('/run/lock/pauk-vault-prepare.lock')),safety.lock(Path('/run/lock/pauk-vault-pair.lock')):
        paired=pairs.Pair(args.layout)
        if upgrading:
            worker=bootstrap.Prepare(safety,runtime,health.backup.rename_new,args.layout)
            print(json.dumps(upgrade(paired,worker,apply=args.action=='upgrade')))
            return
        if any(os.path.lexists(p) for p in ['/etc/pauk-panel-vault','/etc/pauk-bot-vault']):
            if not paired.path(paired.paths['journal']).exists():
                raise RuntimeError('Existing vaults need their explicit migration; existing credentials were preserved')
            paired.known(paired.load(),missing=True)
        host_key=safety.read_file(Path('/etc/ssh/ssh_host_ed25519_key.pub'),limit=4096)
        worker=bootstrap.Prepare(safety,runtime,health.backup.rename_new,args.layout)
        lock=Path('/run/lock/vpn-platform-backup.lock') if args.layout=='native' else Path('/var/lib/pauk-bot-backups/.lock')
        with verification_lock(paired) if args.action in {'verify', 'check-pair'} else safety.lock(lock):
            if args.layout=='native':safety.no_pending()
            elif os.path.lexists(runtime.PENDING):raise RuntimeError('An unfinished commerce operation was preserved')
            source=health.anchor(args.layout);health.worker(args.layout).check(source)
            if args.action=='prepare':result=worker.prepare(source,args.host,args.ssh_port,host_key)
            else:result=worker.check(source,host_key)
            if args.action in {'validate-peer','pair'}:
                own=worker.private(worker.paths['root']/'peer.json')['payload']
                # Bound the read before handing data to the closed validator.
                raw=safety.read_file(args.peer.absolute(),limit=peers.LIMIT)
                trusted=peers.Peer(bootstrap).validate(raw,own,args.peer_sha256,args.peer_host_fingerprint)
                peer=trusted['payload']
                if args.action=='pair':
                    if args.layout=='native':
                        implementation=module('vault_native_pair_variant',SUPPORT/'native_backup_install.py')
                        if implementation.Install(safety,SUPPORT).load()['variant']!='public':
                            raise RuntimeError('Existing companion vaults require their explicit update; they were preserved')
                    trusted['allow_from']=args.allow_peer_from
                    result=paired.install(paired.blueprint(own,trusted,source,ROOT),refresh_unfinished=args.refresh_unfinished_recovery)
                else:
                    result={'status':'peer_validated','layout':args.layout,'peer_host':peer['host'],
                            'peer_ssh_port':peer['ssh_port'],'peer_host_fingerprint':peer['host_key']['fingerprint'],
                            'peer_bundle_sha256':trusted['bundle_sha256'],'signature_verified':True,
                            'services_activated':False,'independent_copy_verified':False}
            if args.action in {'check-pair','verify'}:
                paired.check()
                result={'status':'configured','layout':args.layout,'peer_connected':False,
                        'services_activated':True,'independent_copy_verified':False}
            if args.export:export_public(worker,args.export.absolute())
        if args.action=='prepare':result['local_recovery_copy']=recovery_copy(worker,args.layout)
        if args.action=='pair':
            identifier=recovery_copy(paired,args.layout)
            result.update({'local_recovery_copy':identifier,'recovery_archive_inputs':pair_coverage(paired,identifier)})
            health.run('systemctl','start',health.worker(args.layout).paths['unit'].name,timeout=55)
        if args.action=='verify':result=verify_pair(paired, requested_us)
        result.setdefault('peer_connected',False)
        print(json.dumps(result))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.TimeoutExpired) as error:raise SystemExit(str(error)) from None
