#!/usr/bin/env python3
"""Install subscription history or prepare a verified offline transfer."""
import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / 'distribution/0.12.113'
SUPPORT = DIST / 'support'
SOURCE_SHA256 = 'ce18f5f1de87176ae0543082dea10346fe996c9c5d06a2e7859e64daa1ac1ce2'
ARCHIVES = Path('/var/backups/vpn-platform/managed/control-plane')
FORWARD = ('check-legacy', 'stage-legacy')
ROLLBACK = ('check-rollback', 'stage-rollback', 'verify-rollback')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    raw = (DIST/'observer-source.json').read_bytes()
    if digest(raw) != SOURCE_SHA256:
        raise RuntimeError('Observer manifest differs from this installer')
    files = json.loads(raw)['files']
    for name, fingerprint in files.items():
        path = ROOT/name
        if path.resolve() != path or not path.is_file() or digest(path.read_bytes()) != fingerprint:
            raise RuntimeError('Incomplete observer source distribution')
    return files


def load(path):
    spec = importlib.util.spec_from_file_location('setup_' + path.stem, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def support(name):
    return load(SUPPORT/(name+'.py'))


def _archive_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            info.st_mode, info.st_nlink)


class _CheckedReader:
    """Hash compressed bytes as tarfile reads, including any unread suffix."""
    def __init__(self, stream):
        self.stream = stream
        self.sha = hashlib.sha256()
        self.size = 0

    def read(self, size):
        block = self.stream.read(size)
        self.sha.update(block)
        self.size += len(block)
        return block


@contextmanager
def _configuration(worker, root, payload, manifest):
    path = root/'configuration.tgz'
    saved = payload['files']['configuration.tgz']
    expected = saved['size_bytes']
    checksum = saved['sha256']
    if (type(expected) is not int or not 0 < expected <= 64 << 30
            or not isinstance(checksum, str) or not re.fullmatch('[a-f0-9]{64}', checksum)):
        raise RuntimeError('Invalid recovery archive record')
    with worker.rec.regular(path, 64 << 30) as source:
        before = os.fstat(source.fileno())
        if before.st_size != expected:
            raise RuntimeError('Recovery archive size differs')
        reader = _CheckedReader(source)
        with tarfile.open(fileobj=reader, mode='r|gz') as archive:
            yield archive
        # The tar stream can end before gzip padding or trailing data. Never
        # accept an archive until every byte on the same descriptor was read.
        while reader.size < expected and reader.read(min(1 << 20, expected - reader.size)):
            pass
        if (reader.size != expected or reader.sha.hexdigest() != checksum
                or _archive_identity(os.fstat(source.fileno())) != _archive_identity(before)
                or not os.path.samestat(path.lstat(), before)
                or worker.rec.read(root/'manifest.json', 2 << 20) != manifest):
            raise RuntimeError('Recovery archive or manifest differs')


def covered(health, worker, doc):
    report = health.local_backup('panel')
    if report['state'] != 'verified':
        return None
    if datetime.fromisoformat(report['created_at'].replace('Z','+00:00')) < datetime.fromisoformat(doc['ready_at']):
        return None
    root = ARCHIVES/report['id']
    raw = worker.rec.read(root/'manifest.json', 2 << 20)
    if digest(raw) != report['manifest_sha256']:
        raise RuntimeError('The recovery manifest changed')
    payload = json.loads(raw)
    item = payload.get('components', {}).get('subscription_activity', {})
    if (item.get('version') != doc['version'] or item.get('tenant_id') != doc['tenant']
            or item.get('configuration_sha256') != doc['files'][str(worker.layout.CONFIG)][0]):
        return None
    # Compare the committed receipt, private relay and complete proxy file
    # against the verified native archive. Do not extract untrusted paths.
    required = {str(p).lstrip('/'):worker.metadata(p)
                for p in (worker.state, worker.nginx.RELAY, worker.site, worker.layout.ENV)}
    extra = {Path('/etc/vpn-platform')/leaf for leaf in ('seller-links.json','seller-links.conf')}
    for path in extra:
        if os.path.lexists(path):
            required[str(path).lstrip('/')] = worker.metadata(path, mode=0o600)
    renewal = 'etc/vpn-platform/observer-v2-receiver.json'
    receiver = worker.receiver(doc)
    seen_renewal = stale_renewal = False
    seen = set()
    with _configuration(worker, root, payload, raw) as archive:
        for member in archive:
            if member.name == renewal:
                if (seen_renewal or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        or member.uid or member.gid or member.mode != 0o600 or not 0 < member.size <= 1024):
                    raise RuntimeError('Invalid receiver confirmation in the backup')
                seen_renewal = True
                # A verified copy may predate an explicit renewal. A retry
                # after the receipt was saved must still make a fresh copy.
                with archive.extractfile(member) as stream:
                    stale_renewal = stream.read(1025) != receiver[1]
                continue
            if member.name in ('etc/vpn-platform/seller-links.json','etc/vpn-platform/seller-links.conf') and member.name not in required:
                return None
            if member.name not in required:
                continue
            data, mode = required[member.name]
            if (member.name in seen or not member.isfile() or member.uid or member.gid
                    or member.mode != mode or member.size != len(data)
                    or archive.extractfile(member).read(len(data)+1) != data):
                raise RuntimeError('Recovery copy of observer inputs differs')
            seen.add(member.name)
    if worker.receiver(doc) != receiver:
        raise RuntimeError('Receiver confirmation changed during backup verification')
    if seen != set(required) or stale_renewal or seen_renewal != (receiver[1] is not None):
        return None
    return {'recovery_copy': report['id'], 'local_tables': report['tables']}


def finish(worker, doc, *, allow_new):
    health = support('backup_health')
    saved = covered(health, worker, doc)
    if saved is not None or not allow_new:
        return saved
    # Join an active unit instead of creating a second invocation. Start only
    # after releasing the native backup lock. Keep administrator timer choices.
    unit = 'vpn-platform-managed-backup.service'
    worker.host.safety.run('systemctl', 'start', unit, timeout=1850)
    saved = covered(health, worker, doc)
    if not saved:
        raise RuntimeError('No verified archive of this observer. Check the managed backup service.')
    return saved


def operation(args):
    files = sources()
    if args.action in FORWARD:
        safety = load(ROOT/'tools/0113-update.py')
        with safety.lock(Path('/run/lock/pauk-observer-staging.lock')):
            return support('observer_legacy_stage').stage(
                support('observer_recovery'), support('observer_legacy_inputs'), DIST, files,
                support('commerce_backup_setup').rename_new, args.tenant,
                publish=args.action == 'stage-legacy')
    guard = support('observer_prerequisites')
    safety = load(ROOT/'tools/0113-update.py')
    engine = support('observer_setup')
    layout = support('observer_layout')
    rec = support('observer_recovery')
    host = support('observer_host')
    try:
        if args.action == 'receiver-proof':
            return {'receiver_sha256':guard.receiver_proof(), 'remote_verified':False}
        panel = host.Panel(layout, rec, support('native_postgres_backup'), safety)
        history = support('observer_legacy_import').History(args.legacy_history, rec,
                  support('observer_legacy_stage'), load(DIST/'observer/account_map.py'))
        links = support('seller_link_state')
        worker = engine.Setup(source=DIST/'observer', layout=layout, nginx=support('observer_nginx'), history=history,
                              seller=(links,support('seller_link_nginx')),
                              host=panel, recovery=rec, rename_new=support('commerce_backup_setup').rename_new)
        with safety.lock(Path('/run/lock/pauk-0113-upgrade.lock')):
            with ExitStack() as locks:
                links.wait_for_backup(lambda: locks.enter_context(
                    safety.lock(Path('/run/lock/vpn-platform-backup.lock'))))
                if args.action in ROLLBACK:
                    with safety.lock(Path('/run/lock/pauk-observer-staging.lock')):
                        return support('observer_reverse_stage').stage(
                            worker, support('observer_reverse_inputs'), DIST, files, args.tenant,
                            args.legacy_history, publish=args.action == 'stage-rollback',
                            verify_pin=args.rollback_history)
                receipt = worker.receipt()
                marked = worker.check_marker(receipt)
                existing, prior = worker.receiver(receipt)
                proof = guard.check(receiver_sha256=args.receiver_sha256 or existing)
                binding = support('observer_binding').resolve(
                    tenant=receipt['tenant'] if receipt else None,
                    expected_sha256=receipt['binding_sha256'] if receipt else None)
                if args.action == 'restore-log-access':
                    if not receipt or receipt['phase'] != 'ready' or worker.check_marker(receipt):
                        raise RuntimeError('Restore the original observer installation first')
                    worker.prepare(binding, proof, receipt)
                    if any(host.properties(name)['ActiveState'] != 'inactive'
                           for name in (*panel.units, 'nginx.service')):
                        raise RuntimeError('Keep Nginx and the observer stopped during restoration')
                    info = (layout.STATE/'activity.sqlite3').lstat()
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != panel.account().pw_uid:
                        raise RuntimeError('Restore the verified database before enabling rotation')
                    panel.enable_log_reopen()
                    return {'status':'restored-log-access'}
                panel.verify_panel(binding)
                renewal = bool(receipt and receipt['phase'] == 'ready' and args.receiver_sha256)
                if marked and renewal and args.receiver_sha256 != existing:
                    raise RuntimeError('Finish the existing installation before renewing its receiver')
                result = worker.apply(binding, proof, install=args.action == 'install')
                completed = worker.receipt()
                if renewal and result['status'] == 'ready' and not marked:
                    if args.action == 'install':
                        if worker.renew_receiver(receipt, proof, prior):
                            result.update(changed=True, receiver_updated=True)
                    elif existing != args.receiver_sha256:
                        # Checking the replacement pin alone does not publish
                        # it, nor does the old archive cover that future pin.
                        result.update(receiver_update_required=True, recovery_copy=None)
                        return result
            if result['status'] == 'ready':
                saved = finish(worker, completed, allow_new=args.action == 'install')
                result.update(saved or {'recovery_copy':None})
        return result
    except guard.PrerequisiteError as error:
        raise SystemExit(str(error)) from None
    except (engine.Incompatible, host.HostError) as error:
        raise SystemExit(str(error)) from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check','install','receiver-proof','restore-log-access',
                                           *FORWARD, *ROLLBACK))
    parser.add_argument('--tenant', help='Confirmed shop UUID for detached history rehearsal or staging')
    parser.add_argument('--legacy-history', help='Exact legacy_history value from the verified source staging receipt')
    parser.add_argument('--rollback-history', help='Exact rollback_history from stage-rollback, for verify-rollback')
    parser.add_argument('--receiver-sha256', help='Public proof from the paired commerce receiver')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run with sudo')
    transfer = args.action in FORWARD + ROLLBACK
    if ((args.action == 'verify-rollback') != (args.rollback_history is not None)
            or (args.rollback_history is not None and
                not re.fullmatch(r'[0-9a-f]{64}\.[0-9a-f]{64}', args.rollback_history))):
        parser.error('Only verify-rollback takes the complete --rollback-history pin')
    if args.action in ROLLBACK and args.legacy_history is None:
        parser.error('Rollback requires the original --legacy-history pin')
    if args.legacy_history is not None and (args.action not in ('check', 'install', *ROLLBACK)
            or not re.fullmatch(r'[0-9a-f]{64}\.[0-9a-f]{64}', args.legacy_history)):
        parser.error('Use the original stage-legacy result for installation or rollback')
    if transfer != (args.tenant is not None) or (transfer and args.receiver_sha256 is not None):
        parser.error('Detached transfers require --tenant and do not accept receiver proof')
    if args.receiver_sha256 is not None and (args.action == 'receiver-proof'
            or not re.fullmatch('[a-f0-9]{64}', args.receiver_sha256)):
        parser.error('Expected a SHA256 returned by receiver-proof')
    os.umask(0o077)
    if transfer:
        try:
            result = operation(args)
        except (OSError, KeyError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError,
                OverflowError, AttributeError, RecursionError):
            raise SystemExit('History preparation stopped. Verify shop UUID, original package, installation receipt, '
                             'permissions, available space and source stability. Staging requires offline writers. '
                             'The active history was not replaced.') from None
    else:
        result = operation(args)
    print(json.dumps(result, sort_keys=True))
    if result.get('status') == 'incomplete':
        raise SystemExit(2)


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError, RuntimeError, tarfile.TarError,
            subprocess.SubprocessError, OverflowError, AttributeError, RecursionError):
        raise SystemExit('Check the matching release, active native shop, installation receipt and local services. '
                         'Preserve pending files. To resume, run install again.') from None
