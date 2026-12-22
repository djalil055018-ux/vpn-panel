"""Resumable installation of the native subscription observer.

The application and customer database are never restored by this operation.
A failed proxy switch returns only the previous owned site. Resume retains
the original creation nonce, collected events and installer receipt.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile

PURPOSE = 'pauk-observer-setup-v2'
STATE = Path('/etc/vpn-platform/observer-v2-install.json')
RECEIVER = Path('/etc/vpn-platform/observer-v2-receiver.json')
RECEIVER_PURPOSE = 'pauk-observer-receiver-v1'
SITE = Path('/etc/nginx/sites-available/pauk-platform')
LINK = Path('/etc/nginx/sites-enabled/pauk-platform')
PENDING = Path('/var/lib/vpn-platform/web-write-boundary/pending.json')
PHASES = ('prepared', 'files', 'identities', 'history', 'services', 'proxy', 'ready')
LEGACY = ('etc/systemd/system/pauk-subscription-activity.service',
          'etc/systemd/system/pauk-subscription-account-map.service',
          'etc/systemd/system/pauk-subscription-account-map.timer',
          'opt/pauk-subscription-adoption-20261122/observer',
          'var/lib/pauk-subscription-activity', 'etc/sysusers.d/pauk-subscription-activity.conf')


class Incompatible(RuntimeError):
    """Fixed operator messages only. Never include a path supplied by a caller."""


def require(ok, message):
    if not ok:
        raise Incompatible(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'Duplicate installation record key')
        out[key] = value
    return out


def exists(path):
    return os.path.lexists(path)


class Setup:
    def __init__(self, *, source, layout, nginx, recovery, host, rename_new,
                 root=Path('/'), checkpoint=lambda stage: None, history=None, seller=None):
        self.source, self.layout, self.nginx = source, layout, nginx
        self.rec, self.host, self.rename_new = recovery, host, rename_new
        self.root, self.checkpoint = root, checkpoint
        self.history = history
        self.seller = seller
        self.state = self.path(STATE)
        self.pending = self.path(PENDING)
        self.site = self.path(SITE)

    def path(self, absolute):
        return self.root / absolute.relative_to('/')

    def metadata(self, p, *, mode=None):
        self.rec.parents(p.parent)
        with self.rec.regular(p, 8 << 20) as stream:
            s = os.fstat(stream.fileno())
            actual = stat.S_IMODE(s.st_mode)
            require(s.st_gid == 0 and (mode is None or actual == mode),
                    'Wrong file ownership or permissions')
            data = stream.read((8 << 20) + 1)
            require(s.st_size == len(data), 'File changed during verification')
        return data, actual

    def ensure_directory(self, path, mode, *, create=False):
        self.rec.parents(path.parent)
        if create and not exists(path):
            path.mkdir(mode=mode)
            os.chmod(path, mode)
            self.rec.sync(path.parent)
        self.rec.parents(path)
        s = path.lstat()
        require(s.st_gid == 0 and stat.S_IMODE(s.st_mode) == mode,
                'Unexpected installation directory permissions')

    def publish(self, target, raw, mode, *, previous=None):
        self.rec.parents(target.parent)
        fd, scratch = tempfile.mkstemp(prefix='.pauk-activity-', dir=target.parent)
        try:
            with os.fdopen(fd, 'wb') as out:
                out.write(raw)
                out.flush()
                os.fchmod(fd, mode)
                os.fsync(fd)
            if previous is None:
                self.rename_new(Path(scratch), target)
            else:
                require(self.metadata(target, mode=mode)[0] == previous,
                        'A concurrent file change was preserved')
                os.replace(scratch, target)
            self.rec.sync(target.parent)
        finally:
            Path(scratch).unlink(missing_ok=True)

    def receipt(self):
        if not exists(self.state):
            return None
        raw = self.metadata(self.state, mode=0o600)[0]
        doc = json.loads(raw, object_pairs_hook=unique)
        require(isinstance(doc, dict) and doc.get('purpose') == PURPOSE and
                doc.get('phase') in PHASES and re.fullmatch('[a-f0-9]{48}', doc.get('nonce', '')) and
                raw == encode(doc), 'Unrecognized observer receipt was preserved')
        return doc

    @staticmethod
    def _proof(proof, *, allow_local):
        fields = {'native_sha256', 'health_sha256', 'vault_sha256', 'receiver_sha256'}
        require(isinstance(proof, dict) and set(proof) == fields, 'Unrecognized backup proof')
        if allow_local and proof['vault_sha256'] is None and proof['receiver_sha256'] is None:
            fields -= {'vault_sha256', 'receiver_sha256'}
        require(all(isinstance(proof[k], str) and re.fullmatch('[a-f0-9]{64}', proof[k]) for k in fields),
                'Incomplete backup or receiver proof')

    @staticmethod
    def _receiver_bytes(doc, proof):
        # The immutable receipt also anchors native/health, binding, nonce
        # and any original import. Rollback packages pin its complete digest.
        return encode({'schema': 1, 'purpose': RECEIVER_PURPOSE, 'installation_sha256': sha(encode(doc)),
                       'vault_sha256': proof['vault_sha256'], 'receiver_sha256': proof['receiver_sha256']})

    def _receiver_state(self, doc):
        path = self.path(RECEIVER)
        saved = self.receipt()
        if doc is None:
            require(saved is None and not exists(path), 'Receiver proof without its installation')
            return None, None
        require(isinstance(doc, dict) and encode(doc) == encode(saved)
                and type(doc.get('schema')) is int and doc['schema'] == 1
                and doc.get('version') == self.rec.VERSION, 'Observer installation changed')
        original = doc.get('backups')
        self._proof(original, allow_local=True)
        if not exists(path):
            return original, None
        require(doc['phase'] == 'ready' and not self.check_marker(doc),
                'Receiver proof requires a completed installation')
        raw = self.metadata(path, mode=0o600)[0]
        require(len(raw) <= 1024, 'Oversized receiver proof')
        record = json.loads(raw, object_pairs_hook=unique)
        require(isinstance(record, dict), 'Unrecognized receiver proof')
        proof = dict(original, vault_sha256=record.get('vault_sha256'),
                     receiver_sha256=record.get('receiver_sha256'))
        self._proof(proof, allow_local=False)
        require(raw == self._receiver_bytes(doc, proof), 'Receiver proof belongs to a different installation')
        return proof, raw

    def receiver(self, doc):
        """Read the operator pin for the prerequisite check and retain its exact prior bytes."""
        proof, raw = self._receiver_state(doc)
        return (proof['receiver_sha256'] if proof is not None else None), raw

    def renew_receiver(self, doc, proof, previous_raw):
        """Persist only an explicitly verified pair under the installer and backup locks.

        The caller has checked the operator-provided receiver against the live
        vault and verified the ready observer. Never edit its original receipt.
        """
        require(isinstance(doc, dict) and doc.get('phase') == 'ready', 'Finish observer installation first')
        self._proof(proof, allow_local=False)
        current, raw = self._receiver_state(doc)
        require((previous_raw is None or isinstance(previous_raw, bytes)) and raw == previous_raw,
                'Receiver proof changed during verification')
        require(all(proof[k] == current[k] for k in ('native_sha256', 'health_sha256')),
                'Native backup origin changed')
        require(not self.check_marker(doc), 'Finish the pending installation before renewing its receiver')
        if proof == current:
            return False
        updated = self._receiver_bytes(doc, proof)
        self.publish(self.path(RECEIVER), updated, 0o600, previous=raw)
        require(self.receiver(doc) == (proof['receiver_sha256'], updated),
                'Receiver proof changed after publication')
        return True

    def save(self, doc, phase, *, initial=False):
        before = None if initial else encode(doc)
        updated = dict(doc, phase=phase)
        if phase == 'ready':
            updated['ready_at'] = datetime.now(timezone.utc).isoformat()
        self.publish(self.state, encode(updated), 0o600, previous=before)
        doc.update(updated)
        self.checkpoint('receipt-' + phase)

    def marker(self, doc):
        return encode({'operation': PURPOSE, 'revision':doc['nonce']})

    def check_marker(self, doc):
        if exists(self.pending):
            require(doc and self.metadata(self.pending, mode=0o600)[0] == self.marker(doc),
                    'Another installation is unfinished. Its files were preserved.')
            return True
        require(not doc or doc['phase'] in ('prepared', 'ready'),
                'Unfinished installation has lost its own marker')
        return False

    def check_site(self):
        link = self.path(LINK)
        self.rec.parents(link.parent)
        require(link.is_symlink() and link.lstat().st_uid == 0 and
                os.path.normpath(LINK.parent / os.readlink(link)) == str(SITE),
                'Unexpected panel activation link')
        site, mode = self.metadata(self.site)
        require(mode in (0o600, 0o640, 0o644) and len(site) <= (1 << 20),
                'Unsupported panel site file')
        return site, mode

    def assert_files(self, files, *, complete):
        for p, expected in files.items():
            dest = self.path(p)
            if not complete and not exists(dest):
                continue
            require(self.metadata(dest) == expected, 'Changed observer file preserved')

    def prepare(self, binding, proof, doc):
        layout = self.layout
        if any(exists(self.root / p) for p in LEGACY):
            raise Incompatible('Existing observer history needs a separate migration')
        has_pending = self.check_marker(doc)
        current, mode = self.check_site()
        # Pin the original managed site independently of the optional shop
        # include. Both pieces must match their own installation records.
        has_links = any(exists(self.path(Path('/etc/vpn-platform') / leaf))
                        for leaf in ('seller-links.json', 'seller-links.conf'))
        if has_links:
            require(self.seller is not None, 'Use the seller-link-aware installer')
            links, renderer = self.seller
            require(links.observer_overlay(self,binding,renderer), 'Incomplete seller link setup')
            clean = links.strip_overlay('native', current)
        else:
            clean = current
        if doc is None:
            nonce = secrets.token_hex(24)
            original = clean
        else:
            nonce = doc['nonce']
            original = base64.b64decode(doc['site_before'], validate=True)
        changed = self.nginx.render(original, binding.panel_origin, current_host=binding.subscription_host)
        require(changed != original, 'No observation route was produced')
        records = layout.files(self.source, binding.tenant, binding.key, nonce)
        records[self.nginx.RELAY] = (self.nginx.relay(binding.key), 0o600)
        expected = {'schema': 1, 'purpose': PURPOSE, 'version': self.rec.VERSION,
                    'tenant': binding.tenant, 'binding_sha256': binding.sha256,
                    'nonce': nonce, 'site_before': base64.b64encode(original).decode(),
                    'site_sha256': sha(changed), 'site_mode': mode,
                    'backups': proof, 'files': {str(p): [sha(v), m] for p,(v,m) in records.items()}}
        if has_links:
            original = links.overlay('native', original)
            changed = links.overlay('native', changed)
        if self.history is not None:
            plan = self.history.plan(binding.tenant, doc)
            if plan is not None:
                expected['legacy_history'] = plan
                self.host.history_started_at = plan['started_at']
        elif doc is not None:
            require('legacy_history' not in doc and doc['phase'] != 'history',
                    'Resume with the history-aware installer')
        if doc is None:
            paths = [*records, layout.STATE, layout.MAP, layout.LOGS, layout.CODE, layout.ENV.parent]
            require(not any(exists(self.path(p)) for p in paths),
                    'Observer files exist without an installation receipt')
            self.host.preflight()
            return dict(expected, phase='prepared'), records, original, changed, False
        # Vault enrolment after a completed local installation is allowed, but
        # an interrupted installation must resume against its exact sources.
        if doc['phase'] == 'ready':
            require(datetime.fromisoformat(doc['ready_at']).utcoffset() is not None,
                    'Invalid observer installation time')
            require(all(doc['backups'][k] == proof[k] for k in ('native_sha256','health_sha256')),
                    'Native backup origin changed')
            expected.update(ready_at=doc['ready_at'], backups=doc['backups'])
        require(encode(dict(expected, phase=doc['phase'])) == encode(doc),
                'Observer inputs changed. A versioned update is required.')
        allowed = (changed,) if doc['phase'] == 'ready' else (
            (original, changed) if doc['phase'] == 'proxy' else (original,))
        require(current in allowed, 'Manual Nginx changes were preserved')
        self.assert_files(records, complete=doc['phase'] not in ('prepared', 'files'))
        return doc, records, original, changed, has_pending

    def install_files(self, records):
        L = self.layout
        for path, mode in ((L.CODE, 0o755), (L.ENV.parent, 0o700)):
            self.ensure_directory(self.path(path), mode, create=True)
        for directory in (L.DROPIN.parent, L.SYSUSERS.parent, L.ROTATE.parent):
            path = self.path(directory)
            if not exists(path):
                self.ensure_directory(path, 0o755, create=True)
            self.rec.parents(path)
        for path, (raw, mode) in records.items():
            dest = self.path(path)
            if not exists(dest):
                self.publish(dest, raw, mode)
                self.checkpoint('published-' + dest.name)
        self.verify_files(records)

    def verify_files(self, records):
        self.ensure_directory(self.path(self.layout.CODE), 0o755)
        self.ensure_directory(self.path(self.layout.ENV.parent), 0o700)
        self.assert_files(records, complete=True)
        require(self.rec.inputs(self.root), 'Observer is missing from native backup inputs')

    def switch(self, binding, doc, original, changed):
        mode = doc['site_mode']
        try:
            if self.check_site() == (original, mode):
                self.publish(self.site, changed, mode, previous=original)
                self.checkpoint('site-written')
            require(self.check_site() == (changed, mode), 'Proxy site changed during observer installation')
            self.host.reload()
            self.checkpoint('site-reloaded')
            self.host.test_route(binding)
            require(self.check_site() == (changed, mode), 'Proxy site changed during route verification')
        except Exception:
            # Only the exact bytes installed by this transaction can be rolled back.
            if self.check_site() == (changed, mode):
                self.publish(self.site, original, mode, previous=changed)
                self.host.reload()
            raise

    def apply(self, binding, proof, *, install):
        initial = self.receipt()
        doc, records, before, desired, marked = self.prepare(binding, proof, initial)
        L = self.layout
        repeated = initial is not None and doc['phase'] == 'ready'
        # save() advances doc in place. Capture the arrival phase before it
        # changes so a normal first install never starts the publisher twice.
        resume_proxy = initial is not None and doc['phase'] == 'proxy'
        if not install and not repeated:
            return {'status': 'compatible' if initial is None else 'incomplete', 'changed': False,
                    'phase': 'absent' if initial is None else doc['phase']}
        if not repeated:
            self.ensure_directory(self.pending.parent, 0o700, create=True)
            if initial is None:
                self.save(doc, 'prepared', initial=True)
            if not marked:
                self.publish(self.pending, self.marker(doc), 0o600)
                marked = True
                self.checkpoint('marker-created')
            if doc['phase'] == 'prepared':
                self.host.preflight()
                self.save(doc, 'files')
            if doc['phase'] == 'files':
                self.install_files(records)
                self.save(doc, 'identities')
            self.verify_files(records)
            if doc['phase'] == 'identities':
                self.host.identities()
                self.checkpoint('accounts-ready')
                owner = self.host.account()
                # Provision empty directories before any writer is permitted.
                # If interrupted after this step the same marker is required.
                self.rec.fresh_directories(self.root, json.loads(records[L.CONFIG][0]), owner)
                self.checkpoint('empty-directories')
                self.save(doc, 'history' if 'legacy_history' in doc else 'services')
            if doc['phase'] == 'history':
                self.history.install(doc['legacy_history'], binding.tenant, self.host.account(),
                                     self.host, self.rename_new)
                self.checkpoint('history-published')
                self.save(doc, 'services')
            if doc['phase'] == 'services':
                if 'legacy_history' in doc:
                    self.history.accept_file(self.host.account())
                self.host.enable_log_reopen()
                self.host.start(binding)
                self.checkpoint('services-started')
                self.save(doc, 'proxy')
            if doc['phase'] == 'proxy':
                if resume_proxy:
                    self.host.resume_activation()
                self.host.verify(binding, require_active=True)
                self.switch(binding, doc, before, desired)
                self.verify_files(records)
                require(self.check_marker(doc), 'Installation marker changed during activation')
                self.save(doc, 'ready')
        self.verify_files(records)
        active = self.host.verify(binding, require_active=False)
        require(self.check_site() == (desired, doc['site_mode']), 'The active site differs from the receipt')
        if marked and install:
            require(self.check_marker(doc), 'Unexpected marker')
            self.pending.unlink()
            self.rec.sync(self.pending.parent)
            self.checkpoint('marker-removed')
        result = {'status': 'ready' if not marked or install else 'incomplete',
                'changed': not repeated or (marked and install), 'version':doc['version'],
                'observer_active': active['observer'], 'timer_active':active['timer'],
                'paired': bool(proof['vault_sha256']), 'remote_verified':False}
        if 'legacy_history' in doc:
            self.history.accept_file(self.host.account())
            result.update(history_imported=True, history_started_at=doc['legacy_history']['started_at'])
        return result
