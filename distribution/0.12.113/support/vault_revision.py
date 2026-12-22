"""Forward-only upgrades for owned pre-observer and portable observer vaults.

The caller holds the preparation, pairing and source backup locks, in that
order. A persistent source fence also protects against process or host loss.
No triggers, credentials, application containers or databases are changed.
"""
import base64
from datetime import datetime, timezone
import importlib.util
import os
from pathlib import Path
import stat


def _pair_module():
    spec = importlib.util.spec_from_file_location('revision_pair', Path(__file__).with_name('vault_pair.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pair = _pair_module()
PURPOSE = 'pauk-vault-observer-revision-v1'
PREFIX = '/usr/local/share/pauk-panel-vault/'
PROGRAM_PURPOSE = 'pauk-vault-program-revision-v1'
COMPANION_PURPOSE = 'pauk-vault-companion-revision-v1'
PREVIOUS_COMPANION = 'ef49bf5070dcc1235a93b4a3d5b6813f8603bdf867a7425bf771d766a917c0d9'
# Exact previous release, in publication order. Compare *all* three at once,
# even if a program happens to be unchanged in the new release.
PREVIOUS_PROGRAMS = {
    '/usr/local/share/pauk-bot-vault/seal.py': '4cebfb05b6f6cabb7c339387f0404843d5e8fe7a37a3cb04b1d068e046bdd7d4',
    PREFIX + 'seal.py': 'c59f88ffe2de6ab45827615e24348a744d0e63d526768c6d0414d81938e2ad6f',
    PREFIX + 'send.py': '75882e0fa42a320f1baeee50d6d072289e3a1e9b36b568b72091d7e9fba80624',
}
LEAF = PREFIX + 'observer_recovery.py'
COMPANION = PREFIX + 'native_companions.py'
FENCES = {'native': '/var/lib/vpn-platform/web-write-boundary/pending.json',
          'commerce': '/var/lib/pauk-commerce-maintenance/pending.json'}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def timestamp(value):
    require(isinstance(value, str), 'A dated ready vault receipt is required')
    parsed = datetime.fromisoformat(value)
    require(parsed.tzinfo is not None, 'A vault timestamp lacks its time zone')
    return parsed


def decode(record):
    return base64.b64decode(record['data_b64'], validate=True)


def expect_private(path, value):
    require(pair.read(path) == (pair.encoded(value), {'uid': 0, 'gid': 0, 'mode': 0o600}),
            'The vault revision or another pending transaction changed and was preserved')


class Revision:
    def __init__(self, worker, release_root, checkpoint=lambda name: None):
        self.worker, self.release, self.checkpoint = worker, release_root, checkpoint
        self.receipt = worker.path(worker.paths['journal'])
        self.audit = worker.path(worker.paths['runtime'] / 'sender/observer-revision.json')
        self.program_audit = self.audit.with_name('program-revision.json')
        self.companion_audit = self.audit.with_name('companion-revision.json')
        self.pending = worker.path(FENCES[worker.layout])
        self.order = (LEAF, COMPANION, str(worker.paths['recover']))

    def result(self, status, changed=False):
        return {'layout': self.worker.layout, 'status': status, 'changed': changed,
                'peer_connected': False, 'independent_copy_verified': False}

    def boundary(self, create=False):
        directory = self.pending.parent
        pair.parents(directory.parent)
        if not os.path.lexists(directory):
            if not create:
                return
            directory.mkdir(mode=0o700)
            pair.sync(directory.parent)
            self.checkpoint('boundary-created')
        pair.parents(directory)
        info = directory.lstat()
        require(info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
                'An unsafe maintenance directory was preserved')

    def idle(self):
        for unit in pair.unit_names(self.worker.layout):
            if not unit.endswith('.service'):
                continue
            def prop(name):
                return self.worker.execute(['systemctl', 'show', unit, '-p', name, '--value']).strip()
            require(prop('ActiveState') in {b'inactive', b'failed'} and prop('MainPID') == b'0',
                    'An existing vault job is busy. Inspect that same job and retry after it finishes')

    def validate_prior(self, previous, target):
        files = previous['blueprint']['files']
        # supported_files pins the two historical recovery digests AND the
        # exact historical companion. Compare everything else with this build.
        require(previous['phase'] == 'ready' and LEAF not in files
                and pair.supported_files(self.worker.layout, files, 'ready'),
                'Unknown vault predecessor. The existing installation was preserved')
        require(timestamp(previous['ready_at']) >= timestamp(previous['created_at']),
                'The vault receipt predates its preparation')
        same = dict(target['files'])
        del same[LEAF]
        for name in self.order[1:]:
            require(files[name]['mode'] == same[name]['mode'], 'Historical vault permissions differ')
            same[name] = {'mode': same[name]['mode'],
                          'data_b64': base64.b64encode(decode(files[name])).decode('ascii')}
        require(pair.encoded(previous['blueprint']) == pair.encoded({**target, 'files': same}),
                'The vault update would change unrelated files or settings')

    def position(self, previous, target, order):
        """Only one ordered prefix may have moved to the new generation."""
        before = previous['blueprint']['files']
        done = 0
        for index, name in enumerate(order):
            path = self.worker.path(name)
            if name == LEAF and not os.path.lexists(path):
                continue
            current = pair.read(path)
            record = target['files'][name]
            if current == (decode(record), {'uid': 0, 'gid': 0, 'mode': record['mode']}):
                require(done == index, 'Vault revision files are out of sequence')
                done += 1
            else:
                require(name in before, 'An unowned vault verifier was preserved')
                self.worker.verify_file(name, before[name])
        return done

    def inspect(self, state, target, order):
        w = self.worker
        w.verify_source(state)
        w.accounts(state)
        for name, record in target['directories'].items():
            w.directory(name, record, state, create=False)
        for name, record in target['files'].items():
            if name not in order:
                w.verify_file(name, record)
        for unit in pair.unit_names(w.layout):
            w.unit(unit)
        w.keys_present()

    def observer_target(self, current, target):
        """Rebuild the original signed-off target without importing archived code."""
        if all(current['files'][name] == target['files'][name] for name in PREVIOUS_PROGRAMS):
            return target
        files = dict(target['files'])
        for name, digest in PREVIOUS_PROGRAMS.items():
            raw = decode(current['files'][name])
            require(pair.digest(raw) == digest, 'Unknown or mixed vault program generation')
            files[name] = {**files[name], 'data_b64': base64.b64encode(raw).decode('ascii')}
        return {**target, 'files': files}

    def program_target(self, target):
        """Reproduce the exact previous 35-file blueprint, even from a 34-file pair."""
        path = self.release / 'distribution/0.12.113/support/historical/native_companions-ef49.py'
        raw, _ = pair.read(path)
        require(pair.digest(raw) == PREVIOUS_COMPANION, 'Historical vault companion differs from its release')
        files = dict(target['files'])
        files[COMPANION] = {**files[COMPANION], 'data_b64': base64.b64encode(raw).decode('ascii')}
        return {**target, 'files': files}

    def validate_program_prior(self, previous, target):
        prior = previous['blueprint']
        expected = self.observer_target(prior, target)
        require(previous['phase'] == 'ready' and expected is not target
                and pair.encoded(prior) == pair.encoded(expected),
                'This program update would change unrelated vault files or settings')
        require(timestamp(previous['ready_at']) >= timestamp(previous['created_at']),
                'Invalid original observer installation date')
        return self.observer_digest(previous)

    @staticmethod
    def audit_digest(path, purpose, source, result, **links):
        """Verify the complete parent receipt, including its non-blueprint fields."""
        require(timestamp(result['ready_at']) >= timestamp(source['ready_at'])
                and pair.encoded({**source, 'blueprint': result['blueprint'], 'ready_at': result['ready_at']})
                == pair.encoded(result), 'The vault audit belongs to another installation')
        audit = {'purpose': purpose, 'previous': source, 'ready_at': result['ready_at'],
                 'receipt_sha256': pair.digest(pair.encoded(result)), **links}
        expect_private(path, audit)
        return pair.digest(pair.encoded(audit))

    def observer_digest(self, previous):
        # A direct installation or a restore can lack sender-local audit files.
        if not os.path.lexists(self.audit):
            return None
        source = pair.private(self.audit)['previous']
        self.validate_prior(source, previous['blueprint'])
        return self.audit_digest(self.audit, PURPOSE, source, previous)

    def history(self, purpose, previous, target):
        """Return only the predecessor links belonging to this transaction format."""
        if purpose == PURPOSE:
            require(not os.path.lexists(self.program_audit) and not os.path.lexists(self.companion_audit),
                    'Unexpected later vault audit')
            self.validate_prior(previous, target)
            return {}
        if purpose == PROGRAM_PURPOSE:
            require(not os.path.lexists(self.companion_audit), 'Unexpected later vault audit')
            return {'observer_audit_sha256': self.validate_program_prior(previous, target)}

        require(purpose == COMPANION_PURPOSE, 'Unknown vault revision')
        prior = self.program_target(target)
        require(previous['phase'] == 'ready' and pair.encoded(previous['blueprint']) == pair.encoded(prior)
                and timestamp(previous['ready_at']) >= timestamp(previous['created_at']),
                'This companion update would change unrelated vault files or settings')
        # A 34-file installation with current sealers can have an observer
        # audit but no program audit. A program audit always binds its own
        # observer parent (including explicit absence) to the previous receipt.
        if os.path.lexists(self.program_audit):
            source = pair.private(self.program_audit)['previous']
            observer = self.validate_program_prior(source, prior)
            program = self.audit_digest(self.program_audit, PROGRAM_PURPOSE, source, previous,
                                        observer_audit_sha256=observer)
        else:
            observer = self.observer_digest(previous)
            program = None
        return {'program_audit_sha256': program, 'observer_audit_sha256': observer}

    def run(self, *, apply):
        try:
            return self._run(apply)
        except (KeyError, TypeError, AttributeError, IndexError, ValueError) as error:
            raise RuntimeError('Cannot validate this vault receipt or revision. Preserve it for review') from error

    def _run(self, apply):
        w = self.worker
        self.boundary()
        state = w.load()
        require(state['phase'] == 'ready', 'Complete the original pair command before updating')
        expect_private(self.receipt, state)
        plan = state['blueprint']
        target = w.blueprint(plan['own'], plan['peer'], plan['anchor'], self.release)
        fence = pair.private(self.pending) if os.path.lexists(self.pending) else {}
        operation = fence.get('operation')
        started = os.path.lexists(self.companion_audit) or operation == COMPANION_PURPOSE
        if pair.digest(decode(target['files'][COMPANION])) == PREVIOUS_COMPANION:
            require(not started, 'A later vault transaction was preserved')
            return self.advance(state, target, apply, operation)

        # Once the companion transaction begins, the physical file may be
        # ahead of the receipt. Validate prior audits through their receipts,
        # not against the latest bytes on disk.
        if not started and pair.encoded(plan) != pair.encoded(target):
            result = self.advance(state, self.program_target(target), apply, operation)
            if result['status'] != 'configured':
                return result
            state = w.load()
            expect_private(self.receipt, state)
        return self.transition(state, target, apply, purpose=COMPANION_PURPOSE)

    def advance(self, state, target, apply, operation):
        """Finish the two earlier protocols with their original marker digests."""
        w = self.worker
        plan = state['blueprint']
        if not os.path.lexists(self.program_audit) and operation != PROGRAM_PURPOSE:
            # Preserve the original observer transaction and its exact marker
            # format, including an interruption before the first audit write.
            intermediate = self.observer_target(plan, target)
            result = self.transition(state, intermediate, apply, purpose=PURPOSE)
            if intermediate is target or result['status'] != 'configured':
                return result
            # The prior revision is now durably complete. A crash here leaves
            # a valid old observer pair that can safely start the next update.
            state = w.load()
            expect_private(self.receipt, state)
        return self.transition(state, target, apply, purpose=PROGRAM_PURPOSE)

    def transition(self, state, target, apply, *, purpose):
        w = self.worker
        plan = state['blueprint']
        installed = pair.encoded(plan) == pair.encoded(target)
        if purpose == COMPANION_PURPOSE:
            path, order = self.companion_audit, (COMPANION,)
        elif purpose == PROGRAM_PURPOSE:
            path = self.program_audit
            order = tuple(name for name, digest in PREVIOUS_PROGRAMS.items()
                          if pair.digest(decode(target['files'][name])) != digest)
            require(order, 'Vault program revision does not apply to this release')
        else:
            require(purpose == PURPOSE, 'Unknown vault revision')
            path, order = self.audit, self.order
            installed = LEAF in plan['files']
        pending = os.path.lexists(self.pending)
        recorded = os.path.lexists(path)

        if installed and not recorded:
            require(not pending, 'An unfinished operation was preserved')
            if purpose == COMPANION_PURPOSE:
                require(not os.path.lexists(self.audit) and not os.path.lexists(self.program_audit),
                        'Earlier vault history without its companion audit was preserved')
            require(pair.encoded(plan) == pair.encoded(target), 'The installed vault differs from this release')
            require(timestamp(state['ready_at']) >= timestamp(state['created_at']), 'Invalid vault date')
            w.check()
            return self.result('configured')

        # Validate all unchanged files and their protected directories first.
        # This also verifies ownership of the sender directory holding the audit.
        self.inspect(state, target, order)
        fence = pair.private(self.pending) if pending else None
        if recorded:
            saved = pair.private(path)
            previous, stamp = saved['previous'], saved['ready_at']
        else:
            previous = state
            stamp = fence['ready_at'] if pending else datetime.now(timezone.utc).isoformat()
        links = self.history(purpose, previous, target)
        require(timestamp(stamp) >= timestamp(previous['ready_at']), 'Invalid vault revision date')
        updated = {**previous, 'ready_at': stamp, 'blueprint': target}
        audit = {'purpose': purpose, 'previous': previous, 'ready_at': stamp,
                 'receipt_sha256': pair.digest(pair.encoded(updated)), **links}
        marker = {'operation': purpose, 'layout': w.layout, 'nonce': previous['nonce'],
                  'ready_at': stamp, 'audit_sha256': pair.digest(pair.encoded(audit))}
        require(len(pair.encoded(audit)) <= 4 << 20 and len(pair.encoded(updated)) <= 4 << 20,
                'Oversized vault revision')
        if recorded:
            expect_private(path, audit)
        if pending:
            expect_private(self.pending, marker)
        expect_private(self.receipt, updated if installed else previous)
        position = self.position(previous, target, order)
        require(not position or recorded, 'Existing files without a vault revision were preserved')
        require(not installed or position == len(order), 'The committed vault revision is incomplete')
        if not pending:
            if installed:
                w.check()
                return self.result('configured')
            require(not recorded and position == 0, 'Missing vault transaction marker. Preserve the current files')
        if not installed:
            self.idle()
        if not apply:
            return self.result('incomplete' if pending else 'compatible')

        # A marker-only interruption is recoverable from the unchanged, still
        # complete original receipt. No new files can precede the private audit.
        if not pending:
            self.boundary(create=True)
            expect_private(self.receipt, previous)
            pair.atomic(self.pending, pair.encoded(marker))
            self.checkpoint('fenced')
        if not recorded:
            expect_private(self.pending, marker)
            expect_private(self.receipt, previous)
            pair.atomic(path, pair.encoded(audit))
            self.checkpoint('prior-saved')

        def guard(expected):
            expect_private(self.pending, marker)
            expect_private(path, audit)
            expect_private(self.receipt, expected)
            require(self.history(purpose, previous, target) == links,
                    'Vault history changed during the update')

        if not installed:
            # First add the observer before its importer. Programs are
            # exchanged in a separate transaction with their own history.
            for index in range(position, len(order)):
                name = order[index]
                self.idle()
                guard(previous)
                require(self.position(previous, target, order) == index, 'Vault files changed during the update')
                record = target['files'][name]
                pair.atomic(w.path(name), decode(record), record['mode'], replace=name != LEAF)
                label = Path(name).parent.name + '-' if purpose != PURPOSE else ''
                self.checkpoint('published-' + label + Path(name).name)
            self.inspect(state, target, order)
            require(self.position(previous, target, order) == len(order), 'Incomplete vault revision')
            guard(previous)
            pair.atomic(self.receipt, pair.encoded(updated), replace=True)
            self.checkpoint('receipt-committed')

        # Receipt publication is irrevocable. A retry checks the entire new
        # set before releasing only this operation's own source backup fence.
        w.check()
        guard(updated)
        self.pending.unlink()
        pair.sync(self.pending.parent)
        self.checkpoint('released')
        return self.result('configured', True)
