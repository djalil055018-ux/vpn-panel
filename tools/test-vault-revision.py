#!/usr/bin/env python3
"""Exercise pre-observer and M29 vault revisions with real files and hard exits.

Run as root on isolated Linux from the release checkout.
Historical inputs are pinned data, never imported or executed.
Accounts, GPG, Docker, and systemd are simulated by the pair fixture.
"""
import base64
from copy import deepcopy
from datetime import datetime
import importlib.util
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

if not sys.platform.startswith('linux') or os.geteuid() != 0:
    raise SystemExit('Requires an isolated Linux root test environment')

spec = importlib.util.spec_from_file_location('pair_tests', Path(__file__).with_name('test-vault-pair.py'))
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
m = pair.m
sys.path.insert(0, str(pair.SUPPORT))
sys.path.insert(0, str(pair.ROOT / 'tools'))
from vault_revision import COMPANION_PURPOSE, PURPOSE, Revision
from vault_revision_fixtures import fixtures, historical

SCRATCH = Path('/var/lib/pauk-observer-tests')
LAYOUTS = ('native', 'commerce')
RECOVERY = ('vault-e906.py', 'vault-646b.py')
PUBLISHED_COMPANION = 'published-pauk-panel-vault-native_companions.py'


class System(pair.System):
    """Revision may observe services and keys, never activate or replace them."""

    def execute(self, args, **kwargs):
        if args[0] == 'docker':
            if self.load().get('replaced_container'):
                return b'different-container\n'
            return super().execute(args, **kwargs)
        if args[:3] == ['/usr/bin/python3', '-I', '-c']:
            return super().execute(args, **kwargs)
        if args[:2] == ['systemctl', 'show']:
            if '--value' not in args:
                return super().execute(args, **kwargs)
            state = self.load()
            name, key = args[2], args[args.index('-p') + 1]
            busy = state['busy'] == name
            if key == 'MainPID':
                return b'123\n' if busy and state['pid'] else b'0\n'
            if key == 'ActiveState':
                return (state['active_state'] + '\n').encode() if busy else b'inactive\n'
        raise AssertionError('Unexpected operation during revision: ' + repr(args))


def snapshot(root):
    """Record identities too, so rewriting unchanged content is detectable."""
    result = {}
    for path in root.rglob('*'):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            data = None
        elif stat.S_ISLNK(info.st_mode):
            data = os.readlink(path)
        else:
            data = (m.digest(path.read_bytes()), info.st_mtime_ns)
        result[path] = (info.st_ino, info.st_uid, info.st_gid, info.st_mode, data)
    return result


class RevisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.umask(0o077)
        SCRATCH.mkdir(mode=0o700, exist_ok=True)
        m.parents(SCRATCH)
        cls.history = {name: base64.b64encode(raw).decode('ascii') for name, raw in fixtures().items()}
        cls.m29 = base64.b64encode(historical()).decode('ascii')

    def previous(self, layout, recovery='vault-e906.py', pause='one', *, m29=False):
        # A long fault matrix needs only one complete installation at a time.
        if hasattr(self, 'temporary'):
            self.temporary.cleanup()
        tmp = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.temporary = tmp
        self.addCleanup(tmp.cleanup)
        worker, _, current = pair.fixture(Path(tmp.name), layout)
        previous = deepcopy(current)
        files = previous['files']
        self.assertNotEqual(files[pair.PANEL_MODULE]['data_b64'], self.m29)
        if m29:
            files[pair.PANEL_MODULE]['data_b64'] = self.m29
        else:
            del files[pair.VERIFIER]
            files[pair.PANEL_MODULE]['data_b64'] = self.history['native_companions.py']
            files[str(worker.paths['recover'])]['data_b64'] = self.history[recovery]
        self.assertEqual(len(files), 35 if m29 else 34)
        self.assertTrue(m.supported_files(layout, files, 'ready'))
        worker.install(previous)
        self.marker = worker.path('/var/lib/vpn-platform/web-write-boundary/pending.json' if layout == 'native'
                                  else '/var/lib/pauk-commerce-maintenance/pending.json')
        self.marker.parent.mkdir(mode=0o700)
        self.journal = worker.path(worker.paths['runtime'] / 'sender/observer-revision.json')
        self.companion_journal = self.journal.with_name('companion-revision.json')
        worker.path(worker.paths['vault'] / 'sealed/existing-copy').write_bytes(b'preserve this synthetic backup')
        system = System(worker.root)
        worker.execute, worker.account = system.execute, system.account
        saved = system.load()
        self.assertEqual(len(saved['units']), 3)
        for name in saved['units']:
            if pause == 'all' or (pause == 'one' and name.endswith('-sync.timer')):
                saved['units'][name] = False
        system.save(saved)
        self.original = worker.check()
        self.current = current
        self.system = system
        self.expected_os = saved
        self.before = snapshot(worker.root)
        return worker

    def result(self, worker, value, status, changed):
        self.assertEqual(value['layout'], worker.layout)
        self.assertEqual(value['status'], status)
        self.assertIs(value['changed'], changed)
        self.assertIs(value['independent_copy_verified'], False)

    def verify(self, worker):
        state = worker.check()
        self.assertGreater(datetime.fromisoformat(state['ready_at']), datetime.fromisoformat(self.original['ready_at']))
        expected = {**self.original, 'blueprint': self.current, 'ready_at': state['ready_at']}
        self.assertEqual(m.digest(m.encoded(state)), m.digest(m.encoded(expected)))
        self.assertEqual(len(state['blueprint']['files']), 35)
        self.assertFalse(os.path.lexists(self.marker))
        changed = {worker.path(path) for path in (worker.paths['journal'], pair.PANEL_MODULE)}
        # The observer audit commits the exact M29 receipt. The final change
        # only exchanges the companion, leaving this previous audit immutable.
        audit = m.private(self.companion_journal)
        prior = audit['previous']
        intermediate = deepcopy(self.current)
        intermediate['files'][pair.PANEL_MODULE]['data_b64'] = self.m29
        self.assertEqual(prior, {**self.original, 'blueprint': intermediate, 'ready_at': prior['ready_at']})
        self.assertGreaterEqual(datetime.fromisoformat(state['ready_at']), datetime.fromisoformat(prior['ready_at']))
        observer_sha = None
        if pair.VERIFIER not in self.original['blueprint']['files']:
            changed.add(worker.path(worker.paths['recover']))
            observer = m.private(self.journal)
            self.assertEqual(observer['purpose'], PURPOSE)
            self.assertEqual(observer['previous'], self.original)
            self.assertEqual(observer['ready_at'], prior['ready_at'])
            self.assertEqual(observer['receipt_sha256'], m.digest(m.encoded(prior)))
            observer_sha = m.digest(self.journal.read_bytes())
        else:
            self.assertEqual(prior, self.original)
            self.assertFalse(self.journal.exists())
        self.assertFalse(self.journal.with_name('program-revision.json').exists())
        self.assertEqual(audit['purpose'], COMPANION_PURPOSE)
        self.assertEqual(audit['ready_at'], state['ready_at'])
        self.assertEqual(audit['receipt_sha256'], m.digest(m.encoded(state)))
        self.assertEqual(audit['observer_audit_sha256'], observer_sha)
        self.assertIsNone(audit['program_audit_sha256'])
        after = snapshot(worker.root)
        for path, old in self.before.items():
            if path not in changed:
                self.assertEqual(after.get(path), old, str(path))
        self.assertEqual(self.system.load(), self.expected_os)
        self.assertFalse(worker.recover()['recovered'])
        for apply in (False, True):
            self.result(worker, Revision(worker, pair.ROOT).run(apply=apply), 'configured', False)
            self.assertEqual(worker.load()['ready_at'], state['ready_at'])
            self.assertEqual(snapshot(worker.root), after)
            self.assertEqual(self.system.load(), self.expected_os)

    def test_explicit_revision_preserves_receipt_keys_sources_markers_and_schedules(self):
        for layout in LAYOUTS:
            for recovery in RECOVERY:
                for pause in ('one', 'all', 'none'):
                    with self.subTest(layout=layout, recovery=recovery, pause=pause):
                        worker = self.previous(layout, recovery, pause)
                        self.result(worker, Revision(worker, pair.ROOT).run(apply=False), 'compatible', False)
                        self.assertEqual(snapshot(worker.root), self.before)
                        self.assertEqual(self.system.load(), self.expected_os)
                        self.result(worker, Revision(worker, pair.ROOT).run(apply=True), 'configured', True)
                        self.verify(worker)

    def test_direct_m29_updates_only_the_companion_and_receipt(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                worker = self.previous(layout, m29=True)
                trace = []
                step = Revision(worker, pair.ROOT, checkpoint=trace.append)
                self.result(worker, step.run(apply=False), 'compatible', False)
                self.assertEqual(snapshot(worker.root), self.before)
                self.result(worker, step.run(apply=True), 'configured', True)
                self.assertEqual([name for name in trace if name.startswith('published-')], [PUBLISHED_COMPANION])
                self.verify(worker)

    def refused(self, worker):
        before, saved = snapshot(worker.root), self.system.load()
        with self.assertRaises((ValueError, RuntimeError, OSError)):
            Revision(worker, pair.ROOT).run(apply=True)
        self.assertEqual(snapshot(worker.root), before)
        self.assertEqual(self.system.load(), saved)

    def test_foreign_content_and_changed_binding_are_preserved(self):
        for layout in LAYOUTS:
            for case in ('verifier', 'matching-unowned', 'program', 'source-key', 'container',
                         'owner-marker', 'missing-key', 'edited-unit', 'unknown-generation',
                         'foreign-maintenance', 'foreign-journal'):
                with self.subTest(layout=layout, case=case):
                    worker = self.previous(layout)
                    state = self.system.load()
                    if case == 'verifier':
                        worker.path(pair.VERIFIER).write_bytes(b'owner content')
                    elif case == 'matching-unowned':
                        worker.publish(pair.VERIFIER, self.current['files'][pair.VERIFIER])
                    elif case == 'program':
                        worker.path(pair.PANEL_MODULE).write_bytes(b'owner program')
                    elif case == 'source-key':
                        worker.path(worker.paths['prepared'] / 'keys/sender.key').write_bytes(b'changed source')
                    elif case == 'container':
                        state['replaced_container'] = True
                    elif case == 'owner-marker':
                        worker.path(worker.paths['runtime'] / '.pauk-owner.json').write_bytes(b'{}\n')
                    elif case == 'foreign-maintenance':
                        m.atomic(self.marker, m.encoded({'purpose': 'operator-maintenance'}))
                    elif case == 'foreign-journal':
                        m.atomic(self.journal, m.encoded({'purpose': 'operator-receipt'}))
                    elif case == 'missing-key':
                        state['keys'].clear()
                    elif case == 'edited-unit':
                        worker.path('/etc/systemd/system/' + m.unit_names(layout)[0]).write_bytes(b'owner unit')
                    elif case == 'unknown-generation':
                        # An unknown program is still foreign if the receipt agrees with its bytes.
                        receipt = worker.load()
                        name = str(worker.paths['recover'])
                        data = b'unknown legacy recovery'
                        receipt['blueprint']['files'][name]['data_b64'] = base64.b64encode(data).decode('ascii')
                        worker.path(name).write_bytes(data)
                        worker.save(receipt, 'ready')
                    self.system.save(state)
                    self.refused(worker)

    def test_active_sender_and_sealer_are_preserved(self):
        for layout in LAYOUTS:
            for name in m.unit_names(layout):
                if not name.endswith('.service'):
                    continue
                for active, pid in [('active', True), ('activating', False), ('inactive', True)]:
                    with self.subTest(layout=layout, name=name, active=active, pid=pid):
                        worker = self.previous(layout)
                        self.system.save({**self.system.load(), 'busy': name, 'pid': pid, 'active_state': active})
                        self.refused(worker)

    def test_job_starting_after_publication_leaves_resumable_fence(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                worker = self.previous(layout)
                service = next(name for name in m.unit_names(layout) if name.endswith('-seal.service'))

                def start_sealer(name):
                    if name == 'published-observer_recovery.py':
                        self.system.save({**self.expected_os, 'busy': service, 'pid': True, 'active_state': 'active'})

                with self.assertRaisesRegex(RuntimeError, 'busy'):
                    Revision(worker, pair.ROOT, checkpoint=start_sealer).run(apply=True)
                self.assertEqual(worker.load(), self.original)
                self.assertTrue(self.marker.exists())
                self.assertTrue(self.journal.exists())
                worker.verify_file(pair.VERIFIER, self.current['files'][pair.VERIFIER])
                worker.verify_file(pair.PANEL_MODULE, self.original['blueprint']['files'][pair.PANEL_MODULE])
                self.refused(worker)
                self.system.save(self.expected_os)
                self.result(worker, Revision(worker, pair.ROOT).run(apply=True), 'configured', True)
                self.verify(worker)

    def test_current_installation_with_no_local_upgrade_audit_stays_unchanged(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                worker = self.previous(layout)
                Revision(worker, pair.ROOT).run(apply=True)
                # The two local audits must agree if either survives. Restores
                # have only the committed receipt, with neither sender audit.
                observer = self.journal.read_bytes()
                self.journal.unlink()
                self.refused(worker)
                m.atomic(self.journal, observer)
                self.companion_journal.unlink()
                self.refused(worker)
                self.journal.unlink()
                before = snapshot(worker.root)
                for apply in (False, True):
                    self.result(worker, Revision(worker, pair.ROOT).run(apply=apply), 'configured', False)
                    self.assertEqual(snapshot(worker.root), before)
                    self.assertEqual(self.system.load(), self.expected_os)

    def test_out_of_order_replacement_and_missing_marker_are_never_adopted(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                worker = self.previous(layout)

                def interrupt(name):
                    if name == 'prior-saved':
                        raise InterruptedError

                with self.assertRaises(InterruptedError):
                    Revision(worker, pair.ROOT, checkpoint=interrupt).run(apply=True)
                target = self.current['files'][pair.PANEL_MODULE]
                program = worker.path(pair.PANEL_MODULE)
                prior = program.read_bytes()
                # Neither the exact observer replacement nor the later M31
                # companion may precede publication of the verifier.
                for replacement in (self.m29, target['data_b64']):
                    program.write_bytes(base64.b64decode(replacement, validate=True))
                    self.refused(worker)
                program.write_bytes(prior)
                self.marker.unlink()
                self.refused(worker)

    def test_every_checkpoint_survives_abrupt_exit_and_resumes(self):
        total = 0
        for layout in LAYOUTS:
            trace = []
            sample = self.previous(layout)
            Revision(sample, pair.ROOT, checkpoint=trace.append).run(apply=True)
            self.assertIn('published-observer_recovery.py', trace)
            self.assertIn(PUBLISHED_COMPANION, trace)
            self.assertEqual(trace.count('released'), 2)
            self.assertLess(trace.index('released'), trace.index(PUBLISHED_COMPANION))
            seen = set()
            for index, boundary in enumerate(trace):
                with self.subTest(layout=layout, index=index, boundary=boundary):
                    worker = self.previous(layout)
                    observed = []

                    def interrupt(name):
                        observed.append(name)
                        if len(observed) == index + 1:
                            os._exit(91 if observed == trace[:index + 1] else 92)

                    pid = os.fork()
                    if pid == 0:
                        try:
                            Revision(worker, pair.ROOT, checkpoint=interrupt).run(apply=True)
                        finally:
                            os._exit(93)
                    _, status = os.waitpid(pid, 0)
                    self.assertEqual(os.waitstatus_to_exitcode(status), 91, boundary)
                    # Reconstruct the worker from disk only, with no synthetic
                    # reinstallation or in-memory transition state on resume.
                    self.system = System(worker.root)
                    worker = m.Pair(layout, root=worker.root, execute=self.system.execute, account=self.system.account)
                    before, saved = snapshot(worker.root), self.system.load()
                    receipt = worker.load()
                    installed = receipt['blueprint'] == self.current
                    observer_ready = pair.VERIFIER in receipt['blueprint']['files']
                    if self.marker.exists():
                        purpose = m.private(self.marker)['operation']
                        self.assertIn(purpose, (PURPOSE, COMPANION_PURPOSE))
                        committed = installed if purpose == COMPANION_PURPOSE else observer_ready
                        seen.add((purpose, 'committed' if committed else 'pending'))
                        status = 'incomplete'
                    else:
                        # Releasing the observer fence is a durable M29 state,
                        # still eligible for the independent companion change.
                        status = 'configured' if installed else 'compatible'
                    review = Revision(worker, pair.ROOT).run(apply=False)
                    self.result(worker, review, status, False)
                    self.assertEqual(snapshot(worker.root), before)
                    self.assertEqual(self.system.load(), saved)
                    if self.marker.exists() and self.journal.exists():
                        # Neither an in-flight transition nor an already committed
                        # receipt allows overwriting someone else's maintenance.
                        own = self.marker.read_bytes()
                        self.marker.write_bytes(m.encoded({'purpose': 'operator-maintenance'}))
                        self.refused(worker)
                        self.marker.write_bytes(own)
                        program = worker.path(pair.PANEL_MODULE)
                        raw = program.read_bytes()
                        program.write_bytes(b'operator edit after interruption\n')
                        self.refused(worker)
                        program.write_bytes(raw)
                    result = Revision(worker, pair.ROOT).run(apply=True)
                    self.result(worker, result, 'configured', status != 'configured')
                    if installed:
                        self.assertEqual(worker.load()['ready_at'], receipt['ready_at'])
                    self.verify(worker)
                    total += 1
            self.assertEqual(seen, {(purpose, phase) for purpose in (PURPOSE, COMPANION_PURPOSE)
                                    for phase in ('pending', 'committed')})
        print('Validated actual revision hard exits: ' + str(total), flush=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
