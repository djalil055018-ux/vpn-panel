#!/usr/bin/env python3
"""Verify the program and companion transitions from previous vault releases.

Run as Root in an isolated Linux test machine. Service processes, container IDs
and keyrings are simulated. Archived program bytes are never executed.
"""
import base64
from contextlib import nullcontext
from copy import deepcopy
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if not sys.platform.startswith('linux') or os.geteuid() != 0:
    raise SystemExit('Requires an isolated Linux root test environment')

spec = importlib.util.spec_from_file_location('observer_tests', Path(__file__).with_name('test-vault-revision.py'))
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)
import vault_revision as revision
from vault_revision_fixtures import historical

pair, m, Revision = old.pair, old.m, revision.Revision


def original_sealer(raw):
    """Undo only the reviewed edits. Verify the pinned result before using it."""
    def restore(source, begin, end, prior=b''):
        offset = source.index(begin)
        return source[:offset] + prior + source[source.index(end, offset):]

    raw = restore(raw, b'def checked_record(', b'    fd, _ = open_file(path / "payload.gpg"', b'''def checked_record(path):
    record = decode_json(small(path / "verification.json", 0))
    if record.get("status") != "verified" or record.get("id") != path.name:
        raise ValueError("Invalid sealed record")
    if type(record.get("size")) is not int or not 1024 <= record["size"] <= MAX_CIPHER:
        raise ValueError("Invalid sealed size")
''')
    raw = restore(raw, b'    restored = small(path / "restore-verification.json"', b'def seal_one(', b'''    return record


def audit(config):
    checked, damaged = 0, 0
    for path in Path(config["sealed"]).iterdir():
        if not ID_RE.fullmatch(path.name) or not path.is_dir() or path.is_symlink():
            continue
        try:
            checked_record(path)
            checked += 1
        except Exception as error:
            damaged += 1
            root_receipt(config, {"status": "unavailable", "id": path.name,
                                 "reason": type(error).__name__, "checked_at": datetime.now(timezone.utc).isoformat()})
    return {"checked": checked, "damaged": damaged}


''')
    raw = raw.replace(b'previous = checked_record(final, config)', b'previous = checked_record(final)', 1)
    raw = raw.replace(b'        quarantine = None\n        if os.path.lexists(final):', b'        if final.exists():', 1)
    raw = raw.replace(b' + secrets.token_hex(6))\n            else:\n                preserve_verified',
                      b' + secrets.token_hex(6))\n                final.rename(quarantine)\n            else:\n                preserve_verified', 1)
    raw = restore(raw, b'        # Keep the original in place', b'        dir_sync(Path(config["sealed"]))',
                  b'        staging.rename(final)\n')
    raw = raw.replace(b' and stage not in {"header", "source_signature"} and not preserve_verified:',
                      b' and not preserve_verified:', 1)
    raw = restore(raw, b'        restored = json.dumps(verification', b'        for path in list(staging.iterdir()', b'''        exclusive(staging / "verification.json", json.dumps(result, sort_keys=True).encode())
        exclusive(staging / "restore-verification.json", json.dumps(verification, sort_keys=True).encode())
''')
    raw = restore(raw, b'                if (record.get("id") != path.name', b'                when = datetime.fromisoformat(')
    return restore(raw, b'        # Stop acknowledging', b'def run(', b'''        shutil.rmtree(path)
        root_receipt(config, {"status": "expired", "id": record["id"], "manifest_sha256": record["manifest_sha256"]})


''')


def previous_programs():
    """Reconstruct pinned bytes from the release. No archived code is imported."""
    root = pair.ROOT / 'distribution/0.12.113/backup'
    records = {}
    for name, digest in revision.PREVIOUS_PROGRAMS.items():
        path = Path(name)
        role = path.parent.name.removeprefix('pauk-').removesuffix('-vault')
        raw = (root / ('vault-' + role) / path.name).read_bytes().replace(b'\r\n', b'\n')
        if path.name == 'seal.py':
            raw = original_sealer(raw)
        if role == 'panel' and path.name == 'send.py':
            raw = raw[:raw.index(b'NATIVE_LOCK = ')] + raw[raw.index(b'def synchronize(config):'):]
            raw = raw.replace(b'source_lock = open_source_lock(config["native_lock"])',
                              b'source_lock = os.open(config["native_lock"], os.O_RDONLY | os.O_NOFOLLOW)', 1)
        if role == 'bot':
            # The prior bot verifier was published with CRLF.
            raw = raw.replace(b'\n', b'\r\n')
        if m.digest(raw) != digest:
            raise ValueError('Previous source digest mismatch for ' + name)
        records[name] = base64.b64encode(raw).decode('ascii')
    return records


class ProgramTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.umask(0o077)
        old.SCRATCH.mkdir(mode=0o700, exist_ok=True)
        m.parents(old.SCRATCH)
        cls.history = {name: base64.b64encode(raw).decode('ascii') for name, raw in old.fixtures().items()}
        cls.programs = previous_programs()
        cls.companion = base64.b64encode(historical()).decode('ascii')

    def fixture(self, layout, generation='fresh', recovery='vault-e906.py'):
        if hasattr(self, 'temporary'):
            self.temporary.cleanup()
        self.temporary = tempfile.TemporaryDirectory(dir=old.SCRATCH)
        self.addCleanup(self.temporary.cleanup)
        w, _, self.current = pair.fixture(Path(self.temporary.name), layout)
        # Both the observer and seal/send transitions published the old
        # verifier. Only the final transition may publish the new bytes.
        self.preceding = deepcopy(self.current)
        self.assertNotEqual(self.preceding['files'][pair.PANEL_MODULE]['data_b64'], self.companion)
        self.preceding['files'][pair.PANEL_MODULE]['data_b64'] = self.companion
        prior = deepcopy(self.preceding)
        self.changed = []
        for name, data in self.programs.items():
            if prior['files'][name]['data_b64'] != data:
                self.changed.append(name)
            prior['files'][name]['data_b64'] = data
        self.assertGreaterEqual(len(self.changed), 2)
        self.intermediate = deepcopy(prior)
        if generation == 'direct':
            prior = deepcopy(self.preceding)
            self.changed = []
        if generation in ('legacy', 'upgraded'):
            del prior['files'][pair.VERIFIER]
            prior['files'][pair.PANEL_MODULE]['data_b64'] = self.history['native_companions.py']
            prior['files'][str(w.paths['recover'])]['data_b64'] = self.history[recovery]
        w.install(prior)
        self.system = old.System(w.root)
        w.execute, w.account = self.system.execute, self.system.account
        self.transaction = Revision(w, pair.ROOT)
        self.transaction.pending.parent.mkdir(mode=0o700, exist_ok=True)
        # Keep a paused schedule and an unrelated sealed copy throughout.
        state = self.system.load()
        for name in state['units']:
            state['units'][name] = False
        self.system.save(state)
        self.expected_os = state
        w.path(w.paths['vault'] / 'sealed/fixture').write_bytes(b'preserve this synthetic archive')
        if generation == 'upgraded':
            # Manufacture the old, completed observer audit using its exact
            # target bytes and original transaction format.
            with patch.object(w, 'blueprint', return_value=self.intermediate):
                self.assertTrue(self.transaction.run(apply=True)['changed'])
        self.previous = w.check()
        self.before = old.snapshot(w.root)
        return w

    def finish_prior_programs(self, w):
        with patch.object(w, 'blueprint', return_value=self.preceding):
            self.assertTrue(self.transaction.run(apply=True)['changed'])
        self.assertEqual(w.check()['blueprint'], self.preceding)
        self.assertEqual(w.path(pair.PANEL_MODULE).read_bytes(), historical())
        self.assertFalse(self.transaction.companion_audit.exists())

    def verified(self, w):
        current = w.check()
        self.assertEqual(current, {**self.previous, 'blueprint': self.current, 'ready_at': current['ready_at']})
        self.assertFalse(self.transaction.pending.exists())
        audit = m.private(self.transaction.companion_audit)
        self.assertEqual(audit['purpose'], revision.COMPANION_PURPOSE)
        self.assertEqual(audit['previous']['blueprint'], self.preceding)
        self.assertEqual(audit['receipt_sha256'], m.digest(m.encoded(current)))
        self.assertEqual(audit['ready_at'], current['ready_at'])
        for path, key in [(self.transaction.audit, 'observer_audit_sha256'),
                          (self.transaction.program_audit, 'program_audit_sha256')]:
            self.assertEqual(audit[key], m.digest(path.read_bytes()) if path.exists() else None)
        if self.changed:
            program = m.private(self.transaction.program_audit)
            self.assertEqual(program['previous']['blueprint'], self.intermediate)
            self.assertEqual(program['receipt_sha256'], m.digest(m.encoded(audit['previous'])))
            self.assertEqual(program['purpose'], revision.PROGRAM_PURPOSE)
            self.assertEqual(program['observer_audit_sha256'], audit['observer_audit_sha256'])
        else:
            self.assertEqual(audit['previous'], self.previous)
            self.assertIsNone(audit['program_audit_sha256'])
            self.assertIsNone(audit['observer_audit_sha256'])
        self.assertEqual(self.system.load(), self.expected_os)
        changed = {w.path(f) for f in self.changed} | {self.transaction.receipt, w.path(pair.PANEL_MODULE)}
        if pair.VERIFIER not in self.previous['blueprint']['files']:
            changed.add(w.path(w.paths['recover']))
        after = old.snapshot(w.root)
        for path, entry in self.before.items():
            if path not in changed:
                self.assertEqual(after.get(path), entry, str(path))
        for apply in (False, True):
            value = Revision(w, pair.ROOT).run(apply=apply)
            self.assertEqual(value['status'], 'configured')
            self.assertFalse(value['changed'])
        self.assertFalse(w.recover()['recovered'])
        self.assertEqual(old.snapshot(w.root), after)
        self.assertEqual(self.system.load(), self.expected_os)

    def rejected(self, w):
        before = old.snapshot(w.root)
        for apply in (False, True):
            with self.assertRaises((ValueError, RuntimeError, OSError)):
                Revision(w, pair.ROOT).run(apply=apply)
            self.assertEqual(old.snapshot(w.root), before)

    def test_from_direct_observer_install_and_previous_upgrades(self):
        for layout in old.LAYOUTS:
            for generation in ('direct', 'fresh', 'upgraded', 'legacy'):
                for recovery in old.RECOVERY if generation in ('legacy', 'upgraded') else old.RECOVERY[:1]:
                    with self.subTest(layout=layout, generation=generation, recovery=recovery):
                        w = self.fixture(layout, generation, recovery)
                        self.assertEqual(self.transaction.run(apply=False)['status'], 'compatible')
                        self.assertEqual(old.snapshot(w.root), self.before)
                        self.assertTrue(self.transaction.run(apply=True)['changed'])
                        self.verified(w)
                        # A recovery archive stores the committed ownership
                        # receipt and programs, not sender-local audit files.
                        self.transaction.companion_audit.unlink()
                        self.transaction.program_audit.unlink(missing_ok=True)
                        self.transaction.audit.unlink(missing_ok=True)
                        before = old.snapshot(w.root)
                        self.assertFalse(Revision(w, pair.ROOT).run(apply=True)['changed'])
                        self.assertEqual(old.snapshot(w.root), before)

    def test_old_interrupted_observer_update_still_resumes_to_current_release(self):
        for layout in old.LAYOUTS:
            for checkpoint in ('fenced', 'prior-saved', 'published-observer_recovery.py',
                               'published-native_companions.py',
                               'receipt-committed', 'released'):
                with self.subTest(layout=layout, checkpoint=checkpoint):
                    w = self.fixture(layout, 'legacy', 'vault-646b.py')
                    def stop(name):
                        if name == checkpoint:
                            raise InterruptedError
                    with patch.object(w, 'blueprint', return_value=self.intermediate):
                        with self.assertRaises(InterruptedError):
                            Revision(w, pair.ROOT, stop).run(apply=True)
                    if checkpoint in ('published-native_companions.py', 'receipt-committed', 'released'):
                        self.assertEqual(w.path(pair.PANEL_MODULE).read_bytes(), historical())
                    before = old.snapshot(w.root)
                    result = Revision(w, pair.ROOT).run(apply=False)
                    self.assertEqual(result['status'], 'compatible' if checkpoint == 'released' else 'incomplete')
                    self.assertEqual(old.snapshot(w.root), before)
                    self.assertTrue(Revision(w, pair.ROOT).run(apply=True)['changed'])
                    self.verified(w)

    def test_mixed_foreign_or_replaced_programs_are_never_adopted(self):
        for layout in old.LAYOUTS:
            for name in (*revision.PREVIOUS_PROGRAMS, pair.PANEL_MODULE):
                with self.subTest(layout=layout, name=name):
                    w = self.fixture(layout)
                    # Reject even if the private receipt also claims this file.
                    raw = b'unrecognized program'
                    state = w.load()
                    state['blueprint']['files'][name]['data_b64'] = base64.b64encode(raw).decode('ascii')
                    w.path(name).write_bytes(raw)
                    w.save(state, 'ready')
                    self.rejected(w)
            w = self.fixture(layout)
            name = self.changed[0]
            state = w.load()
            record = self.current['files'][name]
            state['blueprint']['files'][name] = record
            w.path(name).write_bytes(revision.decode(record))
            w.save(state, 'ready')
            self.rejected(w)

    def test_audit_and_order_guards(self):
        for layout in old.LAYOUTS:
            for problem in ('missing-observer', 'foreign-observer', 'program-audit', 'mixed', 'lost-fence'):
                with self.subTest(layout=layout, problem=problem):
                    w = self.fixture(layout, 'upgraded')
                    def stop(name):
                        if name == 'prior-saved':
                            raise InterruptedError
                    with self.assertRaises(InterruptedError):
                        Revision(w, pair.ROOT, stop).run(apply=True)
                    if problem == 'missing-observer':
                        self.transaction.audit.unlink()
                    elif problem == 'foreign-observer':
                        self.transaction.audit.write_bytes(m.encoded({'owner': 'other'}))
                    elif problem == 'program-audit':
                        self.transaction.program_audit.write_bytes(m.encoded({'owner': 'other'}))
                    elif problem == 'mixed':
                        name = self.changed[-1]
                        w.path(name).write_bytes(revision.decode(self.current['files'][name]))
                    else:
                        self.transaction.pending.unlink()
                    self.rejected(w)

    def test_companion_revision_rejects_broken_history(self):
        for layout in old.LAYOUTS:
            for problem in ('observer-parent', 'program-parent', 'program-link', 'observer-link',
                            'prior-verifier', 'lost-fence', 'lost-audit', 'replaced-committed-audit'):
                with self.subTest(layout=layout, problem=problem):
                    w = self.fixture(layout, 'upgraded')
                    self.finish_prior_programs(w)
                    tx = self.transaction
                    if problem in ('lost-audit', 'replaced-committed-audit'):
                        self.assertTrue(tx.run(apply=True)['changed'])
                    else:
                        def stop(name):
                            if name == 'prior-saved':
                                raise InterruptedError
                        with self.assertRaises(InterruptedError):
                            Revision(w, pair.ROOT, stop).run(apply=True)
                        self.assertEqual(m.private(tx.pending)['operation'], revision.COMPANION_PURPOSE)
                    audit = m.private(tx.companion_audit)
                    if problem == 'observer-parent':
                        tx.audit.unlink()
                    elif problem == 'program-parent':
                        tx.program_audit.unlink()
                    elif problem == 'lost-fence':
                        tx.pending.unlink()
                    elif problem == 'lost-audit':
                        tx.companion_audit.unlink()
                    else:
                        if problem in ('program-link', 'observer-link'):
                            audit[problem.split('-')[0] + '_audit_sha256'] = '0' * 64
                        elif problem == 'prior-verifier':
                            audit['previous']['blueprint']['files'][pair.PANEL_MODULE] = self.current['files'][pair.PANEL_MODULE]
                        else:
                            audit['receipt_sha256'] = '0' * 64
                        tx.companion_audit.write_bytes(m.encoded(audit))
                    self.rejected(w)

    def test_busy_service_before_and_during_program_revision(self):
        for layout in old.LAYOUTS:
            w = self.fixture(layout, 'upgraded')
            unit = next(k for k in m.unit_names(layout) if k.endswith('-seal.service'))
            active = {**self.expected_os, 'busy': unit, 'pid': True, 'active_state': 'active'}
            self.system.save(active)
            self.rejected(w)
            self.system.save(self.expected_os)
            def busy(name):
                if name.startswith('published-'):
                    self.system.save(active)
            with self.assertRaisesRegex(RuntimeError, 'busy'):
                Revision(w, pair.ROOT, busy).run(apply=True)
            self.assertTrue(self.transaction.pending.exists())
            self.rejected(w)
            self.system.save(self.expected_os)
            self.assertTrue(Revision(w, pair.ROOT).run(apply=True)['changed'])
            self.verified(w)

    def test_program_and_companion_checkpoints_survive_abrupt_exit(self):
        for layout in old.LAYOUTS:
            trace = []
            sample = self.fixture(layout, 'upgraded')
            Revision(sample, pair.ROOT, trace.append).run(apply=True)
            published = ['published-' + Path(p).parent.name + '-' + Path(p).name for p in self.changed]
            programs = ['fenced', 'prior-saved', *published, 'receipt-committed', 'released']
            companion = ['fenced', 'prior-saved', 'published-pauk-panel-vault-native_companions.py',
                         'receipt-committed', 'released']
            self.assertEqual(trace, programs + companion)

            for purpose, steps in ((revision.PROGRAM_PURPOSE, programs), (revision.COMPANION_PURPOSE, companion)):
                for step in steps:
                    with self.subTest(layout=layout, purpose=purpose, step=step):
                        w = self.fixture(layout, 'upgraded')
                        final = purpose == revision.COMPANION_PURPOSE
                        if final:
                            self.finish_prior_programs(w)

                        def stop(name):
                            if name == step:
                                os._exit(91)

                        pid = os.fork()
                        if not pid:
                            try:
                                # The interrupted second stage uses the historical
                                # release. Resume every case with the new installer.
                                release = nullcontext() if final else patch.object(
                                    w, 'blueprint', return_value=self.preceding)
                                with release:
                                    Revision(w, pair.ROOT, stop).run(apply=True)
                            finally:
                                os._exit(92)
                        _, status = os.waitpid(pid, 0)
                        self.assertEqual(os.waitstatus_to_exitcode(status), 91)
                        self.system = old.System(w.root)
                        w = m.Pair(layout, root=w.root, execute=self.system.execute, account=self.system.account)
                        tx = Revision(w, pair.ROOT)
                        if step != 'released':
                            self.assertEqual(m.private(tx.pending)['operation'], purpose)
                        if not final or step in ('fenced', 'prior-saved'):
                            self.assertEqual(w.path(pair.PANEL_MODULE).read_bytes(), historical())
                        else:
                            self.assertEqual(w.path(pair.PANEL_MODULE).read_bytes(),
                                             revision.decode(self.current['files'][pair.PANEL_MODULE]))
                        before = old.snapshot(w.root)
                        expected = 'incomplete'
                        if step == 'released':
                            expected = 'configured' if final else 'compatible'
                        self.assertEqual(tx.run(apply=False)['status'], expected)
                        self.assertEqual(old.snapshot(w.root), before)
                        self.assertEqual(tx.run(apply=True)['changed'], expected != 'configured')
                        self.verified(w)


if __name__ == '__main__':
    unittest.main(verbosity=2)
