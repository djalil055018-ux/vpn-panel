#!/usr/bin/env python3
"""Exercise the native observer transaction on a private Linux filesystem.

Only the host and Nginx are simulated. The actual installer writes receipts,
publishes the shipped code, initializes empty directories, checks backup
membership and recovers after a child process exits without unwinding.
"""
import base64
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest

DIST = Path(__file__).resolve().parents[1] / 'distribution/0.12.113'
SUPPORT = DIST / 'support'
SCRATCH = Path(os.environ.get('PAUK_TEST_BASE', '/var/lib/pauk-observer-tests'))


def module(name):
    spec = importlib.util.spec_from_file_location('fixture_' + name, SUPPORT / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


setup = module('observer_setup')
layout = module('observer_layout')
recovery = module('observer_recovery')
rename_new = module('commerce_backup_setup').rename_new
BEFORE = b'# Original synthetic site\n'
AFTER = BEFORE + b'# Subscription activity\n'
FOREIGN = b'# Owner edit during installation\n'
KEY = 'k' * 64
BINDING = SimpleNamespace(tenant='00000000-0000-4000-8000-000000000022',
                          key=KEY, sha256='d' * 64, panel_origin='https://panel.example.test',
                          subscription_host='profiles.example.test')
PROOF = dict(native_sha256='1' * 64, health_sha256='2' * 64, vault_sha256=None, receiver_sha256=None)
PAIRED = dict(PROOF, vault_sha256='3' * 64, receiver_sha256='4' * 64)
REVISED = dict(PAIRED, vault_sha256='5' * 64, receiver_sha256='6' * 64)


def write(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def snapshot(root):
    """Fingerprint private test files, including inode changes and link targets."""
    result = {}
    for path in root.rglob('*'):
        s = path.lstat()
        if stat.S_ISLNK(s.st_mode):
            data = os.readlink(path)
        elif stat.S_ISREG(s.st_mode):
            data = sha256(path.read_bytes()).hexdigest()
        else:
            data = None
        result[str(path.relative_to(root))] = (s.st_ino, s.st_ctime_ns, s.st_mode, s.st_uid, s.st_gid, data)
    return result


class DetachedLayout:
    def __init__(self, root):
        self.root = root

    def __getattr__(self, name):
        return getattr(layout, name)

    def files(self, *args):
        records = layout.files(*args)
        # Match the physical paths verified by observer_recovery.configuration
        # while retaining the real systemd, code and environment bytes.
        config = json.loads(records[layout.CONFIG][0])
        for name in ('data_directory', 'map_directory', 'log_directory'):
            config[name] = str(self.root / config[name].lstrip('/'))
        records[layout.CONFIG] = ((json.dumps(config, sort_keys=True) + '\n').encode(), 0o644)
        return records


class Proxy:
    RELAY = layout.ENV.parent / 'nginx-relay.conf'

    @staticmethod
    def render(original, origin, *, current_host):
        if (original, origin, current_host) != (BEFORE, BINDING.panel_origin, BINDING.subscription_host):
            raise ValueError('Wrong simulated site or origins')
        return AFTER

    @staticmethod
    def relay(key):
        return ('# Private simulated relay\n' + key + '\n').encode()


class Host:
    """Persist simulated service state outside the interpreter across os._exit."""
    def __init__(self, root):
        self.root = root
        self.site = root / setup.SITE.relative_to('/')
        self.runtime = root / 'mock-host.json'
        self.active_site = root / 'mock-active-site'
        self.database = root / recovery.DATABASE
        self.log = root / recovery.LOGS / 'events.log'
        self.fail = None
        self.calls = []

    def preflight(self):
        self.calls.append('preflight')

    def identities(self):
        self.calls.append('identities')

    def account(self):
        return SimpleNamespace(pw_uid=65534, pw_gid=65534)

    def enable_log_reopen(self):
        self.calls.append('reopen')

    def resume_activation(self):
        self.calls.append('resume_activation')

    def start(self, binding):
        self.calls.append('start')
        if not self.runtime.exists():
            if self.database.exists() or self.log.read_bytes():
                raise RuntimeError('Existing application state must not be overwritten')
            write(self.database, b'synthetic history\n', 0o640)
            os.chown(self.database, 65534, 65534)
            self.log.write_bytes(b'pending event\n')
            write(self.runtime, b'{"observer":true,"timer":true}')
        self.verify(binding, require_active=True)

    def verify(self, binding, *, require_active):
        self.calls.append('verify')
        state = json.loads(self.runtime.read_bytes())
        if require_active and not all(state.values()):
            raise RuntimeError('Service paused')
        if not self.database.read_bytes().startswith(b'synthetic history\n'):
            raise RuntimeError('Unexpected history')
        if not self.log.read_bytes().startswith(b'pending event\n'):
            raise RuntimeError('Missing pending events')
        return state

    def reload(self):
        self.calls.append('reload')
        if self.fail == 'reload':
            self.fail = None
            raise RuntimeError('Simulated reload failure')
        write(self.active_site, self.site.read_bytes())

    def test_route(self, binding):
        self.calls.append('test_route')
        if self.active_site.read_bytes() != AFTER:
            raise AssertionError('The route was tested before activating the site')
        if self.fail == 'edit':
            self.site.write_bytes(FOREIGN)
        if self.fail in ('route', 'edit'):
            raise RuntimeError('Simulated route failure')


class Fixture:
    def __init__(self, root):
        self.root = root
        self.host = Host(root)
        self.worker = setup.Setup(source=DIST / 'observer', layout=DetachedLayout(root),
                                  nginx=Proxy, recovery=recovery, host=self.host,
                                  rename_new=rename_new, root=root)

    def initialize(self):
        write(self.worker.site, BEFORE, 0o644)
        write(self.host.active_site, BEFORE)
        link = self.worker.path(setup.LINK)
        link.parent.mkdir(parents=True)
        link.symlink_to('../sites-available/pauk-platform')
        write(self.root / recovery.INSTALLED, (SUPPORT / 'observer_recovery.py').read_bytes())
        write(self.root / 'etc/vpn-platform/web.env', b'OWNER_SETTING=preserved\n')
        write(self.root / 'var/lib/vpn-platform/synthetic-customers', b'original customer\n')
        (self.root / 'usr/local/share').mkdir()
        (self.root / 'etc/systemd/system').mkdir(parents=True)

    def apply(self, *, install=True, proof=PROOF, binding=BINDING):
        return self.worker.apply(binding, proof, install=install)


class Stopped(Exception):
    pass


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Requires isolated Linux root')
class SetupTests(unittest.TestCase):
    def fresh(self):
        temp = tempfile.TemporaryDirectory(prefix='setup-', dir=SCRATCH)
        self.addCleanup(temp.cleanup)
        result = Fixture(Path(temp.name))
        result.initialize()
        return result

    def stopped(self, stage, *, proof=PROOF):
        f = self.fresh()

        def stop(here):
            if here == stage:
                raise Stopped()

        f.worker.checkpoint = stop
        with self.assertRaises(Stopped):
            f.apply(proof=proof)
        return Fixture(f.root)

    def ready(self, f, nonce=None):
        receipt = f.worker.receipt()
        self.assertEqual(receipt['phase'], 'ready')
        if nonce is not None:
            self.assertEqual(receipt['nonce'], nonce)
        self.assertEqual(receipt['binding_sha256'], BINDING.sha256)
        self.assertEqual(base64.b64decode(receipt['site_before']), BEFORE)
        self.assertEqual(receipt['site_sha256'], sha256(AFTER).hexdigest())
        self.assertEqual(f.worker.check_site(), (AFTER, 0o644))
        self.assertEqual(f.host.active_site.read_bytes(), AFTER)
        self.assertFalse(os.path.lexists(f.worker.pending))
        self.assertFalse(list(f.root.rglob('.pauk-activity-*')))
        self.assertEqual(f.worker.state.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(KEY.encode(), f.worker.state.read_bytes())
        self.assertNotIn(KEY.encode(), f.worker.site.read_bytes())
        self.assertTrue(recovery.inputs(f.root))
        _, cfg = recovery.configuration(f.root)
        self.assertEqual(cfg['nonce'], receipt['nonce'])
        self.assertEqual(cfg['key_sha256'], sha256(KEY.encode()).hexdigest())
        marker = json.loads((f.root / recovery.MAP / '.pauk-owner.json').read_bytes())
        self.assertEqual(marker['nonce'], receipt['nonce'])
        for name, (digest, mode) in receipt['files'].items():
            data, actual = f.worker.metadata(f.worker.path(Path(name)))
            self.assertEqual((sha256(data).hexdigest(), actual), (digest, mode))
        self.assertEqual((f.root / 'etc/vpn-platform/web.env').read_bytes(), b'OWNER_SETTING=preserved\n')

    def assert_preserved_after_refusal(self, f, **args):
        before = snapshot(f.root)
        with self.assertRaises((RuntimeError, ValueError, OSError)):
            f.apply(**args)
        self.assertEqual(before, snapshot(f.root))

    def test_check_install_repeat_and_manual_pauses(self):
        f = self.fresh()
        before = snapshot(f.root)
        self.assertEqual(f.apply(install=False), {'status': 'compatible', 'phase': 'absent', 'changed': False})
        self.assertEqual(before, snapshot(f.root))
        result = f.apply()
        self.assertTrue(result['changed'] and result['observer_active'] and result['timer_active'])
        self.assertFalse(result['paired'] or result['remote_verified'])
        self.ready(f)
        for observer, timer in ((True, True), (True, False), (False, True), (False, False)):
            write(f.host.runtime, json.dumps(dict(observer=observer, timer=timer)).encode())
            f.host.calls.clear()
            before = snapshot(f.root)
            for install in (False, True):
                result = f.apply(install=install)
                self.assertEqual(result['status'], 'ready')
                self.assertEqual((result['observer_active'], result['timer_active']), (observer, timer))
                self.assertFalse(result['changed'])
            self.assertEqual(f.host.calls, ['verify', 'verify'])
            self.assertEqual(before, snapshot(f.root))

    def test_every_checkpoint_survives_real_hard_exit(self):
        sample = self.fresh()
        stages = []
        sample.worker.checkpoint = stages.append
        sample.apply()
        receipt = sample.worker.receipt()
        # The history branch is exercised by test-observer-legacy-import.py.
        expected = {'receipt-' + phase for phase in setup.PHASES if phase != 'history'}
        expected.update('published-' + Path(name).name for name in receipt['files'])
        expected.update({'marker-created', 'accounts-ready', 'empty-directories', 'services-started',
                         'site-written', 'site-reloaded', 'marker-removed'})
        self.assertTrue(expected.issubset(stages))
        exits = 0
        for index, stage in enumerate(stages):
            with self.subTest(stage=stage):
                f = self.fresh()
                pid = os.fork()
                if pid == 0:
                    seen = []

                    def crash(here):
                        seen.append(here)
                        if len(seen) == index + 1 and seen == stages[:index+1]:
                            os._exit(91)

                    try:
                        f.worker.checkpoint = crash
                        f.apply()
                    except BaseException:
                        os._exit(92)
                    os._exit(93)
                self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 91)
                exits += 1
                resumed = Fixture(f.root)
                nonce = resumed.worker.receipt()['nonce']
                saved = resumed.root / 'var/lib/vpn-platform/synthetic-customers'
                with saved.open('ab') as stream:
                    stream.write(b'new client while interrupted\n')
                history = {}
                if resumed.host.runtime.exists():
                    for path in (resumed.host.database, resumed.host.log):
                        with path.open('ab') as stream:
                            stream.write(b'collected while interrupted\n')
                        history[path] = (path.stat().st_ino, path.read_bytes())
                before = snapshot(resumed.root)
                check = resumed.apply(install=False)
                self.assertEqual(check['status'], 'ready' if stage == 'marker-removed' else 'incomplete')
                self.assertEqual(snapshot(resumed.root), before)
                result = resumed.apply()
                self.assertEqual(result['status'], 'ready')
                self.assertEqual(result['changed'], stage != 'marker-removed')
                self.ready(resumed, nonce)
                self.assertEqual(saved.read_bytes(), b'original customer\nnew client while interrupted\n')
                for path, pair in history.items():
                    self.assertEqual((path.stat().st_ino, path.read_bytes()), pair)
                after = snapshot(resumed.root)
                self.assertFalse(resumed.apply()['changed'])
                self.assertEqual(snapshot(resumed.root), after)
        self.assertEqual(exits, len(stages))
        print('Observer setup verified hard process exits:', exits, flush=True)

    def test_proxy_failure_restores_old_site_and_retries_with_same_history(self):
        for fault in ('reload', 'route'):
            with self.subTest(fault=fault):
                f = self.fresh()
                f.host.fail = fault
                with self.assertRaisesRegex(RuntimeError, 'Simulated'):
                    f.apply()
                doc = f.worker.receipt()
                self.assertEqual(doc['phase'], 'proxy')
                self.assertEqual(f.worker.pending.read_bytes(), f.worker.marker(doc))
                self.assertEqual(f.worker.check_site(), (BEFORE, 0o644))
                self.assertEqual(f.host.active_site.read_bytes(), BEFORE)
                self.assertEqual(f.host.calls.count('reload'), 2)
                history = (f.host.database.read_bytes(), f.host.log.read_bytes())
                retry = Fixture(f.root)
                self.assertTrue(retry.apply()['changed'])
                self.assertNotIn('start', retry.host.calls)
                self.assertEqual(history, (retry.host.database.read_bytes(), retry.host.log.read_bytes()))
                self.ready(retry, doc['nonce'])

    def test_owner_edit_during_route_check_blocks_rollback_and_retry(self):
        f = self.fresh()
        f.host.fail = 'edit'
        with self.assertRaisesRegex(RuntimeError, 'Simulated'):
            f.apply()
        self.assertEqual(f.worker.site.read_bytes(), FOREIGN)
        self.assertEqual(f.host.calls.count('reload'), 1)
        retry = Fixture(f.root)
        self.assert_preserved_after_refusal(retry)
        retry.worker.site.write_bytes(BEFORE)
        self.assertTrue(retry.apply()['changed'])
        self.ready(retry)

    def test_foreign_pending_or_missing_marker_is_never_recreated(self):
        f = self.stopped('receipt-files')
        marker = f.worker.pending.read_bytes()
        f.worker.pending.write_bytes(FOREIGN)
        self.assert_preserved_after_refusal(f)
        f.worker.pending.unlink()
        self.assert_preserved_after_refusal(f)
        write(f.worker.pending, marker)
        self.assertTrue(f.apply()['changed'])
        self.ready(f)

    def test_preexisting_data_and_legacy_installations_untouched(self):
        for logical in (layout.ENV, layout.STATE / 'activity.sqlite3', Proxy.RELAY, setup.PENDING,
                        *(Path('/') / name for name in setup.LEGACY)):
            with self.subTest(name=logical.name):
                f = self.fresh()
                write(f.worker.path(logical), FOREIGN)
                self.assert_preserved_after_refusal(f)
                self.assertFalse(f.worker.state.exists())

    def test_ownership_before_publish_and_concurrent_destination(self):
        f = self.stopped('receipt-files')
        target = f.worker.path(layout.CODE / layout.FILES[0])
        replace = f.worker.rename_new

        def concurrent(source, destination):
            if destination == target:
                write(target, FOREIGN, 0o644)
            replace(source, destination)

        f.worker.rename_new = concurrent
        with self.assertRaises(FileExistsError):
            f.apply()
        self.assertEqual(target.read_bytes(), FOREIGN)
        self.assertFalse(list(f.root.rglob('.pauk-activity-*')))
        retry = Fixture(f.root)
        self.assert_preserved_after_refusal(retry)
        target.unlink()
        retry.apply()
        self.ready(retry)

    def test_new_events_in_stopped_directories_prevent_reinitialization(self):
        f = self.stopped('empty-directories')
        f.host.log.write_bytes(b'owner event must survive\n')
        self.assert_preserved_after_refusal(f)
        self.assertFalse(f.host.database.exists())

    def test_ready_program_and_activation_link_changes_preserved(self):
        f = self.fresh()
        f.apply()
        target = f.worker.path(layout.CODE / 'service.py')
        original = target.read_bytes()
        target.write_bytes(FOREIGN)
        self.assert_preserved_after_refusal(f)
        target.unlink()
        self.assert_preserved_after_refusal(f)
        write(target, original, 0o644)
        link = f.worker.path(setup.LINK)
        link.unlink()
        link.symlink_to('../sites-available/other')
        self.assert_preserved_after_refusal(f)
        link.unlink()
        link.symlink_to('../sites-available/pauk-platform')
        self.assertFalse(f.apply()['changed'])

    def test_durable_binding_proof_and_later_vault_enrollment(self):
        f = self.stopped('receipt-services')
        self.assert_preserved_after_refusal(f, proof=PAIRED)
        different = SimpleNamespace(**(vars(BINDING) | {'sha256': 'c' * 64}))
        self.assert_preserved_after_refusal(f, binding=different)
        f.apply()
        before = snapshot(f.root)
        result = f.apply(proof=PAIRED)
        self.assertTrue(result['paired'])
        self.assertFalse(result['remote_verified'] or result['changed'])
        self.assertEqual(before, snapshot(f.root))
        self.assert_preserved_after_refusal(f, proof=dict(PROOF, health_sha256='e' * 64))
        self.assert_preserved_after_refusal(f, proof=dict(PROOF, native_sha256='e' * 64))
        self.assert_preserved_after_refusal(f, binding=different)

    def receiver_path(self, f):
        self.assertEqual(setup.RECEIVER, Path('/etc/vpn-platform/observer-v2-receiver.json'))
        return f.worker.path(setup.RECEIVER)

    def receiver_bytes(self, doc, proof):
        return setup.encode({'schema': 1, 'purpose': 'pauk-observer-receiver-v1',
                             'installation_sha256': sha256(setup.encode(doc)).hexdigest(),
                             'vault_sha256': proof['vault_sha256'],
                             'receiver_sha256': proof['receiver_sha256']})

    def assert_receiver_refused(self, f, doc):
        before = snapshot(f.root)
        with self.assertRaises((RuntimeError, ValueError, OSError)):
            f.worker.receiver(doc)
        self.assertEqual(snapshot(f.root), before)

    def assert_renewal_refused(self, f, doc, proof, previous):
        before = snapshot(f.root)
        with self.assertRaises((RuntimeError, ValueError, OSError)):
            f.worker.renew_receiver(doc, proof, previous)
        self.assertEqual(snapshot(f.root), before)

    def test_receiver_enrollment_then_revision_preserves_installation_and_pauses(self):
        f = self.fresh()
        self.assertEqual(f.worker.receiver(None), (None, None))
        f.apply()
        doc = f.worker.receipt()
        self.assertEqual(f.worker.receiver(doc), (None, None))
        path = self.receiver_path(f)
        write(f.host.runtime, b'{"observer":false,"timer":false}')
        initial = snapshot(f.root)
        previous = None
        for proof in (PAIRED, REVISED, dict(REVISED, vault_sha256='7' * 64)):
            with self.subTest(receiver=proof['receiver_sha256'], vault=proof['vault_sha256']):
                # The CLI validates the effective pair first. The installation
                # check must neither update proof bytes nor resume schedules.
                before = snapshot(f.root)
                result = f.apply(install=False, proof=proof)
                self.assertTrue(result['paired'])
                self.assertFalse(result['changed'] or result['observer_active'] or result['timer_active'])
                self.assertEqual(snapshot(f.root), before)
                f.host.calls.clear()
                self.assertIs(f.worker.renew_receiver(doc, proof, previous), True)
                self.assertEqual(f.host.calls, [])
                raw = self.receiver_bytes(doc, proof)
                self.assertEqual(f.worker.metadata(path), (raw, 0o600))
                self.assertEqual(f.worker.state.read_bytes(), setup.encode(doc))
                f = Fixture(f.root)
                self.assertEqual(f.worker.receiver(f.worker.receipt()), (proof['receiver_sha256'], raw))
                stable = snapshot(f.root)
                self.assertIs(f.worker.renew_receiver(doc, proof, raw), False)
                self.assertEqual(snapshot(f.root), stable)
                previous = raw
        # The directory containing the new file necessarily changes ctime.
        after = snapshot(f.root)
        del after[str(path.relative_to(f.root))]
        parent = str(path.parent.relative_to(f.root))
        del initial[parent], after[parent]
        self.assertEqual(after, initial)
        self.ready(f, doc['nonce'])

    def test_original_paired_proof_requires_no_sidecar_until_revision(self):
        f = self.fresh()
        f.apply(proof=PAIRED)
        doc = f.worker.receipt()
        before = snapshot(f.root)
        self.assertEqual(f.worker.receiver(doc), (PAIRED['receiver_sha256'], None))
        self.assertIs(f.worker.renew_receiver(doc, PAIRED, None), False)
        self.assertFalse(self.receiver_path(f).exists())
        self.assertEqual(snapshot(f.root), before)
        self.assertIs(f.worker.renew_receiver(doc, REVISED, None), True)
        self.assertEqual(f.worker.receiver(doc), (REVISED['receiver_sha256'], self.receiver_bytes(doc, REVISED)))
        self.assertEqual(f.worker.receipt(), doc)

    def test_receiver_renewal_rejects_stopped_and_pending_installations(self):
        for stage in ('receipt-prepared', 'receipt-services', 'receipt-ready'):
            with self.subTest(stage=stage):
                f = self.stopped(stage, proof=PAIRED)
                doc = f.worker.receipt()
                self.assertEqual(f.worker.receiver(doc), (PAIRED['receiver_sha256'], None))
                self.assert_renewal_refused(f, doc, REVISED, None)
                raw = self.receiver_bytes(doc, REVISED)
                write(self.receiver_path(f), raw)
                self.assert_receiver_refused(f, doc)
                self.assert_renewal_refused(f, doc, PAIRED, raw)

    def test_changed_or_removed_install_receipt_and_orphan_overlay(self):
        f = self.fresh()
        f.apply()
        doc = f.worker.receipt()
        state = f.worker.state
        changed = dict(doc, binding_sha256='e' * 64)
        self.assert_renewal_refused(f, changed, PAIRED, None)
        write(state, setup.encode(changed))
        self.assert_renewal_refused(f, doc, PAIRED, None)
        state.unlink()
        self.assert_renewal_refused(f, doc, PAIRED, None)
        write(self.receiver_path(f), self.receiver_bytes(doc, PAIRED))
        self.assert_receiver_refused(f, None)
        write(state, setup.encode(changed))
        self.assert_receiver_refused(f, f.worker.receipt())

    def test_foreign_or_malformed_receiver_is_never_replaced(self):
        f = self.fresh()
        f.apply()
        doc = f.worker.receipt()
        path = self.receiver_path(f)
        valid = self.receiver_bytes(doc, PAIRED)
        value = json.loads(valid)
        damaged = [b'{', b'null\n', valid + b'\n', b'{"schema":1,' + valid[1:]]
        for attrs in (dict(schema=2), dict(purpose='foreign'), dict(installation_sha256='a' * 64),
                      dict(vault_sha256=None), dict(receiver_sha256='A' * 64), dict(extra=True)):
            damaged.append(setup.encode({**value, **attrs}))
        damaged.append(setup.encode({k: v for k, v in value.items() if k != 'receiver_sha256'}))
        for index, raw in enumerate(damaged):
            with self.subTest(case=index):
                write(path, raw)
                self.assert_receiver_refused(f, doc)
                self.assert_renewal_refused(f, doc, REVISED, raw)
        write(path, valid, 0o644)
        self.assert_receiver_refused(f, doc)
        self.assert_renewal_refused(f, doc, REVISED, valid)
        path.unlink()
        path.symlink_to(f.worker.state)
        self.assert_receiver_refused(f, doc)
        self.assert_renewal_refused(f, doc, REVISED, valid)

    def test_renewal_rejects_unpaired_invalid_or_changed_native_proof(self):
        f = self.fresh()
        f.apply(proof=PAIRED)
        doc = f.worker.receipt()
        for attrs in (dict(native_sha256='e' * 64), dict(health_sha256='e' * 64),
                      dict(vault_sha256=None), dict(receiver_sha256=None),
                      dict(vault_sha256='a' * 63), dict(receiver_sha256='z' * 64)):
            with self.subTest(field=next(iter(attrs))):
                self.assert_renewal_refused(f, doc, {**REVISED, **attrs}, None)
        self.assert_renewal_refused(f, doc, PROOF, None)

    def test_stale_receiver_snapshot_cannot_overwrite_a_newer_proof_or_recreate_removal(self):
        f = self.fresh()
        f.apply()
        doc = f.worker.receipt()
        self.assertIs(f.worker.renew_receiver(doc, PAIRED, None), True)
        _, original = f.worker.receiver(doc)
        self.assert_renewal_refused(f, doc, REVISED, None)
        self.assertIs(f.worker.renew_receiver(doc, REVISED, original), True)
        _, current = f.worker.receiver(doc)
        self.assert_renewal_refused(f, doc, PAIRED, original)
        self.receiver_path(f).unlink()
        self.assert_renewal_refused(f, doc, PAIRED, current)

    def test_concurrent_receiver_creation_preserves_the_other_writer(self):
        f = self.fresh()
        f.apply()
        doc = f.worker.receipt()
        path = self.receiver_path(f)
        publish_new = f.worker.rename_new

        def concurrent(source, destination):
            self.assertEqual(destination, path)
            write(path, FOREIGN)
            publish_new(source, destination)

        f.worker.rename_new = concurrent
        with self.assertRaises((FileExistsError, setup.Incompatible)):
            f.worker.renew_receiver(doc, PAIRED, None)
        self.assertEqual(path.read_bytes(), FOREIGN)
        self.assertEqual(f.worker.receipt(), doc)
        self.assertFalse(list(f.root.rglob('.pauk-activity-*')))

    def test_concurrent_receiver_replacement_is_preserved_before_publication(self):
        f = self.fresh()
        f.apply()
        doc = f.worker.receipt()
        self.assertIs(f.worker.renew_receiver(doc, PAIRED, None), True)
        path = self.receiver_path(f)
        _, original = f.worker.receiver(doc)
        other = self.receiver_bytes(doc, dict(REVISED, vault_sha256='7' * 64))
        publish = f.worker.publish

        def concurrent(target, raw, mode, *, previous=None):
            self.assertEqual(target, path)
            self.assertEqual(previous, original)
            write(path, other)
            publish(target, raw, mode, previous=previous)

        f.worker.publish = concurrent
        with self.assertRaises(setup.Incompatible):
            f.worker.renew_receiver(doc, REVISED, original)
        self.assertEqual(path.read_bytes(), other)
        self.assertEqual(f.worker.receipt(), doc)
        self.assertFalse(list(f.root.rglob('.pauk-activity-*')))


if __name__ == '__main__':
    unittest.main(verbosity=2)
