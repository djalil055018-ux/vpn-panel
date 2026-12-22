"""Read-only file prerequisites for native subscription activity 0.2.0.

Run under the installer's source-backup lock. Its durable operation marker
belongs to that caller, including on resume. This module never starts or
stops services, uses the network, or treats a local receipt as proof that
the opposite host has restored a backup. Run receiver_proof on the commerce
host and compare its output over a trusted operator channel.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import stat
from types import SimpleNamespace


SUPPORT = Path(__file__).resolve().parent
RELEASE = SUPPORT.parents[2]


def _module(name):
    spec = importlib.util.spec_from_file_location('observer_' + name, SUPPORT / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


native = _module('native_backup_install')
health = _module('backup_health_setup')
vault = _module('vault_pair')


class PrerequisiteError(RuntimeError):
    """Fixed diagnostic only. Never copy input data into messages."""


def _require(condition, message):
    if not condition:
        raise PrerequisiteError(message)


def _present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _root(root):
    root = Path(root)
    _require(root.is_absolute() and root.resolve() == root, 'Expected a canonical installation root')
    vault.parents(root)
    return root


def _file(root, logical):
    return root / Path(logical).relative_to('/')


class _Native(native.Install):
    """Check original logical file names even in a detached filesystem."""

    def __init__(self, root):
        self.root = root
        # The revision lookup tests existence directly. Both receipt paths
        # therefore point at their physical location, unlike archived names.
        super().__init__(SimpleNamespace(safe_parents=vault.parents), SUPPORT,
                         paths={'state': _file(root, native.DEFAULTS['state'])})

    def read(self, path):
        if path not in (self.paths['state'], self.revision_path):
            path = _file(self.root, path)
        return super().read(path)

    def existing(self, path):
        return self.record(path) if _present(_file(self.root, path)) else None


def _local(root):
    worker = _Native(root)
    base_path = worker.paths['state']
    raw, meta = vault.read(base_path)
    base = json.loads(raw, object_pairs_hook=vault.unique)
    _require(meta == {'uid': 0, 'gid': 0, 'mode': 0o600}
             and base['phase'] == 'ready' and base['variant'] == 'public',
             'Finish the native public backup installation before enabling activity')
    current = worker.transaction()
    _require(current['phase'] == 'ready' and current['variant'] == 'public'
             and worker.matches_release(current),
             'Upgrade native backups to the four-file release with activity recovery 0.2.0')
    worker.verify_side(current, 'new')
    _require(worker.read(base_path)[0] == raw, 'Native backup receipt changed during the check')
    return vault.digest(raw), base['revision']


def _health_blueprint(anchor):
    # Generate the expected *installed* paths. The actual reads below are
    # rooted independently, so none of the setup or repair methods can run.
    source = SimpleNamespace(layout='native', paths=health.defaults('native'), support=SUPPORT,
                             safety=SimpleNamespace(read_file=lambda path: vault.read(path)[0]))
    return health.Setup.blueprint(source, anchor)


def _health(root, revision):
    paths = health.defaults('native')
    state = vault.private(_file(root, paths['state']))
    anchor = state['blueprint']['anchor']
    _require(type(state['schema']) is int and state['schema'] == 1
             and state['purpose'] == health.PURPOSE and state['phase'] == 'ready'
             and re.fullmatch(r'[0-9a-f]{48}', state['nonce'])
             and set(anchor) == {'controller_sha256', 'native_backup_revision',
                                 'database_container_id', 'database_image_id', 'database'}
             and anchor['native_backup_revision'] == revision and anchor['database']
             and re.fullmatch(r'[0-9a-f]{64}', anchor['database_container_id'])
             and re.fullmatch(r'sha256:[0-9a-f]{64}', anchor['database_image_id'])
             and anchor['controller_sha256'] == vault.digest(vault.read(
                 _file(root, '/opt/vpn-platform/bin/control-plane'), 32 << 20)[0]),
             'Backup monitoring must be ready and bound to this native installation')
    expected = _health_blueprint(anchor)
    # Resolve exact factory and upgraded generations without changing the paired anchor.
    upgrade_path = _file(root, health.update_path(paths))
    target = health.transition(paths, expected, state)
    if _present(upgrade_path):
        _require(target is not None, 'Unexpected monitoring update receipt')
        source = vault.read(_file(root, paths['state']))[0]
        health.validate_update(vault.private(upgrade_path), health.binding(paths, target, source, state))
        expected = target
    else:
        expected = state['blueprint']
    for key, mode in [('code', 0o700), ('output', 0o755)]:
        path = _file(root, paths[key])
        vault.parents(path)
        _require(stat.S_IMODE(path.stat().st_mode) == mode
                 and vault.private(path / '.pauk-owner.json') == {
                     'purpose': health.DIRECTORY_PURPOSE, 'nonce': state['nonce'], 'path': str(paths[key])},
                 'Backup monitoring directory is not owned by this installation')
    reader = vault.Pair('native', root=root)
    for logical, record in expected['files'].items():
        reader.verify_file(logical, record)
    for key in ('timer', 'unit'):
        _require(not _present(_file(root, str(paths[key]) + '.d')), 'Backup monitoring unit has overrides')
    return vault.digest(vault.read(_file(root, paths['config']))[0]), anchor


def _paired(worker):
    if _present(worker.path(worker.paths['journal'])):
        return True
    # A prepared public bundle alone does not configure a destination. Any
    # published pair directory, unit or helper does require a complete receipt.
    indicators = vault.allowed_files(worker.layout) | set(worker.directory_spec())
    indicators.update('/etc/systemd/system/' + name + '.d' for name in vault.unit_names(worker.layout))
    _require(not any(_present(worker.path(name)) for name in sorted(indicators)),
             'Existing vault files lack a complete pairing receipt. Preserve them and finish the vault transition')
    return False


def _pair(worker, anchor=None):
    state = worker.load()
    plan = state['blueprint']
    _require(state['phase'] == 'ready' and state['ready_at'], 'Finish the vault configuration first')
    _require(set(plan['files']) == vault.allowed_files(worker.layout),
             'This older vault cannot verify subscription activity 0.2.0. Update the vault pair first')
    _require(anchor is None or plan['anchor'] == anchor, 'Vault and backup monitoring use different sources')
    own = plan['own']
    peer = plan['peer']
    other = 'commerce' if worker.layout == 'native' else 'native'
    own_bundle = worker.paths['prepared'] / 'peer.json'
    _require(own == vault.private(worker.path(own_bundle))['payload']
             and own['source_anchor_sha256'] == vault.digest(vault.encoded(plan['anchor']))
             and peer['payload']['layout'] == other, 'Vault source or peer binding changed')
    # Recreate all 35 records from the current release and the pinned sources,
    # then compare both the receipt and actual installed bytes and modes.
    expected = worker.blueprint(own, peer, plan['anchor'], RELEASE)
    _require(plan == expected, 'Vault program or source changed. Complete its explicit update first')
    for logical, record in expected['files'].items():
        worker.verify_file(logical, record)
    for logical, record in expected['directories'].items():
        if record[1:] == ['root', 'root']:
            worker.directory(logical, record, state, create=False)
    for name in vault.unit_names(worker.layout):
        _require(not _present(worker.path('/etc/systemd/system/' + name + '.d')),
                 'Vault unit has an unsupported override')

    # The two signed public exports are already pinned by the pair installer.
    # Each host has its own file digest and the other host's accepted digest.
    # Bind the result to both in canonical role order and to the exact programs.
    bundles = {worker.layout: plan['source_files'][str(own_bundle)], other: peer['bundle_sha256']}
    _require(bundles['native'] != bundles['commerce'], 'Expected two distinct backup peers')
    programs = {path: vault.digest(vault.encoded(record)) for path, record in expected['files'].items()
                if path.startswith('/usr/local/share/pauk-')}
    proof = vault.digest(vault.encoded({'purpose': 'pauk-observer-vault-capability-0.2.0',
                                        'bundles': bundles, 'programs': programs}))
    raw, _ = vault.read(worker.path(worker.paths['journal']))
    _require(json.loads(raw, object_pairs_hook=vault.unique) == state, 'Vault receipt changed during the check')
    return vault.digest(raw), proof


def receiver_proof(root=Path('/')):
    """Return a shareable digest from the commerce receiver's matching files."""
    try:
        worker = vault.Pair('commerce', root=_root(root))
        _require(_paired(worker), 'Configure the commerce vault receiver before requesting its proof')
        return _pair(worker)[1]
    except PrerequisiteError:
        raise
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, SyntaxError):
        raise PrerequisiteError('Cannot confirm the installed commerce vault verifier for activity 0.2.0') from None


def check(root=Path('/'), receiver_sha256=None):
    """Verify local installation and, when paired, compare the operator digest.

    The first two fields identify stable native inputs. The pair receipt and
    its capability digest can change independently of the observer install.
    """
    try:
        root = _root(root)
        native_sha, revision = _local(root)
        health_sha, anchor = _health(root, revision)
        worker = vault.Pair('native', root=root)
        pair_sha, receiver = None, None
        if _paired(worker):
            pair_sha, receiver = _pair(worker, anchor)
            _require(receiver == receiver_sha256,
                     'Supply the matching activity receiver SHA256 from the paired commerce host')
        else:
            _require(receiver_sha256 is None, 'The receiver proof does not belong to a configured native vault')
        return {'native_sha256': native_sha, 'health_sha256': health_sha,
                'vault_sha256': pair_sha, 'receiver_sha256': receiver}
    except PrerequisiteError:
        raise
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, SyntaxError):
        raise PrerequisiteError('Cannot confirm native backup, monitoring or vault files for activity 0.2.0') from None
