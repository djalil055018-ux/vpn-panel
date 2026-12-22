"""Read the native shop binding without changing the shop or its web server."""
from dataclasses import dataclass, field
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class Shop:
    panel_origin: str
    subscription_origin: str
    commerce_origin: str
    binding_sha256: str
    private: bytes = field(repr=False)
    site: bytes = field(repr=False)
    mode: int
    saved_mode: int


def _require(ok):
    if not ok:
        raise ValueError('Inconsistent native shop installation')


def _sha(data):
    return sha256(data).hexdigest()


def _json(raw):
    # All four native documents are written by safety.atomic_json.
    doc = json.loads(raw)
    _require(isinstance(doc, dict) and (json.dumps(doc, sort_keys=True, indent=2) + '\n').encode() == raw)
    return doc


def _entry(safety, root, name, mode, *, metadata_only=False, gid=0):
    path = root / Path(name).as_posix().lstrip('/')
    safety.safe_parents(path.parent)
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == gid
             and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode)
    if metadata_only:
        return mode
    data = safety.read_file(path)
    _require(len(data) == info.st_size and path.lstat().st_ctime_ns == info.st_ctime_ns)
    return data


def _environment(config, state, raw):
    _require(_sha(raw) == state['environment_sha256'])
    env = dict(line.split('=', 1) for line in raw.decode().removesuffix('\n').split('\n'))
    _require(config.env_bytes(env) == raw)
    values = {k: v for k, v in env.items() if k not in config.RESERVED}
    _require(config.validate_input(values) == values)
    for key in config.GENERATED | config.PAIRED:
        _require(re.fullmatch(r'[A-Za-z0-9_-]{43,128}', env[key]))
    _require(env['VPN_PROVIDER'] == 'platform' and env['WEB_BIND_HOST'] == '0.0.0.0'
             and env['WEB_PORT'] == '8088' and env['VPN_PLATFORM_BASE_URL'] == state['panel_origin']
             and env['PUBLIC_BASE_URL'] == state['public_origin']
             and env['DATABASE_URL'] == 'postgresql+asyncpg://paukcommerce:' + env['APP_DB_PASSWORD'] + '@postgres:5432/paukcommerce'
             and env['REDIS_URL'] == 'redis://:' + env['REDIS_PASSWORD'] + '@redis:6379/0')
    # Either bridge key may have been supplied by the operator. Other generated
    # fields never formed part of the original normalized input digest.
    first, second = sorted(config.PAIRED)
    _require(any(_sha(config.env_bytes({k: v for k, v in values.items() if k not in omitted}))
                 == state['input_sha256'] for omitted in ((), (first,), (second,), (first, second))))
    return env


def _certificate(tls, state, read):
    record = state['tls']
    if record['mode'] == 'supplied':
        cert, key = '/etc/pauk-commerce/tls/certificate.pem', '/etc/pauk-commerce/tls/private-key.pem'
        _require(record['certificate_sha256'] == _sha(read(cert, 0o644))
                 and record['private_key_sha256'] == _sha(read(key)))
    else:
        cert, key = tls.LINEAGE + '/fullchain.pem', tls.LINEAGE + '/privkey.pem'
        _require(record['mode'] == 'acme' and record['renewal'] == {
            'hook': tls.HOOK.as_posix(), 'lineage': tls.LINEAGE, 'hook_sha256': _sha(tls.CONTENT)}
            and read(tls.HOOK, 0o700) == tls.CONTENT)
    _require((state['tls_certificate'], state['tls_key']) == (cert, key))


def _runtime(commerce, state, read, env_raw):
    raw = read(commerce.RUNTIME_STATE)
    _require(_sha(raw) == state['runtime_state_sha256'])
    plan = _json(raw)
    _require(type(plan['schema']) is int and plan['schema'] == 1
             and plan['purpose'] == 'pauk-commerce-installed-runtime-v1'
             and plan.get('ownership', 'installation') == 'installation'
             and all(plan[k] == state[k] for k in ('nonce', 'version', 'project')))
    compose = read(commerce.PKG / 'compose.json')
    stack = _json(compose)
    _require(stack['name'] == state['project'] and stack['services']['bot']['image'] == state['image_id'])
    for group in ('services', 'volumes', 'networks'):
        _require(stack[group] and all(x['labels']['org.pauk.installation'] == state['nonce']
                                     for x in stack[group].values()))
    services = plan['services']
    containers = plan['objects']['container']
    # Match commerce_runtime.capture. The installer records every service in
    # the stack. Extra workers must also be declared, owned and verified.
    _require({'bot', 'postgres', 'redis'} <= set(services) == set(stack['services'])
             and all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name) for name in services)
             and len(containers) == len(services) and set(services.values()) == set(containers)
             and containers[services['bot']]['image'] == state['image_id'])
    for identifier, item in containers.items():
        _require(re.fullmatch('[a-f0-9]{64}', identifier) and item['id'] == identifier)
    for kind in ('volume', 'network'):
        objects = plan['objects'][kind]
        _require(objects and all(x['Labels']['org.pauk.installation'] == state['nonce']
                                 for x in objects.values()))
    helper = read(commerce.RUNTIME_CODE, 0o700)
    _require(_sha(helper) == state['runtime_code_sha256'])
    init = commerce.PKG / 'releases' / state['source_sha256'] / 'init-database.sh'
    files = [(commerce.ENV / 'commerce.env', env_raw, 0o600),
             (commerce.PKG / 'compose.json', compose, 0o600),
             (commerce.RUNTIME_CODE, helper, 0o700), (init, read(init, 0o644), 0o644)]
    expected = {path.as_posix(): {'mode': mode, 'uid': 0, 'gid': 0, 'sha256': _sha(data)}
                for path, data, mode in files}
    # commerce.py freezes read-only bind sources, including auxiliary
    # service inputs. Confirm each against BOTH the stack and the plan,
    # even when recovering before the Docker runtime is available.
    for service in stack['services'].values():
        for mount in service.get('volumes', []):
            if mount['type'] != 'bind':
                continue
            name = mount['source']
            _require(mount.get('read_only') is True and name.startswith('/')
                     and Path(name).as_posix() == name and '..' not in Path(name).parts)
            if name in expected:
                continue
            entry = plan['files'][name]
            mode, gid = entry['mode'], entry['gid']
            _require(type(mode) is int and mode in (0o600, 0o640, 0o644)
                     and type(gid) is int and gid in (0, 10001))
            expected[name] = dict(uid=0, gid=gid, mode=mode, sha256=_sha(read(name, mode, gid=gid)))
    _require(plan['files'] == expected)
    return plan


def _live(commerce, state, plan, *, replacing=False):
    # commerce.run writes diagnostics on failure. The runtime's read-only
    # runner discards private diagnostics and never joins a startup operation.
    runtime = commerce.module('seller_shop_runtime', commerce.ROOT / 'distribution/0.12.113/support/commerce_runtime.py')
    runtime.validate(plan)
    run = runtime.run
    expected = dict(LoadState='loaded', FragmentPath=commerce.RUNTIME_UNIT.as_posix(), DropInPaths='',
                    ActiveState='active', SubState='exited', Result='success')
    fields = run('systemctl', 'show', commerce.RUNTIME_UNIT.name, '--all',
                 '--property=' + ','.join(expected)).decode().splitlines()
    _require(len(fields) == len(expected) and dict(line.split('=', 1) for line in fields) == expected)
    for service, identifier in plan['services'].items():
        obj = runtime.inspect(identifier)
        _require(obj['Id'] == identifier and obj['State']['Running'] is True)
        if service == 'bot':
            _require(obj['Image'] == state['image_id'] and obj['Config']['User'] == '10001:10001'
                     and obj['HostConfig']['ReadonlyRootfs'] is True)
    image = runtime.inspect(state['image_id'], 'image')
    _require(image['Id'] == state['image_id']
             and image['Config']['Labels']['org.pauk.source-manifest'] == state['source_sha256'])
    runtime.health(state['version'])
    if state['tls']['mode'] == 'acme':
        commerce.tls.verify(commerce.safety, run, state['tls']['renewal'])
    cert, key = state['tls_certificate'], state['tls_key']
    # A supplied pair can be renewed after expiry. Only the replacement
    # workflow validates the incoming chain before entering this mode.
    if replacing:
        _require(state['tls']['mode'] == 'supplied')
        return
    run('openssl', 'x509', '-in', cert, '-checkend', '604800', '-noout')
    run('openssl', 'verify', '-verify_hostname', urlsplit(state['public_origin']).hostname,
        '-partial_chain', '-trusted', cert, cert)
    public = run('openssl', 'x509', '-in', cert, '-pubkey', '-noout')
    _require(public and public == run('openssl', 'pkey', '-in', key, '-pubout'))


def _resolve(commerce, renderer, root, *, verify_runtime, recovery, replacing=False):
    try:
        _require(type(verify_runtime) is bool and '..' not in root.parts)
        if verify_runtime or recovery:
            _require(root == Path('/') and verify_runtime != recovery)
        else:
            _require(root.is_absolute() and len(root.parts) > 1)

        def read(name, mode=0o600, *, metadata_only=False, gid=0):
            return _entry(commerce.safety, root, name, mode, metadata_only=metadata_only, gid=gid)

        if recovery:
            # Only the owning transaction may recover without a running shop.
            # Links.operate checks the complete marker against the original plan.
            guard = read('/var/lib/pauk-commerce-maintenance/pending.json')
            marker = json.loads(guard)
            _require(marker['operation'] == 'pauk-seller-links-v1' and marker['role'] == 'commerce'
                     and guard == (json.dumps(marker, sort_keys=True, separators=(',', ':')) + '\n').encode())
        raw = read(commerce.STATE)
        state = _json(raw)
        activity = state.get('subscription_activity_proxy', False)
        _require(type(state['schema']) is int and state['schema'] == 1 and state['phase'] == 'ready'
                 and state['version'] == '2.1.27' and state['project'] == commerce.PROJECT
                 and type(activity) is bool and re.fullmatch('[0-9a-f]{48}', state['nonce'])
                 and re.fullmatch('[0-9a-f]{64}', state['source_sha256'])
                 and re.fullmatch('sha256:[0-9a-f]{64}', state['image_id']))
        config = commerce.config
        env_raw = read(commerce.ENV / 'commerce.env')
        env = _environment(config, state, env_raw)
        panel, sub, shop = state['panel_origin'], env['SUBSCRIPTION_PUBLIC_URL'], state['public_origin']
        _require(config.origin(sub) == sub and urlsplit(panel).hostname != urlsplit(shop).hostname)
        key, proxy = env['PAUK_STORE_DIRECTORY_KEY'], env['WEB_PROXY_SECRET']
        pair = read(commerce.ENV / 'panel-pairing.json')
        expected = {'schema': 1, 'panel_origin': panel, 'commerce_origin': shop,
                    'PAUK_STORE_DIRECTORY_KEY': key, 'CUSTOMER_PORTAL_BRIDGE_SECRET': env['CUSTOMER_PORTAL_BRIDGE_SECRET']}
        _require(pair == (json.dumps(expected, sort_keys=True, indent=2) + '\n').encode())
        headers = read(commerce.ENV / 'nginx-proxy-headers.conf')
        _require(headers == config.proxy_headers(proxy, activity_key=key if activity else None))
        _certificate(commerce.tls, state, read)
        plan = _runtime(commerce, state, read, env_raw)
        mode = read(commerce.SITE, 0o644, metadata_only=True)
        saved = read(commerce.ENV / 'nginx-site.conf', metadata_only=True)
        site = config.nginx_site(shop, state['tls_certificate'], state['tls_key'],
                                 subscription_activity=activity).encode()
        private = renderer.merchant(panel, sub, shop, key, proxy)
        _require(isinstance(private, bytes) and private)
        if verify_runtime:
            _live(commerce, state, plan, replacing=replacing)
        binding = _sha(('pauk-seller-link-shop-v1:' + _sha(raw) + _sha(pair) + _sha(headers)).encode())
        return Shop(panel, sub, shop, binding, private, site, mode, saved)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, RuntimeError,
            RecursionError, OverflowError):
        raise RuntimeError('Cannot confirm the native shop installation, runtime and TLS binding') from None


def resolve_for_renewal(commerce, renderer):
    """Check the existing supplied-file receipt and live runtime even on the last day."""
    return _resolve(commerce, renderer, Path('/'), verify_runtime=True, recovery=False, replacing=True)


def resolve(commerce, renderer, *, root=Path('/'), verify_runtime=True):
    """Resolve immutable inputs. The caller owns the lock, both site copies and the enabled link."""
    return _resolve(commerce, renderer, root, verify_runtime=verify_runtime, recovery=False)


def resolve_recovery(commerce, renderer):
    """Allow a marked interrupted switch to roll back before the runtime starts."""
    return _resolve(commerce, renderer, Path('/'), verify_runtime=False, recovery=True)
