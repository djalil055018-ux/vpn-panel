"""Read the installed native tenant and commerce pairing for activity v2.

The caller holds the native upgrade and backup locks and checks the live
controller and merchant separately. No export path from a journal is opened.
Only the directory key enters the observer configuration. Never serialize
the result into a receipt; persist tenant and sha256 instead.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
from urllib.parse import urlsplit
from uuid import UUID

WEB = '/etc/vpn-platform/web.env'
ENV = '/etc/vpn-platform/commerce-bridge.env'
DROPIN = '/etc/systemd/system/vpn-platform-web.service.d/zzzz-pauk-commerce.conf'
PAIR = '/var/lib/vpn-platform/commerce-pairing/setup.json'
NATIVE = '/var/lib/vpn-platform/commerce-native'
KEY = 'PAUK_STORE_DIRECTORY_KEY'
PORTAL = 'CUSTOMER_PORTAL_BRIDGE_SECRET'
SHOP = 'CUSTOMER_COMMERCE_ORIGIN'
PUBLIC = 'VPN_PLATFORM_PUBLIC_URL'
LIMIT = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Binding:
    tenant: str
    key: str = field(repr=False)
    panel_origin: str
    subscription_origin: str
    commerce_origin: str
    sha256: str

    @property
    def panel_host(self):
        return urlsplit(self.panel_origin).hostname

    @property
    def subscription_host(self):
        return urlsplit(self.subscription_origin).hostname

    @property
    def commerce_host(self):
        return urlsplit(self.commerce_origin).hostname


def _check(condition):
    if not condition:
        raise ValueError('Inconsistent native commerce configuration')


def _directory(path):
    _check(path.is_absolute() and '..' not in path.parts)
    for parent in (*reversed(path.parents), path):
        s = parent.lstat()
        _check(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022)


def _file(root, name):
    path = root / name.lstrip('/')
    _directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(fd)
        _check(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == 0
               and stat.S_IMODE(s.st_mode) == (0o644 if name == DROPIN else 0o600)
               and 0 < s.st_size <= LIMIT)
        raw = f.read(LIMIT + 1)
        _check(len(raw) == s.st_size and os.fstat(fd).st_ctime_ns == s.st_ctime_ns)
        return raw


def _identifier(value):
    _check(isinstance(value, str) and str(UUID(value)) == value)
    return value


def _tenants(root):
    folder = root / NATIVE.lstrip('/')
    _directory(folder)
    return {_identifier(p.name) for p in folder.iterdir()}


def _document(raw):
    def unique(pairs):
        values = dict(pairs)
        _check(len(values) == len(pairs))
        return values

    data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    _check(isinstance(data, dict) and type(data['schema']) is int and data['schema'] == 1)
    return data


def _settings(raw):
    result = {}
    for line in raw.decode('utf-8').splitlines():
        if line.lstrip().startswith(('#', ';')) or not line.strip():
            continue
        name, sep, values = line.partition('=')
        _check(sep and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name)
               and not line.endswith('\\') and '\0' not in line)
        if name in {PUBLIC, SHOP, KEY, PORTAL}:
            parsed = shlex.split(values, comments=False)
            _check(name not in result and len(parsed) == 1)
            result[name] = parsed[0]
    return result


def _origin(value):
    _check(isinstance(value, str) and len(value) <= 253
           and re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/?', value))
    url = urlsplit(value)
    _check('.' in url.hostname and all(re.fullmatch(
        r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', item)
        for item in url.hostname.split('.')))
    _check(url.port != 0)
    return 'https://' + url.hostname + ('' if url.port in (None, 443) else ':' + str(url.port))


def _pair(raw, env, dropin, web):
    state = _document(raw)
    _check(state['phase'] == 'ready' and state['operation'] == 'pauk-commerce-pairing-v1'
           and re.fullmatch(r'[a-f0-9]{48}', state['nonce'])
           and state['env_path'] == ENV and state['dropin_path'] == DROPIN)
    expected = '# PAUK managed commerce pairing v1\n[Service]\nEnvironmentFile=' + ENV + '\n'
    _check(state['dropin'] == expected and dropin == expected.encode())
    values = _settings(env)
    _check(set(values) == {KEY, PORTAL, SHOP} and _origin(values[SHOP]) == values[SHOP])
    for key in (KEY, PORTAL):
        _check(re.fullmatch(r'[A-Za-z0-9_-]{43,128}', values[key]))
    canonical = ''.join(k + '=' + v + '\n' for k, v in sorted(values.items()))
    digest = sha256(json.dumps(values, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    _check(state['env'] == canonical and env == canonical.encode() and state['input_sha256'] == digest)
    settings = _settings(web)
    _check(all(settings.get(k, v) == v for k, v in values.items()))
    panel = _origin(settings[PUBLIC])
    _check(urlsplit(panel).hostname != urlsplit(values[SHOP]).hostname)
    return panel, values[SHOP], values[KEY]


def _operator(tenant, panel, setup_raw, bundle_raw):
    state, bundle = _document(setup_raw), _document(bundle_raw)
    request = state['request']
    _check(state['phase'] == 'ready' and re.fullmatch(r'[a-f0-9]{48}', state['nonce'])
           and state['credential_name'] == 'pauk-commerce-' + state['nonce']
           and state['credential_id'] == _identifier(bundle['credential_id'])
           and state['bundle_sha256'] == sha256(bundle_raw).hexdigest())
    _check(set(request) == {'tenant', 'plan', 'panel_origin', 'subscription_origin', 'output'}
           and request['tenant'] == tenant and request['panel_origin'] == panel
           and PurePosixPath(request['output']).is_absolute())
    plan = _identifier(request['plan'])
    subscription = _origin(request['subscription_origin'])
    _check(subscription == request['subscription_origin'] and bundle['role'] == 'operator'
           and set(bundle) == {'schema', 'credential_id', 'environment', 'expires_at', 'role'})
    expires = datetime.fromisoformat(bundle['expires_at'].replace('Z', '+00:00'))
    _check(expires == datetime.fromisoformat(state['expires_at'].replace('Z', '+00:00'))
           and expires > datetime.now(timezone.utc))
    env = bundle['environment']
    token = env['VPN_PLATFORM_API_TOKEN']
    _check(re.fullmatch(r'vpt1_[A-Za-z0-9_-]{43}', token)
           and env == {'VPN_PLATFORM_BASE_URL': panel, 'VPN_PLATFORM_TENANT_ID': tenant,
                       'SUBSCRIPTION_PUBLIC_URL': subscription, 'DEFAULT_SQUAD_UUIDS': [plan],
                       'VPN_PLATFORM_API_TOKEN': token})
    return subscription


def resolve(*, root=Path('/'), tenant=None, expected_sha256=None):
    """Verify local receipts. A tenant hint alone cannot disambiguate v1 pairing.

    Only an already-bound observer with its original receipt may select its
    own tenant after additional native operator directories are created.
    """
    try:
        candidates = _tenants(root)
        if tenant is None and len(candidates) == 1:
            tenant, = candidates
        if tenant not in candidates or (len(candidates) != 1 and expected_sha256 is None):
            raise RuntimeError('A single confirmed native tenant or an existing observer receipt is required')
        folder = NATIVE + '/' + _identifier(tenant)
        pair = _file(root, PAIR)
        panel, shop, key = _pair(pair, _file(root, ENV), _file(root, DROPIN), _file(root, WEB))
        setup = _file(root, folder + '/setup.json')
        subscription = _operator(tenant, panel, setup, _file(root, folder + '/operator.json'))
        # The journals bind the complete bridge, drop-in and operator bundle.
        # Pin the effective public origin, not unrelated owner settings in web.env.
        receipt = ['pauk-observer-binding-v2', tenant, panel, shop, subscription,
                   sha256(pair).hexdigest(), sha256(setup).hexdigest()]
        digest = sha256(json.dumps(receipt, separators=(',', ':')).encode()).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise RuntimeError('The installed commerce binding differs from the original observer receipt')
        return Binding(tenant, key, panel, subscription, shop, digest)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        # Parsed fields and parser diagnostics can contain operator credentials.
        raise RuntimeError('Check the protected native setup, panel URL and completed commerce pairing') from None
