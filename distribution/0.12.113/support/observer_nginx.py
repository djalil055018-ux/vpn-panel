"""Pure publication plan for the stock PAUK 0.12.103+ TLS site.

The site remains public-readable. Only the separate root-only include contains
the paired commerce key. No host, server_name, TLS certificate or subscription
upstream is added or replaced. A separate ingress must retain the original Host.
"""
import hashlib
from pathlib import Path
import re


RELAY = Path('/etc/vpn-platform/observer-v2/nginx-relay.conf')
SITE = Path('/etc/nginx/sites-available/pauk-platform')
# install.sh TLS_CONFIG, then tools/0103-upgrade.py nginx_config() (including
# Remnawave). Only the installer host and either known TLS directory vary.
BASE_DIGEST = '1a1afb92b27a893d74cf26d77d0542aefee33886a51bf053cd9f20ef632de770'
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
API = '    location ^~ /api/v1/ {\n'
SUB = '''    location ^~ /sub/ {
        proxy_hide_header announce;
        add_header announce $pauk_seller_announce;
        access_log off;
'''
OBSERVE = '''        access_log /var/lib/pauk-subscription-activity-logs/events.log pauk_profile_event if=$pauk_activity_loggable;
        error_log stderr crit;
        proxy_set_header X-Pauk-Subscription-Relay "";
        proxy_set_header X-Pauk-Store-Directory-Key "";
        proxy_set_header X-Pauk-Subscription-Proof "";
        proxy_set_header X-Pauk-Subscription-Entry "";
'''


def relay(key):
    """Return private include bytes. Store as root:root 0600, never in the site."""
    if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43,128}', key):
        raise ValueError('Invalid commerce pairing key')
    # Nginx map literal string comparisons ignore case. Anchored case-sensitive
    # regexes keep URL-safe key comparisons exact, including the final character.
    return f'''# PAUK subscription activity. Private commerce pairing.
map $http_x_pauk_subscription_relay $pauk_activity_relay {{
    default 0;
    "~^{key}$" 1;
}}
map $http_x_pauk_store_directory_key $pauk_activity_merchant {{
    default 0;
    "~^{key}$" 1;
}}
'''.encode('ascii')


def _host(host):
    if (not isinstance(host, str) or not host.isascii() or not 1 <= len(host) <= 253
            or '.' not in host or not all(LABEL.fullmatch(s) for s in host.lower().split('.'))):
        raise ValueError('Expected a bare DNS hostname')
    return host.lower()


def _hosts(public_origin, current_host, legacy_hosts):
    match = re.fullmatch(r'https://([A-Za-z0-9.-]+)(?::443)?/?', public_origin) if isinstance(public_origin, str) else None
    if not match:
        raise ValueError('Expected the HTTPS origin of the installed panel')
    panel = _host(match[1])
    current = panel if current_host is None else _host(current_host)
    if not isinstance(legacy_hosts, (tuple, list)):
        raise ValueError('Specify previous hostnames as a list')
    previous = {_host(h) for h in legacy_hosts}
    if current in previous:
        raise ValueError('A subscription address cannot be both current and previous')
    if panel != current:
        previous.add(panel)
    return panel, current, sorted(previous)


def _require_original(source, panel):
    # install.sh accepts uppercase DNS labels and preserves their spelling
    # in the certificate path. Commerce canonicalizes its HTTPS URL instead.
    markers = re.findall(r'^# PAUK self-hosted site: ([A-Za-z0-9.-]+);', source, re.MULTILINE)
    if len(markers) != 1 or markers[0].lower() != panel:
        raise ValueError('Native site belongs to a different panel')
    spelling = markers[0]
    marker = f'# PAUK self-hosted site: {spelling};'
    name = f'server_name {spelling};'
    if source.count(name) != 2:
        raise ValueError('Native site belongs to a different panel')
    normalized = source.replace(marker, '# PAUK self-hosted site: @HOST@;').replace(name, 'server_name @HOST@;')
    for origin in ['/etc/vpn-platform/tls', '/etc/letsencrypt/live/' + spelling]:
        if (f'ssl_certificate {origin}/fullchain.pem;' in normalized
                and f'ssl_certificate_key {origin}/privkey.pem;' in normalized):
            normalized = normalized.replace(origin + '/', '@TLS@/')
            break
    else:
        raise ValueError('Unknown native TLS layout')
    if hashlib.sha256(normalized.encode()).hexdigest() != BASE_DIGEST:
        raise ValueError('The installed Nginx site differs from the native installer')


def _declarations(current, previous):
    # Regex entries avoid a dependency on global map_hash_bucket_size for long
    # customer domains. $host is normalized by nginx and contains no port.
    origins = [(current, 'current')] + [(name, 'legacy') for name in previous]
    entries = ''.join('    "~^' + host.replace('.', '[.]') + '$" ' + value + ';\n'
                      for host, value in origins)
    return f'''# PAUK subscription activity 0.2.0
include {RELAY.as_posix()};
js_import pauk_activity from /usr/local/share/pauk-subscription-activity/activity.js;
js_set $pauk_subscription_activity pauk_activity.event;
map $host $pauk_activity_origin {{
    default "";
{entries}}}
map $pauk_subscription_activity $pauk_activity_loggable {{
    "" 0;
    default 1;
}}
log_format pauk_profile_event escape=none '$pauk_subscription_activity';
'''


def _routes(panel, port, api_source):
    # Only the authenticated shop may reach the observer on the panel host.
    # All other paths keep the native site's existing proxy and cookie rules.
    internal = f'''    location = /_internal/subscription-activity {{
        access_log off;
        error_log stderr crit;
        if ($host != "{panel}") {{ return 404; }}
        if ($request_uri != "/_internal/subscription-activity") {{ return 404; }}
        if ($request_method !~ ^(GET|POST)$) {{ return 404; }}
        if ($pauk_activity_merchant != 1) {{ return 404; }}
        client_max_body_size 1024;
        proxy_pass_request_headers off;
        proxy_set_header Host 127.0.0.1;
        proxy_set_header Content-Type application/json;
        proxy_set_header X-Pauk-Store-Directory-Key $http_x_pauk_store_directory_key;
        proxy_cache off;
        proxy_buffering off;
        proxy_connect_timeout 1s;
        proxy_read_timeout 3s;
        proxy_send_timeout 3s;
        proxy_pass http://127.0.0.1:{port};
    }}
'''
    return (internal + '    location ^~ /api/v1/public/imported-subscriptions/ {\n'
            + OBSERVE + api_source + '    }\n')


def render(site, public_origin, port=19449, legacy_hosts=(), *, current_host=None):
    """Insert observations once or reject any unexpected input without writes.

    public_origin is the panel URL. current_host is the subscription hostname
    bound by the paired native profile. Unknown hosts contribute no events.
    """
    if not isinstance(site, bytes) or len(site) > 256 * 1024:
        raise ValueError('Expected native panel site bytes')
    if type(port) is not int or not 1024 <= port <= 65535 or port in (3000, 8080, 8088):
        raise ValueError('Invalid local activity port')
    panel, current, previous = _hosts(public_origin, current_host, legacy_hosts)
    source = site.decode('utf-8')
    prefix = _declarations(current, previous)
    if source.count(API) != 1:
        raise ValueError('Native API route is missing or ambiguous')
    api_source = source.partition(API)[2].partition('    }\n')[0]
    routes = _routes(panel, port, api_source)
    observed = SUB.removesuffix('        access_log off;\n') + OBSERVE
    if source.startswith(prefix):
        # A repeat must agree on every generated byte and on the original site.
        if source.count(routes + API) != 1 or source.count(observed) != 1:
            raise ValueError('Installed activity routes have changed')
        source = source.removeprefix(prefix).replace(routes + API, API, 1).replace(observed, SUB, 1)
    _require_original(source, panel)
    return (prefix + source.replace(API, routes + API, 1).replace(SUB, observed, 1)).encode('utf-8')
