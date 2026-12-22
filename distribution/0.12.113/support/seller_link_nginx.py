"""Private TLS server includes for seller subscription links.

Render both files with matching origins. Publish each as root:root 0600.
Neither the signing key nor the application proxy secret goes over the hop.
"""
import hmac
import re


_CA = '/etc/ssl/certs/ca-certificates.crt'
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
_HEADERS = ('Accept', 'Accept-Language', 'User-Agent', 'X-Hwid', 'X-Device-OS',
            'X-Device-Model', 'X-Device-Name', 'X-Client-Version')


def _host(host):
    if (not isinstance(host, str) or not host.isascii() or not 1 <= len(host) <= 253
            or '.' not in host or not all(_LABEL.fullmatch(s) for s in host.lower().split('.'))):
        raise ValueError('Expected a bare DNS name')
    return host.lower()


def _origin(origin):
    match = re.fullmatch(r'https://([A-Za-z0-9.-]+)(?::443)?/?', origin) if isinstance(origin, str) else None
    if not match:
        raise ValueError('Expected an HTTPS origin on port 443')
    return _host(match[1])


def _secret(value):
    if not isinstance(value, str) or not re.fullmatch('[A-Za-z0-9_-]{43,128}', value):
        raise ValueError('Invalid private seller link configuration')
    return value


def _pair(panel_origin, subscription_origin, commerce_origin, key):
    panel_host, current, shop = map(_origin, (panel_origin, subscription_origin, commerce_origin))
    if panel_host == shop:
        raise ValueError('Panel and commerce origins must differ')
    secret = _secret(key).encode('ascii')

    def source(kind):
        message = '\0'.join(('PAUK-seller-link-v1', 'https://' + panel_host, 'https://' + shop,
                             'https://' + current, kind))
        return hmac.digest(secret, message.encode('ascii'), 'sha256').hex()

    return panel_host, current, shop, source('current'), source('legacy')


def _render(rules, upstream):
    # A slash-terminated proxy location otherwise turns /s into an automatic
    # redirect. A named handler also rejects redirects returned by an upstream.
    device = ''.join(f'        proxy_set_header {name} $http_{name.lower().replace("-", "_")};\n'
                     for name in _HEADERS)
    return ('''    location = /s {
        access_log off;
        error_log stderr crit;
        return 404;
    }
    location @pauk_seller_no_redirect {
        access_log off;
        error_log stderr crit;
        return 502;
    }
    location ^~ /s/ {
        access_log off;
        error_log stderr crit;
        if ($request_method != GET) { return 405; }
        if ($request_uri !~ "^/s/(?:[A-Za-z0-9_-]{32,80}(?:[?].*)?)?$") { return 404; }
''' + rules + '''        proxy_http_version 1.1;
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Connection "";
''' + device + '''        proxy_cache off;
        proxy_buffering off;
        proxy_next_upstream off;
        proxy_connect_timeout 5s;
        proxy_read_timeout 45s;
        proxy_redirect off;
        proxy_intercept_errors on;
        error_page 301 302 303 307 308 = @pauk_seller_no_redirect;
        proxy_ignore_headers X-Accel-Redirect;
        proxy_hide_header Location;
        proxy_hide_header Refresh;
        proxy_hide_header Set-Cookie;
        proxy_hide_header X-Pauk-Seller-Source;
        proxy_hide_header X-Pauk-Subscription-Proof;
        proxy_hide_header X-Pauk-Proxy-Secret;
''' + upstream + '''    }
''').encode('ascii')


def panel(binding, previous) -> bytes:
    """Forward only known subscription hosts to the paired HTTPS merchant."""
    panel_host, current, shop, now, old = _pair(
        binding.panel_origin, binding.subscription_origin, binding.commerce_origin, binding.key)
    if not isinstance(previous, (list, tuple)):
        raise ValueError('Expected a list of previous hostnames')
    former = {_host(name) for name in previous}
    if current in former:
        raise ValueError('The current subscription host cannot also be previous')
    if panel_host != current:
        former.add(panel_host)
    sources = [(current, now)] + [(name, old) for name in sorted(former)]
    rules = '        set $pauk_seller_source "";\n'
    rules += ''.join(f'        if ($host = "{name}") {{ set $pauk_seller_source "{tag}"; }}\n'
                     for name, tag in sources)
    rules += '        if ($pauk_seller_source = "") { return 404; }\n'
    # No URI component in proxy_pass. Preserve the original path and query.
    return _render(rules, f'''        proxy_set_header Host {shop};
        proxy_set_header X-Pauk-Seller-Source $pauk_seller_source;
        proxy_ssl_server_name on;
        proxy_ssl_name {shop};
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 4;
        proxy_ssl_trusted_certificate {_CA};
        proxy_ssl_protocols TLSv1.2 TLSv1.3;
        proxy_pass https://{shop}:443;
''')


def merchant(panel_origin, subscription_origin, commerce_origin, key, proxy_secret) -> bytes:
    """Terminate the source marker and use the local application's private headers."""
    _, _, shop, now, old = _pair(panel_origin, subscription_origin, commerce_origin, key)
    _secret(proxy_secret)
    rules = f'''        set $pauk_seller_entry legacy;
        if ($host = "{shop}") {{ set $pauk_seller_entry current; }}
        set $pauk_seller_route invalid;
        if ($http_x_pauk_seller_source = "") {{ set $pauk_seller_route shop; }}
        if ($http_x_pauk_seller_source = "{now}") {{
            set $pauk_seller_route current;
            set $pauk_seller_entry current;
        }}
        if ($http_x_pauk_seller_source = "{old}") {{
            set $pauk_seller_route legacy;
            set $pauk_seller_entry legacy;
        }}
        if ($pauk_seller_route = invalid) {{ return 404; }}
        if ($request_uri = /s/) {{
            add_header X-Pauk-Seller-Route $pauk_seller_route always;
            add_header Cache-Control "no-store" always;
            return 204;
        }}
'''
    return _render(rules, f'''        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Pauk-Proxy-Secret "{proxy_secret}";
        proxy_set_header X-Pauk-Client-IP $remote_addr;
        proxy_set_header X-Pauk-Subscription-Entry $pauk_seller_entry;
        proxy_set_header X-Pauk-Subscription-Proof "{key}";
        proxy_pass http://127.0.0.1:8088;
''')
