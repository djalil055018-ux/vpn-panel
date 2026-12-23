"""Rate-limit identities from authenticated bridges/proxies, never arbitrary XFF."""
from __future__ import annotations

import hmac
import ipaddress


def _matches(supplied: str, expected: str) -> bool:
    return (len(expected) >= 32 and len(supplied) <= 256
            and hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")))


def _address(value: str | None) -> str | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        # Zone IDs and comma-separated chains are not client addresses.
        if "%" in value:
            return None
        address = ipaddress.ip_address(value)
        return str(address.ipv4_mapped) if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else str(address)
    except ValueError:
        return None


def rate_limit_identity(request, scope: str, *, bridge_secret: str = "", proxy_secret: str = "") -> str:
    headers = request.headers
    client = headers.get("x-pauk-client", "")
    if (_matches(headers.get("x-pauk-bridge", ""), bridge_secret)
            and len(client) == 64 and all(char in "0123456789abcdef" for char in client)):
        return f"{scope}:pauk:{client}"
    if _matches(headers.get("x-pauk-proxy-secret", ""), proxy_secret):
        address = _address(headers.get("x-pauk-client-ip"))
        if address:
            return f"{scope}:{address}"
    peer = request.client.host if request.client else None
    return f"{scope}:{_address(peer) or 'unknown'}"
