from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from app.core.config import get_settings


def customer_panel_url() -> str | None:
    """Return the configured PAUK customer cabinet, never the retired storefront."""
    settings = get_settings()
    raw = settings.customer_portal_public_url.strip()
    if not raw and settings.vpn_provider == "platform":
        raw = f"{settings.vpn_platform_base_url.rstrip('/')}/sub/"
    try:
        parsed = urlsplit(raw)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            return None
        # Accessing port also rejects malformed ports without exposing the URL.
        parsed.port
    except ValueError:
        return None
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/sub/", "", ""))
