"""Deployment-specific public text; never select a host from an HTTP request."""
from urllib.parse import urlsplit


def https_origin(value):
    if not isinstance(value, str) or not value or len(value) > 2048 or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ValueError("Public origin is not configured")
    origin = urlsplit(value)
    if (origin.scheme != "https" or not origin.hostname or origin.username is not None or origin.password is not None
            or origin.path not in ("", "/") or origin.query or origin.fragment):
        raise ValueError("Invalid public origin")
    # Accessing port validates malformed and out-of-range values too.
    if origin.port is not None and not 1 <= origin.port <= 65535:
        raise ValueError("Invalid public port")
    return origin.geturl().rstrip("/")


def seller_origin(settings):
    value = (getattr(settings, "seller_cabinet_public_url", "")
             or getattr(settings, "vpn_platform_base_url", "")
             or settings.subscription_public_url or settings.public_base_url)
    return https_origin(value)


def subscription_reminder_text(settings):
    name = str(getattr(settings, "bot_name", "VPN") or "VPN").strip()[:128]
    configured = settings.subscription_public_url or getattr(settings, "vpn_platform_base_url", "")
    try:
        target = " через " + urlsplit(https_origin(configured)).netloc
    except ValueError:
        target = " с актуальным адресом"
    return (f"🔔 Напоминание об обновлении подписки {name}\n\n"
            "По вашей подписке ещё фиксируются обновления по старому адресу. "
            f"Откройте «Мои подписки» в этом боте, получите ссылку{target} "
            "и замените старую запись в VPN-приложении.\n\n"
            "Если у вас несколько устройств, обновите ссылку на каждом.")
