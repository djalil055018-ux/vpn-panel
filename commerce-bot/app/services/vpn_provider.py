"""Explicit backend selection for every bot, commerce and website consumer."""
from typing import TYPE_CHECKING
from uuid import UUID

from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.vpn_platform import VPNPlatformClient

if TYPE_CHECKING:
    from app.core.config import Settings


def create_vpn_client(settings: "Settings") -> RemnawaveClient:
    if settings.vpn_provider == "remnawave":
        if not settings.remnawave_base_url or not settings.remnawave_api_token:
            raise RemnawaveError("Remnawave connection is not configured")
        return RemnawaveClient(
            settings.remnawave_base_url,
            settings.remnawave_api_token,
            settings.remnawave_verify_ssl,
        )
    if settings.vpn_provider == "platform":
        return VPNPlatformClient(
            settings.vpn_platform_base_url,
            settings.vpn_platform_api_token,
            settings.vpn_platform_tenant_id,
        )
    raise RemnawaveError("Unknown VPN provider")


def web_vpn_operation(client: RemnawaveClient, actor: str, key: str | None) -> RemnawaveClient:
    if not getattr(client, "durable_operations", False):
        return client
    try:
        key = str(UUID(key))
    except (ValueError, TypeError, AttributeError):
        raise RemnawaveError("A saved operation identifier is required; reload this page") from None
    return client.with_operation(f"web:{actor}:{key}")
