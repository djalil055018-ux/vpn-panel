"""VPN Platform bot contract v1; preserves numeric account identities.

The tenant bridge owns mapping, squad grants, quotas and atomic operations.
There is no fallback to Remnawave after a failed platform request.
"""
from __future__ import annotations

import copy
import hashlib
import re
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from app.services.remnawave import RemnawaveClient, RemnawaveError


class VPNPlatformClient(RemnawaveClient):
    durable_operations = True
    PREFIX = "/api/v1/tenant/bot"
    CAPABILITIES = frozenset({
        "numeric_identity_v1", "users_v1", "no_reset_quota_v1",
        "squad_grants_v1", "subscription_v1", "devices_v1", "nodes_v1",
        "durable_operations_v1", "customer_state_v1",
    })
    _READS = (
        r"/api/users/stream",
        r"/api/users/[1-9][0-9]*",
        r"/api/users/by-username/[A-Za-z0-9_-]{1,100}",
        r"/api/subscriptions/by-id/[1-9][0-9]*",
        r"/api/hwid/devices/[1-9][0-9]*",
        r"/api/nodes",
    )
    _WRITES = {
        "POST": (
            r"/api/users",
            r"/api/users/[1-9][0-9]*/actions/(?:extend|enable|disable|reset-traffic|revoke)",
            r"/api/hwid/devices/(?:delete|delete-all)",
        ),
        "PATCH": (r"/api/users",),
        "DELETE": (r"/api/users/[1-9][0-9]*",),
    }

    def __init__(
        self, base_url: str, token: str, tenant_id: str,
        *, transport: httpx.AsyncBaseTransport | None = None,
    ):
        origin = urlsplit(base_url)
        if (
            origin.scheme != "https" or not origin.hostname or origin.username
            or origin.password or origin.query or origin.fragment
            or origin.path not in ("", "/")
        ):
            raise RemnawaveError("VPN Platform requires an HTTPS origin without a path")
        if not re.fullmatch(r"vpt1_[A-Za-z0-9_-]{43}", token):
            raise RemnawaveError("VPN Platform requires a tenant API credential")
        try:
            self.tenant_id = str(UUID(tenant_id))
        except (ValueError, TypeError, AttributeError):
            raise RemnawaveError("VPN Platform tenant identity is required") from None
        super().__init__(base_url.rstrip("/"), token, True)
        self._transport = transport
        self._operation: str | None = None

    def with_operation(self, key: str) -> "VPNPlatformClient":
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", key):
            raise RemnawaveError("A stable operation identifier is required")
        result = copy.copy(self)
        result._operation = key
        return result

    async def _send(self, method: str, path: str, **kwargs) -> Any:
        try:
            async with httpx.AsyncClient(
                base_url=self.base_url, headers=self._headers(), verify=True,
                timeout=30.0, follow_redirects=False, transport=self._transport,
            ) as client:
                response = await client.request(method, path, **kwargs)
        except httpx.HTTPError:
            # Network errors may contain URLs. More importantly, a timed out
            # mutation may have committed; the caller retains its operation key.
            raise RemnawaveError("VPN Platform request did not receive a confirmed response") from None
        if response.status_code == 404 and method == "GET":
            return None
        if not 200 <= response.status_code < 300:
            # Never copy upstream response bodies, credentials or subscription
            # links into Telegram messages, DB error records or application logs.
            raise RemnawaveError(f"VPN Platform request failed (HTTP {response.status_code})")
        if not response.content:
            return None
        try:
            return response.json()
        except ValueError:
            raise RemnawaveError("VPN Platform returned an invalid response") from None

    async def check_ready(self) -> None:
        status = await self._send("GET", self.PREFIX + "/status")
        if (
            not isinstance(status, dict)
            or status.get("contract_version") != 1
            or status.get("tenant_id") != self.tenant_id
            or status.get("state") != "active"
            or status.get("migration_ready") is not True
            or not isinstance(status.get("capabilities"), list)
            or not self.CAPABILITIES.issubset(
                x for x in status["capabilities"] if isinstance(x, str)
            )
        ):
            raise RemnawaveError("VPN Platform bot integration is not ready for this tenant")

    async def resolve_customer_subscription(self, token: str) -> dict:
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", token):
            raise RemnawaveError("Invalid subscription proof")
        result = await self._send("POST", self.PREFIX + "/customer-context", json={"subscription_token": token})
        if not isinstance(result, dict) or not isinstance(result.get("info"), dict):
            raise RemnawaveError("Invalid subscription context")
        try:
            UUID(result["client_id"])
        except (ValueError, KeyError, TypeError):
            raise RemnawaveError("Invalid subscription context") from None
        return result

    async def get_customer_subscription_state(self, client_id: str) -> dict | None:
        try:
            client_id = str(UUID(client_id))
        except (ValueError, TypeError):
            raise RemnawaveError("Invalid subscription target") from None
        result = await self._send("GET", self.PREFIX + "/customer-state/" + client_id)
        if result is None:
            return None
        if not isinstance(result, dict) or type(result.get("can_renew")) is not bool or type(result.get("can_add_device")) is not bool or type(result.get("device_limit")) is not int:
            raise RemnawaveError("Invalid subscription availability response")
        return result

    async def renew_customer_native(self, client_id: str, days: int, operation: str) -> dict:
        try:
            client_id = str(UUID(client_id))
        except (ValueError, TypeError):
            raise RemnawaveError("Invalid subscription target") from None
        if not 1 <= days <= 3650 or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", operation):
            raise RemnawaveError("Invalid subscription renewal")
        key = hashlib.sha256(f"customer-native:v1:{self.tenant_id}:{operation}".encode()).hexdigest()
        result = await self._send("POST", self.PREFIX + "/customer-renew",
                                 json={"client_id": client_id, "days": days}, headers={"Idempotency-Key": key})
        if not isinstance(result, dict) or not isinstance(result.get("response"), dict):
            raise RemnawaveError("Invalid renewal response")
        return result["response"]

    async def customer_native_devices(self, token: str, action: str, device_id: str | None, operation: str) -> dict:
        if not re.fullmatch(r"[A-Za-z0-9_-]{75}", token) or action not in {"list", "remove", "remove-all", "rotate"}:
            raise RemnawaveError("Invalid subscription action")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", operation):
            raise RemnawaveError("Durable request identifier is required")
        key = hashlib.sha256(f"customer-devices:v1:{self.tenant_id}:{operation}".encode()).hexdigest()
        result = await self._send("POST", self.PREFIX + "/customer-devices", json={
            "subscription_token": token, "action": action, "device_id": device_id or ""}, headers={"Idempotency-Key": key})
        result = self._unwrap(result)
        if not isinstance(result, dict) or not isinstance(result.get("devices"), list):
            raise RemnawaveError("Invalid device response")
        return result

    async def increase_customer_native_device_limit(
        self, client_id: str, old_limit: int, new_limit: int, operation: str,
    ) -> dict:
        try:
            client_id = str(UUID(client_id))
        except (ValueError, TypeError):
            raise RemnawaveError("Invalid subscription target") from None
        if (
            old_limit < 1 or new_limit != old_limit + 1
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", operation)
        ):
            raise RemnawaveError("Invalid additional-device purchase")
        key = hashlib.sha256(f"customer-device-limit:v1:{self.tenant_id}:{operation}".encode()).hexdigest()
        result = await self._send(
            "POST", self.PREFIX + "/customer-device-limit",
            json={"client_id": client_id, "old_limit": old_limit, "new_limit": new_limit},
            headers={"Idempotency-Key": key},
        )
        result = self._unwrap(result)
        if not isinstance(result, dict) or result.get("limit") != new_limit:
            raise RemnawaveError("Invalid device-limit response")
        return result

    async def _request(self, method: str, path: str, **kwargs) -> Any:
        patterns = self._READS if method == "GET" else self._WRITES.get(method, ())
        if not any(re.fullmatch(pattern, path) for pattern in patterns):
            raise RemnawaveError("Unsupported VPN Platform bot operation")
        if set(kwargs) - {"json", "params"}:
            raise RemnawaveError("Unsupported VPN Platform request options")
        headers: dict[str, str] = {}
        operation = self._operation
        if method == "POST" and path == "/api/users":
            body = kwargs.get("json")
            username = body.get("username") if isinstance(body, dict) else None
            if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", username):
                raise RemnawaveError("Stable VPN account name is required")
            operation = "create:" + username
        requires_key = method == "POST" and bool(re.fullmatch(
            r"/api/users/[1-9][0-9]*/actions/(?:extend|reset-traffic|revoke)", path,
        ))
        if requires_key and operation is None:
            raise RemnawaveError("This VPN operation requires a durable request identifier")
        if operation is not None and method != "GET":
            # Delimiters cannot appear in method/path/context. Keys expose no
            # invoice references and are stable across processes and restarts.
            operation_path = re.sub(r"(?<=/users/)[1-9][0-9]*(?=/|$)", "{id}", path)
            material = "\n".join((self.tenant_id, operation, method, operation_path))
            headers["Idempotency-Key"] = hashlib.sha256(material.encode()).hexdigest()
        return await self._send(
            method, self.PREFIX + path.removeprefix("/api"), headers=headers, **kwargs,
        )

    async def _create_account(
        self, username: str, days: int, traffic_gb: int, device_limit: int,
        squad_uuids: list[str] | None, description: str, telegram_id: int | None = None,
    ) -> dict[str, Any]:
        squads = sorted({str(x).strip() for x in (squad_uuids or []) if str(x).strip()})
        if not squads:
            raise RemnawaveError("VPN account requires at least one configured access group")
        body: dict[str, Any] = {
            "username": username, "durationDays": max(1, int(days)),
            "trafficLimitBytes": max(0, int(traffic_gb)) * 1024**3,
            "trafficLimitStrategy": "NO_RESET",
            "hwidDeviceLimit": max(0, int(device_limit)),
            "activeInternalSquads": squads, "description": description,
        }
        if telegram_id is not None:
            body["telegramId"] = int(telegram_id)
        result = self._unwrap(await self._request("POST", "/api/users", json=body))
        if not isinstance(result, dict) or not isinstance(result.get("id"), int) or result["id"] <= 0:
            raise RemnawaveError("VPN Platform returned an invalid account identity")
        return result

    async def create_trial_user(self, telegram_id, days, traffic_gb, device_limit, squad_uuids=None):
        return await self._create_account(
            f"tg_{telegram_id}_trial", days, traffic_gb, device_limit, squad_uuids,
            "Telegram bot trial", telegram_id,
        )

    async def create_paid_user(self, telegram_id, days, traffic_gb, device_limit, squad_uuids=None, order_ref=None):
        if not order_ref:
            raise RemnawaveError("A durable order reference is required")
        return await self._create_account(
            self.purchase_username(telegram_id, order_ref), days, traffic_gb, device_limit,
            squad_uuids, f"Telegram bot purchase {order_ref}", telegram_id,
        )

    async def create_web_paid_user(self, customer_ref, days, traffic_gb, device_limit, squad_uuids=None, order_ref=None):
        if not order_ref:
            raise RemnawaveError("A durable order reference is required")
        return await self._create_account(
            self.web_username(customer_ref, order_ref), days, traffic_gb, device_limit,
            squad_uuids, f"WPS web purchase {order_ref}"[:255],
        )

    async def create_web_trial_user(self, customer_ref, days, traffic_gb, device_limit, squad_uuids=None):
        return await self._create_account(
            self.web_username(customer_ref, "trial"), days, traffic_gb, device_limit,
            squad_uuids, "WPS web trial",
        )
