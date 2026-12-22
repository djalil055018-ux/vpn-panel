from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx


class RemnawaveError(RuntimeError):
    pass


class RemnawaveClient:
    """Minimal async client for Remnawave REST API v3.2.x.

    Remnawave 3.2 migrated user operations from UUID path identifiers to
    numeric user IDs and removed the dedicated by-telegram-id endpoint.
    User lookup now goes through /api/users/stream filters.
    """

    def __init__(self, base_url: str, token: str, verify_ssl: bool = True):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.verify_ssl = verify_ssl

    def with_operation(self, key: str) -> "RemnawaveClient":
        # The legacy backend keeps its original API behavior.
        return self

    async def check_ready(self) -> None:
        return None

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def _request(self, method: str, path: str, **kwargs) -> Any:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(),
            verify=self.verify_ssl,
            timeout=30.0,
        ) as client:
            response = await client.request(method, path, **kwargs)

        if response.status_code == 404:
            return None
        if response.is_error:
            body = response.text[:1000]
            raise RemnawaveError(f"Remnawave {response.status_code}: {body}")

        if not response.content:
            return None
        return response.json()

    @staticmethod
    def _unwrap(payload: Any) -> Any:
        if isinstance(payload, dict) and "response" in payload:
            return payload["response"]
        return payload

    @classmethod
    def _extract_users(cls, payload: Any) -> list[dict[str, Any]]:
        data = cls._unwrap(payload)
        if not data:
            return []
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            for key in ("users", "items", "data", "records"):
                value = data.get(key)
                if isinstance(value, list):
                    return [item for item in value if isinstance(item, dict)]
            if data.get("id") is not None:
                return [data]
        return []

    async def stream_users(
        self,
        *,
        telegram_id: int | None = None,
        username: str | None = None,
        email: str | None = None,
        size: int = 50,
        cursor: int | str | None = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"size": max(1, min(size, 1000))}
        if telegram_id is not None:
            params["telegramId"] = telegram_id
        if username:
            params["username"] = username
        if email:
            params["email"] = email
        if cursor is not None:
            params["cursor"] = cursor

        payload = await self._request("GET", "/api/users/stream", params=params)
        return self._extract_users(payload)

    async def get_users_by_telegram_id(self, telegram_id: int) -> list[dict[str, Any]]:
        return await self.stream_users(telegram_id=telegram_id, size=50)


    @classmethod
    def _extract_stream_page(cls, payload: Any) -> tuple[list[dict[str, Any]], int | str | None]:
        data = cls._unwrap(payload)
        if not data:
            return [], None
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)], None
        if not isinstance(data, dict):
            return [], None

        users: list[dict[str, Any]] = []
        for key in ("users", "items", "data", "records"):
            value = data.get(key)
            if isinstance(value, list):
                users = [item for item in value if isinstance(item, dict)]
                break
        if not users and data.get("id") is not None:
            users = [data]

        next_cursor = data.get("nextCursor")
        if next_cursor is None and isinstance(payload, dict):
            next_cursor = payload.get("nextCursor")
        return users, next_cursor

    async def stream_users_page(
        self,
        *,
        telegram_id: int | None = None,
        username: str | None = None,
        email: str | None = None,
        size: int = 250,
        cursor: int | str | None = None,
    ) -> tuple[list[dict[str, Any]], int | str | None]:
        params: dict[str, Any] = {"size": max(1, min(size, 1000))}
        if telegram_id is not None:
            params["telegramId"] = telegram_id
        if username:
            params["username"] = username
        if email:
            params["email"] = email
        if cursor is not None:
            params["cursor"] = cursor
        payload = await self._request("GET", "/api/users/stream", params=params)
        return self._extract_stream_page(payload)

    async def get_all_users(self, page_size: int = 1000) -> list[dict[str, Any]]:
        all_users: list[dict[str, Any]] = []
        cursor: int | str | None = None
        seen_cursors: set[str] = set()
        while True:
            users, next_cursor = await self.stream_users_page(size=page_size, cursor=cursor)
            all_users.extend(users)
            if next_cursor in (None, ""):
                break
            cursor_key = str(next_cursor)
            if cursor_key in seen_cursors:
                raise RemnawaveError("Remnawave users stream returned a repeated cursor")
            seen_cursors.add(cursor_key)
            cursor = next_cursor
        dedup: dict[int, dict[str, Any]] = {}
        for user in all_users:
            if user.get("id") is None:
                continue
            dedup[int(user["id"])] = user
        return list(dedup.values())

    async def create_trial_user(
        self,
        telegram_id: int,
        days: int,
        traffic_gb: int,
        device_limit: int,
        squad_uuids: list[str] | None = None,
    ) -> dict[str, Any]:
        resolved_squads = [str(item).strip() for item in (squad_uuids or []) if str(item).strip()]
        if not resolved_squads:
            raise RemnawaveError("Trial requires at least one Internal Squad")
        expire_at = (datetime.now(UTC) + timedelta(days=max(1, int(days)))).isoformat()
        payload: dict[str, Any] = {
            "username": f"tg_{telegram_id}_trial",
            "expireAt": expire_at,
            "telegramId": telegram_id,
            "description": "Telegram bot trial",
            "trafficLimitBytes": max(0, int(traffic_gb)) * 1024**3,
            "trafficLimitStrategy": "NO_RESET",
            "hwidDeviceLimit": max(0, int(device_limit)),
            "activeInternalSquads": resolved_squads,
        }

        result = await self._request("POST", "/api/users", json=payload)
        if not result:
            raise RemnawaveError("Remnawave returned an empty create-user response")
        data = self._unwrap(result)
        if not isinstance(data, dict) or data.get("id") is None:
            raise RemnawaveError("Unexpected Remnawave create-user response")
        return data


    async def get_nodes(self) -> list[dict[str, Any]]:
        """Return all Remnawave nodes from the panel API."""
        payload = await self._request("GET", "/api/nodes")
        data = self._unwrap(payload)
        if not data:
            return []
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            for key in ("nodes", "items", "data", "records"):
                value = data.get(key)
                if isinstance(value, list):
                    return [item for item in value if isinstance(item, dict)]
            if data.get("uuid") is not None:
                return [data]
        raise RemnawaveError("Unexpected Remnawave nodes response")

    async def get_subscription(self, user_id: int) -> dict[str, Any] | None:
        """Return subscription response for a numeric Remnawave user id."""
        payload = await self._request("GET", f"/api/subscriptions/by-id/{int(user_id)}")
        if not payload:
            return None
        data = self._unwrap(payload)
        return data if isinstance(data, dict) else None

    async def get_user(self, user_id: int) -> dict[str, Any] | None:
        payload = await self._request("GET", f"/api/users/{int(user_id)}")
        if not payload:
            return None
        data = self._unwrap(payload)
        return data if isinstance(data, dict) else None


    async def extend_user(self, user_id: int, days: int) -> dict[str, Any] | None:
        payload = await self._request(
            "POST", f"/api/users/{int(user_id)}/actions/extend", json={"days": max(1, int(days))}
        )
        data = self._unwrap(payload)
        return data if isinstance(data, dict) else None

    async def update_user(
        self,
        user_id: int,
        *,
        expire_at: str | None = None,
        traffic_limit_bytes: int | None = None,
        device_limit: int | None = None,
        squad_uuids: list[str] | None = None,
        description: str | None = None,
    ) -> dict[str, Any] | None:
        body: dict[str, Any] = {"id": int(user_id)}
        if expire_at is not None:
            body["expireAt"] = str(expire_at)
        if traffic_limit_bytes is not None:
            body["trafficLimitBytes"] = max(0, int(traffic_limit_bytes))
        if device_limit is not None:
            body["hwidDeviceLimit"] = max(0, int(device_limit))
        if squad_uuids is not None:
            # Empty list intentionally clears internal squad membership.
            body["activeInternalSquads"] = list(squad_uuids)
        if description is not None:
            body["description"] = str(description)
        payload = await self._request("PATCH", "/api/users", json=body)
        data = self._unwrap(payload)
        return data if isinstance(data, dict) else None

    @staticmethod
    def purchase_username(telegram_id: int, order_ref: str) -> str:
        suffix = order_ref.replace("-", "_")[:20]
        return f"tg_{telegram_id}_{suffix}"

    @staticmethod
    def web_username(customer_ref: str, order_ref: str) -> str:
        customer = "".join(ch for ch in str(customer_ref).lower() if ch.isalnum())[:12]
        order = "".join(ch for ch in str(order_ref).lower() if ch.isalnum())[:16]
        return f"web_{customer}_{order}"

    async def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        payload = await self._request("GET", f"/api/users/by-username/{username}")
        if not payload:
            return None
        data = self._unwrap(payload)
        return data if isinstance(data, dict) else None

    async def create_paid_user(
        self,
        telegram_id: int,
        days: int,
        traffic_gb: int,
        device_limit: int,
        squad_uuids: list[str] | None = None,
        order_ref: str | None = None,
    ) -> dict[str, Any]:
        username = self.purchase_username(telegram_id, order_ref or str(int(datetime.now(UTC).timestamp())))
        expire_at = (datetime.now(UTC) + timedelta(days=max(1, int(days)))).isoformat()
        body: dict[str, Any] = {
            "username": username,
            "expireAt": expire_at,
            "telegramId": telegram_id,
            "description": f"Telegram bot purchase {order_ref or ''}".strip(),
            "trafficLimitBytes": max(0, int(traffic_gb)) * 1024**3,
            "trafficLimitStrategy": "NO_RESET",
            "hwidDeviceLimit": max(0, int(device_limit)),
        }
        if squad_uuids:
            body["activeInternalSquads"] = list(squad_uuids)
        result = await self._request("POST", "/api/users", json=body)
        data = self._unwrap(result)
        if not isinstance(data, dict) or data.get("id") is None:
            raise RemnawaveError("Unexpected Remnawave create-user response")
        return data

    async def create_web_paid_user(
        self,
        customer_ref: str,
        days: int,
        traffic_gb: int,
        device_limit: int,
        squad_uuids: list[str] | None = None,
        order_ref: str | None = None,
    ) -> dict[str, Any]:
        resolved_order = order_ref or str(int(datetime.now(UTC).timestamp()))
        username = self.web_username(customer_ref, resolved_order)
        expire_at = (datetime.now(UTC) + timedelta(days=max(1, int(days)))).isoformat()
        body: dict[str, Any] = {
            "username": username,
            "expireAt": expire_at,
            "description": f"WPS web purchase {resolved_order}"[:255],
            "trafficLimitBytes": max(0, int(traffic_gb)) * 1024**3,
            "trafficLimitStrategy": "NO_RESET",
            "hwidDeviceLimit": max(0, int(device_limit)),
        }
        if squad_uuids:
            body["activeInternalSquads"] = list(squad_uuids)
        result = await self._request("POST", "/api/users", json=body)
        data = self._unwrap(result)
        if not isinstance(data, dict) or data.get("id") is None:
            raise RemnawaveError("Unexpected Remnawave create-user response")
        return data

    async def create_web_trial_user(
        self,
        customer_ref: str,
        days: int,
        traffic_gb: int,
        device_limit: int,
        squad_uuids: list[str] | None = None,
    ) -> dict[str, Any]:
        resolved_squads = [str(item).strip() for item in (squad_uuids or []) if str(item).strip()]
        if not resolved_squads:
            raise RemnawaveError("Trial requires at least one Internal Squad")
        username = self.web_username(customer_ref, "trial")
        expire_at = (datetime.now(UTC) + timedelta(days=max(1, int(days)))).isoformat()
        result = await self._request(
            "POST",
            "/api/users",
            json={
                "username": username,
                "expireAt": expire_at,
                "description": "WPS web trial",
                "trafficLimitBytes": max(0, int(traffic_gb)) * 1024**3,
                "trafficLimitStrategy": "NO_RESET",
                "hwidDeviceLimit": max(0, int(device_limit)),
                "activeInternalSquads": resolved_squads,
            },
        )
        data = self._unwrap(result)
        if not isinstance(data, dict) or data.get("id") is None:
            raise RemnawaveError("Unexpected Remnawave create-user response")
        return data

    async def enable_user(self, user_id: int) -> dict[str, Any] | None:
        payload = await self._request("POST", f"/api/users/{int(user_id)}/actions/enable")
        data = self._unwrap(payload)
        return data if isinstance(data, dict) else None

    async def disable_user(self, user_id: int) -> dict[str, Any] | None:
        payload = await self._request("POST", f"/api/users/{int(user_id)}/actions/disable")
        data = self._unwrap(payload)
        return data if isinstance(data, dict) else None

    async def reset_traffic(self, user_id: int) -> dict[str, Any] | None:
        payload = await self._request("POST", f"/api/users/{int(user_id)}/actions/reset-traffic")
        data = self._unwrap(payload)
        return data if isinstance(data, dict) else None

    async def revoke_subscription(self, user_id: int) -> dict[str, Any] | None:
        payload = await self._request("POST", f"/api/users/{int(user_id)}/actions/revoke")
        data = self._unwrap(payload)
        if isinstance(data, dict):
            return data
        # Some action endpoints may return an empty body depending on the panel build.
        return await self.get_user(user_id)


    @classmethod
    def _extract_hwid_devices(cls, payload: Any) -> list[dict[str, Any]]:
        data = cls._unwrap(payload)
        if not data:
            return []
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            for key in ("devices", "items", "data", "records", "hwidDevices"):
                value = data.get(key)
                if isinstance(value, list):
                    return [item for item in value if isinstance(item, dict)]
            if data.get("hwid") is not None:
                return [data]
        return []

    async def get_hwid_devices(self, user_id: int) -> list[dict[str, Any]]:
        payload = await self._request("GET", f"/api/hwid/devices/{int(user_id)}")
        return self._extract_hwid_devices(payload)

    async def delete_hwid_device(self, user_id: int, hwid: str) -> list[dict[str, Any]]:
        # Remnawave 3.2.x HWID mutation DTOs use numeric userId.
        await self._request(
            "POST",
            "/api/hwid/devices/delete",
            json={"userId": int(user_id), "hwid": str(hwid)},
        )
        return await self.get_hwid_devices(user_id)

    async def delete_all_hwid_devices(self, user_id: int) -> list[dict[str, Any]]:
        await self._request(
            "POST",
            "/api/hwid/devices/delete-all",
            json={"userId": int(user_id)},
        )
        return await self.get_hwid_devices(user_id)

    async def delete_user(self, user_id: int) -> None:
        await self._request("DELETE", f"/api/users/{int(user_id)}")
