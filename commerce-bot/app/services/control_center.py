from __future__ import annotations

import asyncio
import logging
from html import escape
from datetime import UTC, datetime

from aiogram import Bot
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.control import ControlCenterSettings, NodeHealthState
from app.services.remnawave import RemnawaveClient
from app.services.node_presentation import online_label

log = logging.getLogger(__name__)
settings = get_settings()


async def ensure_control_center_settings(session: AsyncSession) -> ControlCenterSettings:
    obj = await session.get(ControlCenterSettings, 1)
    if obj is None:
        obj = ControlCenterSettings(
            id=1,
            node_alerts_enabled=True,
            api_alerts_enabled=True,
            node_check_interval_seconds=300,
            remnawave_failure_active=False,
        )
        session.add(obj)
        await session.commit()
        await session.refresh(obj)
    return obj


def node_status(node: dict) -> tuple[str, str]:
    if bool(node.get("isDisabled")):
        return "DISABLED", "⏸"
    if bool(node.get("isConnecting")):
        return "CONNECTING", "🟡"
    if bool(node.get("isConnected")):
        return "ONLINE", "✅"
    return "OFFLINE", "❌"


def human_bytes(value: int | float | None) -> str:
    try:
        size = float(value or 0)
    except (TypeError, ValueError):
        size = 0.0
    units = ("Б", "КБ", "МБ", "ГБ", "ТБ")
    idx = 0
    while size >= 1024 and idx < len(units) - 1:
        size /= 1024
        idx += 1
    return f"{size:.1f} {units[idx]}" if idx else f"{int(size)} {units[idx]}"


async def _notify_admins(bot: Bot, text: str) -> None:
    for admin_id in settings.admin_ids:
        try:
            await bot.send_message(admin_id, text)
        except Exception:
            log.exception("Control Center failed to notify admin %s", admin_id)


async def _scan_nodes(bot: Bot, remnawave: RemnawaveClient) -> None:
    now = datetime.now(UTC)
    async with SessionFactory() as session:
        cfg = await ensure_control_center_settings(session)
        try:
            nodes = await remnawave.get_nodes()
        except Exception as exc:
            err = str(exc)[:1000]
            should_alert = cfg.api_alerts_enabled and not cfg.remnawave_failure_active
            cfg.remnawave_failure_active = True
            cfg.last_nodes_check_at = now
            cfg.last_nodes_error = err
            await session.commit()
            if should_alert:
                await _notify_admins(
                    bot,
                    "🚨 <b>WPS Control Center</b>\n\n"
                    "Remnawave API недоступен при проверке узлов.\n"
                    f"<code>{err[:500]}</code>",
                )
            return

        recovered = cfg.remnawave_failure_active
        cfg.remnawave_failure_active = False
        cfg.last_nodes_check_at = now
        cfg.last_nodes_error = None

        alerts: list[str] = []
        for node in nodes:
            uuid = str(node.get("uuid") or "").strip()
            if not uuid:
                continue
            name = str(node.get("name") or uuid)
            connected = bool(node.get("isConnected"))
            disabled = bool(node.get("isDisabled"))
            try:
                users_online = int(node.get("usersOnline") or 0)
            except (TypeError, ValueError):
                users_online = 0
            status_message = str(node.get("lastStatusMessage") or "")[:1000] or None

            previous = await session.get(NodeHealthState, uuid)
            if previous is None:
                session.add(
                    NodeHealthState(
                        node_uuid=uuid,
                        node_name=name,
                        is_connected=connected,
                        is_disabled=disabled,
                        users_online=users_online,
                        last_status_message=status_message,
                        last_seen_at=now,
                        changed_at=now,
                    )
                )
                continue

            was_connected = previous.is_connected
            was_disabled = previous.is_disabled
            changed = was_connected != connected or was_disabled != disabled
            previous.node_name = name
            previous.is_connected = connected
            previous.is_disabled = disabled
            previous.users_online = users_online
            previous.last_status_message = status_message
            previous.last_seen_at = now
            if changed:
                previous.changed_at = now

            if not cfg.node_alerts_enabled:
                continue
            # A disabled node is an intentional admin state, not an outage.
            if disabled:
                continue
            if was_disabled and not disabled and not connected:
                # Re-enabled but not connected yet: wait for the next scan before alarming.
                continue
            if was_connected and not connected:
                alerts.append(
                    "🚨 <b>VPN-узел недоступен</b>\n\n"
                    f"Узел: <b>{escape(name)}</b>\n"
                    f"Сообщение: <code>{escape(status_message or 'нет данных')}</code>"
                )
            elif not was_connected and connected:
                alerts.append(
                    "✅ <b>VPN-узел восстановлен</b>\n\n"
                    f"Узел: <b>{escape(name)}</b>\n"
                    f"Онлайн-подключений: <b>{online_label(node)}</b>"
                )

        await session.commit()

    if recovered:
        await _notify_admins(
            bot,
            "✅ <b>WPS Control Center</b>\n\nRemnawave API снова отвечает. Мониторинг узлов восстановлен.",
        )
    for text in alerts:
        await _notify_admins(bot, text)


async def node_monitor_loop(bot: Bot, remnawave: RemnawaveClient) -> None:
    while True:
        try:
            await _scan_nodes(bot, remnawave)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Control Center node monitor failed")

        try:
            async with SessionFactory() as session:
                cfg = await ensure_control_center_settings(session)
                delay = max(60, min(int(cfg.node_check_interval_seconds or 300), 3600))
        except Exception:
            delay = 300
        await asyncio.sleep(delay)
