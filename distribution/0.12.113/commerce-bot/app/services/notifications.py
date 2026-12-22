from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from html import escape

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramRetryAfter
from aiogram.types import InlineKeyboardMarkup
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.engagement import NotificationLog, NotificationSettings
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.automation import ensure_automation_settings, parse_expire_at
from app.services.message_ui import get_message_icons
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.ui import get_ui_text, ui_button

settings = get_settings()


def _remaining_text(hours: float) -> str:
    if hours >= 48:
        days = max(1, round(hours / 24))
        return f"примерно {days} дн."
    if hours >= 2:
        return f"примерно {max(1, round(hours))} ч."
    return "менее 2 часов"


async def _renew_keyboard(session) -> InlineKeyboardMarkup:
    renew = await ui_button(
        session,
        "client_buy",
        callback_data="buy",
        label_override="Продлить VPN",
    )
    subscription = await ui_button(
        session,
        "my_subscription",
        callback_data="my_subscriptions",
        label_override="Моя подписка",
    )
    return InlineKeyboardMarkup(inline_keyboard=[[renew], [subscription]])


async def _send_admin_lifecycle_alert(
    bot: Bot,
    *,
    kind: str,
    telegram_id: int,
    username: str | None,
    remnawave_user_id: int,
    remnawave_username: str | None,
    expire_at: datetime,
    hours: float,
) -> int:
    if not settings.admin_ids:
        return 0
    if kind == "EXPIRED":
        headline = "⛔ Подписка клиента истекла"
        timing = f"Истекла: <b>{expire_at.astimezone().strftime('%d.%m.%Y %H:%M')}</b>"
    else:
        headline = "⚠️ Подписка клиента скоро закончится"
        timing = (
            f"Осталось: <b>{_remaining_text(hours)}</b>\n"
            f"До: <b>{expire_at.astimezone().strftime('%d.%m.%Y %H:%M')}</b>"
        )
    client = f"<code>{telegram_id}</code>"
    if username:
        client += f" · @{escape(username.lstrip('@'))}"
    text = (
        f"{headline}\n\n"
        f"Клиент: {client}\n"
        f"Remnawave: <code>{remnawave_user_id}</code>"
        + (f" · <code>{escape(remnawave_username)}</code>" if remnawave_username else "")
        + f"\n{timing}"
    )
    sent = 0
    for admin_id in settings.admin_ids:
        try:
            await bot.send_message(admin_id, text)
            sent += 1
        except Exception:
            pass
    return sent


async def run_expiration_check(bot: Bot, remnawave: RemnawaveClient) -> dict[str, int]:
    stats = {
        "checked": 0,
        "sent": 0,
        "failed": 0,
        "expiring": 0,
        "expired": 0,
        "admin_alerts": 0,
    }
    async with SessionFactory() as session:
        notification_cfg = await session.get(NotificationSettings, 1)
        automation_cfg = await ensure_automation_settings(session)
        if (
            not notification_cfg
            or not notification_cfg.enabled
            or not automation_cfg.enabled
        ):
            return stats
        thresholds = sorted({max(1, int(x)) for x in (notification_cfg.thresholds_hours or [])})
        links = (await session.execute(select(VpnAccount).order_by(VpnAccount.id))).scalars().all()
        notify_icons = await get_message_icons(session, "warning", "error")
        expired_title = await get_ui_text(session, "status_expired_title", "Подписка истекла")
        expiring_title = await get_ui_text(session, "status_expiring_title", "Подписка скоро закончится")
        renewal_button_enabled = bool(automation_cfg.renewal_button_enabled)
        admin_expired_alert_enabled = bool(automation_cfg.admin_expired_alert_enabled)
        admin_expiring_alert_enabled = bool(automation_cfg.admin_expiring_alert_enabled)
        expired_window = max(1, int(automation_cfg.expired_notify_window_hours or 168))

    now = datetime.now(UTC)
    for link in links:
        stats["checked"] += 1
        async with SessionFactory() as session:
            local_user = await session.get(TelegramUser, link.telegram_user_id)
            if not local_user or local_user.is_blocked:
                continue
            try:
                rw_user = await remnawave.get_user(link.remnawave_user_id)
            except RemnawaveError:
                stats["failed"] += 1
                continue
            if not rw_user:
                continue
            expire_at = parse_expire_at(rw_user.get("expireAt"))
            if not expire_at:
                continue
            hours = (expire_at - now).total_seconds() / 3600
            event_key: str | None = None
            text: str | None = None
            kind: str | None = None

            current_notification_cfg = await session.get(NotificationSettings, 1)
            current_automation_cfg = await ensure_automation_settings(session)
            if not current_notification_cfg or not current_automation_cfg.enabled:
                continue

            if hours < 0:
                stats["expired"] += 1
                if current_notification_cfg.expired_enabled and hours >= -expired_window:
                    kind = "EXPIRED"
                    event_key = "EXPIRED"
                    text = (
                        f"{notify_icons['error']} <b>{escape(expired_title)}</b>\n\n"
                        f"Подписка <code>{escape(str(rw_user.get('username') or link.remnawave_user_id))}</code> истекла.\n\n"
                        "Нажмите «Продлить VPN» — бот сразу покажет доступные тарифы."
                    )
            elif thresholds:
                eligible = [threshold for threshold in thresholds if hours <= threshold]
                if eligible:
                    stats["expiring"] += 1
                    threshold = min(eligible)
                    kind = "EXPIRING"
                    event_key = f"EXPIRING_{threshold}"
                    text = (
                        f"{notify_icons['warning']} <b>{escape(expiring_title)}</b>\n\n"
                        f"Осталось: <b>{_remaining_text(hours)}</b>\n"
                        f"До: <b>{expire_at.astimezone().strftime('%d.%m.%Y %H:%M')}</b>\n\n"
                        "Чтобы VPN не отключился, продлите подписку заранее."
                    )

            if not event_key or not text or not kind:
                continue
            snapshot = expire_at.isoformat()
            exists = await session.scalar(
                select(NotificationLog.id).where(
                    NotificationLog.telegram_user_id == local_user.id,
                    NotificationLog.remnawave_user_id == link.remnawave_user_id,
                    NotificationLog.event_key == event_key,
                    NotificationLog.expire_at_snapshot == snapshot,
                )
            )
            if exists is not None:
                continue

            row = NotificationLog(
                telegram_user_id=local_user.id,
                remnawave_user_id=link.remnawave_user_id,
                event_key=event_key,
                expire_at_snapshot=snapshot,
                status="PENDING",
            )
            session.add(row)
            await session.commit()
            await session.refresh(row)

            reply_markup = await _renew_keyboard(session) if renewal_button_enabled else None
            try:
                await bot.send_message(local_user.telegram_id, text, reply_markup=reply_markup)
                row.status = "SENT"
                stats["sent"] += 1
            except TelegramForbiddenError as exc:
                local_user.is_blocked = True
                row.status = "FAILED"
                row.error_message = str(exc)[:500]
                stats["failed"] += 1
            except TelegramRetryAfter as exc:
                await asyncio.sleep(min(float(exc.retry_after), 30.0))
                try:
                    await bot.send_message(local_user.telegram_id, text, reply_markup=reply_markup)
                    row.status = "SENT"
                    stats["sent"] += 1
                except Exception as retry_exc:
                    row.status = "FAILED"
                    row.error_message = str(retry_exc)[:500]
                    stats["failed"] += 1
            except TelegramBadRequest as exc:
                row.status = "FAILED"
                row.error_message = str(exc)[:500]
                stats["failed"] += 1
            await session.commit()

            should_alert_admin = (
                kind == "EXPIRED" and admin_expired_alert_enabled
            ) or (
                kind == "EXPIRING" and admin_expiring_alert_enabled
            )
            if should_alert_admin:
                stats["admin_alerts"] += await _send_admin_lifecycle_alert(
                    bot,
                    kind=kind,
                    telegram_id=local_user.telegram_id,
                    username=local_user.username,
                    remnawave_user_id=link.remnawave_user_id,
                    remnawave_username=str(rw_user.get("username") or "") or None,
                    expire_at=expire_at,
                    hours=hours,
                )
    return stats


async def expiration_notification_loop(
    bot: Bot,
    remnawave: RemnawaveClient,
    *,
    interval_seconds: int = 900,
) -> None:
    await asyncio.sleep(15)
    while True:
        try:
            await run_expiration_check(bot, remnawave)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        await asyncio.sleep(max(300, int(interval_seconds)))
