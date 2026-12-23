from __future__ import annotations

from html import escape

from aiogram import Bot
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models.commerce import CommerceSettings, Order, Plan
from app.models.user import TelegramUser
from app.services.message_ui import get_message_icons

settings = get_settings()


async def ensure_commerce_settings(session: AsyncSession) -> CommerceSettings:
    obj = await session.get(CommerceSettings, 1)
    if obj is None:
        obj = CommerceSettings(id=1, sale_notifications_enabled=True)
        session.add(obj)
        await session.commit()
        await session.refresh(obj)
    return obj


def _money(order: Order) -> str:
    if order.currency == "RUB":
        return f"{order.amount} ₽"
    if order.currency == "XTR":
        return f"⭐{order.amount}"
    return f"{order.amount} {order.currency}"


async def notify_admins_sale(
    session: AsyncSession,
    *,
    bot: Bot,
    order: Order,
    remnawave_user: dict | None = None,
) -> None:
    cfg = await ensure_commerce_settings(session)
    if not cfg.sale_notifications_enabled:
        return
    user = await session.get(TelegramUser, order.telegram_user_id)
    plan = await session.get(Plan, order.plan_id)
    action = "продление" if order.target_vpn_account_id else "новая подписка"
    sale_icons = await get_message_icons(session, "paid")
    expire = "—"
    if remnawave_user:
        expire = str(remnawave_user.get("expireAt") or "—")
    text = (
        f"{sale_icons['paid']} <b>Новая продажа VPN</b>\n\n"
        f"Заказ: <b>#{order.id}</b>\n"
        f"Клиент: <code>{user.telegram_id if user else order.telegram_user_id}</code>\n"
        f"Username: {('@' + escape(user.username)) if user and user.username else '—'}\n"
        f"Тариф: <b>{escape(plan.name if plan else str(order.plan_id))}</b>\n"
        f"Операция: <b>{action}</b>\n"
        f"Оплата: <b>{_money(order)}</b>\n"
        f"Канал: <code>{escape(order.payment_method)}</code>\n"
        f"Remnawave userId: <code>{order.applied_remnawave_user_id or '—'}</code>\n"
        f"Срок после операции: <code>{escape(expire)}</code>"
    )
    for admin_id in settings.admin_ids:
        try:
            await bot.send_message(admin_id, text)
        except Exception:
            continue
