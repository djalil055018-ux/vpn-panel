from __future__ import annotations

from datetime import UTC, datetime
from html import escape

import httpx
from aiogram import F, Router
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.commerce import CommerceSettings, Order, PaymentGateway, Plan
from app.models.user import TelegramUser
from app.services.analytics import load_dashboard_stats
from app.services.sales_notifications import ensure_commerce_settings

router = Router()
settings = get_settings()


def _is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


def _period_line(label: str, p) -> str:
    return (
        f"{label}: <b>{p.orders}</b> продаж · <b>{p.rub} ₽</b> · <b>⭐{p.stars}</b>\n"
        f"   🆕 {p.new_subscriptions} · 🔄 {p.renewals} · 📱 +слотов {p.device_slots}"
    )


@router.callback_query(F.data == "admin_dashboard")
async def admin_dashboard(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        stats = await load_dashboard_stats(session)
        cfg = await ensure_commerce_settings(session)

    methods = []
    labels = {
        "YOOMONEY_RUB": "💜 ЮMoney",
        "TELEGRAM_STARS": "⭐ Stars",
        "MANUAL_RUB": "🏦 Ручная",
        "YOOMONEY_DEVICE": "📱 ЮMoney · устройства",
    }
    for code, (count, rub, stars) in sorted(stats.by_method_30d.items()):
        amount = f"{rub} ₽" if rub else f"⭐{stars}" if stars else "0"
        methods.append(f"• {labels.get(code, code)}: {count} · {amount}")
    methods_text = "\n".join(methods) if methods else "• продаж пока нет"

    text = (
        "📊 <b>Статистика и финансы</b>\n\n"
        f"👥 Пользователей: <b>{stats.users}</b>\n"
        f"🕓 Открытых заказов: <b>{stats.open_orders}</b>\n"
        f"⚠️ Ошибок применения: <b>{stats.apply_failed}</b>\n\n"
        f"{_period_line('Сегодня', stats.today)}\n"
        f"{_period_line('7 дней', stats.week)}\n"
        f"{_period_line('30 дней', stats.month)}\n"
        f"{_period_line('За всё время', stats.all_time)}\n\n"
        "<b>Каналы за 30 дней</b>\n"
        f"{methods_text}\n\n"
        f"🔔 Уведомления о продажах: {'✅ включены' if cfg.sale_notifications_enabled else '⛔ выключены'}"
    )
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🔔 Вкл./выкл. продажи", callback_data="admin_sale_notify_toggle")],
        [InlineKeyboardButton(text="🧾 Открытые заказы", callback_data="admin_orders_open")],
        [InlineKeyboardButton(text="💜 Проверить ЮMoney backend", callback_data="admin_yoomoney_health")],
        [InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")],
    ])
    await callback.message.edit_text(text, reply_markup=kb)
    await callback.answer()


@router.callback_query(F.data == "admin_sale_notify_toggle")
async def admin_sale_notify_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await ensure_commerce_settings(session)
        cfg.sale_notifications_enabled = not cfg.sale_notifications_enabled
        await session.commit()
    await admin_dashboard(callback)


@router.callback_query(F.data == "admin_yoomoney_health")
async def admin_yoomoney_health(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    url = settings.public_base_url.rstrip("/") + "/health"
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
            response = await client.get(url)
        ok = response.status_code == 200
        body = response.text[:300]
        text = (
            f"{'✅' if ok else '⚠️'} <b>Проверка backend</b>\n\n"
            f"URL: <code>{escape(url)}</code>\n"
            f"HTTP: <b>{response.status_code}</b>\n"
            f"Ответ: <code>{escape(body)}</code>"
        )
    except Exception as exc:
        text = (
            "❌ <b>Backend недоступен</b>\n\n"
            f"URL: <code>{escape(url)}</code>\n"
            f"Ошибка: <code>{escape(str(exc)[:500])}</code>"
        )
    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⬅️ Статистика", callback_data="admin_dashboard")]
        ]),
    )
    await callback.answer()


OPEN_STATUSES = {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT", "WAITING_PROOF", "PAYMENT_REVIEW"}


@router.callback_query(F.data == "admin_orders_open")
async def admin_orders_open(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        orders = (
            await session.execute(
                select(Order).where(Order.status.in_(OPEN_STATUSES)).order_by(Order.id.desc()).limit(40)
            )
        ).scalars().all()
    rows = [
        [InlineKeyboardButton(text=f"#{o.id} · {o.status}", callback_data=f"admin_order:{o.id}")]
        for o in orders
    ]
    rows.append([InlineKeyboardButton(text="⬅️ Статистика", callback_data="admin_dashboard")])
    await callback.message.edit_text(
        "🕓 <b>Открытые заказы</b>\n\n" + (f"Всего показано: <b>{len(orders)}</b>" if orders else "Открытых заказов нет."),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()
