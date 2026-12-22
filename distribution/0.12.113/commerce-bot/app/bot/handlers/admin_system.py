from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

from html import escape

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.services.remnawave import RemnawaveClient
from app.services.devices import ensure_device_settings
from app.services.system_control import (
    check_system_health,
    cleanup_stale_unpaid_orders,
    ensure_system_settings,
)

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


class SystemEdit(StatesGroup):
    maintenance_message = State()
    unpaid_ttl = State()
    device_price = State()
    device_fallback = State()
    device_max = State()


def _is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


async def _render_system(callback: CallbackQuery) -> None:
    async with SessionFactory() as session:
        cfg = await ensure_system_settings(session)
    text = (
        "🧰 <b>Система</b> · v1.1.0\n\n"
        f"🛠 Техработы: {'✅ включены' if cfg.maintenance_enabled else '⛔ выключены'}\n"
        f"🛒 Продажи: {'✅ разрешены' if cfg.sales_enabled else '⛔ остановлены'}\n"
        f"🧹 Автоотмена неоплаченных: {'✅ включена' if cfg.auto_cancel_unpaid_enabled else '⛔ выключена'}\n"
        f"⏳ Срок неоплаченного заказа: <b>{cfg.unpaid_order_ttl_hours} ч.</b>\n\n"
        "<b>Сообщение техработ</b>\n"
        f"{escape(cfg.maintenance_message)}"
    )
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🛠 Вкл./выкл. техработы", callback_data="admin_system_maintenance")],
        [InlineKeyboardButton(text="🛒 Вкл./выкл. продажи", callback_data="admin_system_sales")],
        [InlineKeyboardButton(text="✏️ Сообщение техработ", callback_data="admin_system_message")],
        [InlineKeyboardButton(text="⏳ Срок неоплаченного заказа", callback_data="admin_system_ttl")],
        [InlineKeyboardButton(text="🧹 Вкл./выкл. автоотмену", callback_data="admin_system_autocancel")],
        [InlineKeyboardButton(text="▶️ Очистить зависшие сейчас", callback_data="admin_system_cleanup")],
        [InlineKeyboardButton(text="📱 Настройки устройств", callback_data="admin_device_settings")],
        [InlineKeyboardButton(text="💾 Резервные копии", callback_data="admin_backups")],
        [InlineKeyboardButton(text="🩺 Проверить сервисы", callback_data="admin_system_health")],
        [InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")],
    ])
    await callback.message.edit_text(text, reply_markup=kb)


@router.callback_query(F.data == "admin_system")
async def admin_system(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    await _render_system(callback)
    await callback.answer()


@router.callback_query(F.data == "admin_system_maintenance")
async def toggle_maintenance(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await ensure_system_settings(session)
        cfg.maintenance_enabled = not cfg.maintenance_enabled
        await session.commit()
    await _render_system(callback)
    await callback.answer("Сохранено")


@router.callback_query(F.data == "admin_system_sales")
async def toggle_sales(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await ensure_system_settings(session)
        cfg.sales_enabled = not cfg.sales_enabled
        await session.commit()
    await _render_system(callback)
    await callback.answer("Сохранено")


@router.callback_query(F.data == "admin_system_autocancel")
async def toggle_autocancel(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await ensure_system_settings(session)
        cfg.auto_cancel_unpaid_enabled = not cfg.auto_cancel_unpaid_enabled
        await session.commit()
    await _render_system(callback)
    await callback.answer("Сохранено")


@router.callback_query(F.data == "admin_system_message")
async def edit_message(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(SystemEdit.maintenance_message)
    await callback.message.edit_text(
        "✏️ <b>Сообщение техработ</b>\n\nВведите текст, который увидит клиент при попытке купить VPN или получить trial во время техработ.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(SystemEdit.maintenance_message)
async def edit_message_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear(); await message.answer("Отменено."); return
    if not raw or len(raw) > 1000:
        await message.answer("Введите текст от 1 до 1000 символов.")
        return
    async with SessionFactory() as session:
        cfg = await ensure_system_settings(session)
        cfg.maintenance_message = raw
        await session.commit()
    await state.clear()
    await message.answer(
        "✅ Сообщение сохранено.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🧰 Система", callback_data="admin_system")]]),
    )


@router.callback_query(F.data == "admin_system_ttl")
async def edit_ttl(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(SystemEdit.unpaid_ttl)
    await callback.message.edit_text(
        "⏳ <b>Срок неоплаченного заказа</b>\n\nВведите количество часов от 1 до 720. После этого срока неоплаченный заказ автоматически получит статус CANCELED.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(SystemEdit.unpaid_ttl)
async def edit_ttl_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear(); await message.answer("Отменено."); return
    try:
        hours = int(raw)
        if not 1 <= hours <= 720:
            raise ValueError
    except ValueError:
        await message.answer("Введите число от 1 до 720.")
        return
    async with SessionFactory() as session:
        cfg = await ensure_system_settings(session)
        cfg.unpaid_order_ttl_hours = hours
        await session.commit()
    await state.clear()
    await message.answer(
        f"✅ Срок изменён: {hours} ч.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🧰 Система", callback_data="admin_system")]]),
    )


@router.callback_query(F.data == "admin_system_cleanup")
async def cleanup_now(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        count = await cleanup_stale_unpaid_orders(session, force=True)
    await callback.answer(f"Отменено заказов: {count}", show_alert=True)


@router.callback_query(F.data == "admin_system_health")
async def system_health(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.answer("Проверяю…")
    result = await check_system_health(remnawave)

    def line(name: str, ok: bool, err: str | None) -> str:
        suffix = "" if ok or not err else f"\n   <code>{escape(err)}</code>"
        return f"{'✅' if ok else '❌'} {name}{suffix}"

    text = (
        "🩺 <b>Проверка сервисов</b>\n\n"
        + line("PostgreSQL", result.database, result.database_error) + "\n"
        + line("Redis", result.redis, result.redis_error) + "\n"
        + line("Remnawave API", result.remnawave, result.remnawave_error) + "\n"
        + line("Публичный HTTPS backend", result.public_backend, result.public_backend_error)
    )
    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🔄 Проверить снова", callback_data="admin_system_health")],
            [InlineKeyboardButton(text="⬅️ Система", callback_data="admin_system")],
        ]),
    )


async def _render_device_settings(callback: CallbackQuery) -> None:
    async with SessionFactory() as session:
        cfg = await ensure_device_settings(session)
    text = (
        "📱 <b>Настройки устройств</b> · v1.1.0\n\n"
        f"🛒 Докупка +1 устройства: {'✅ включена' if cfg.extra_device_enabled else '⛔ выключена'}\n"
        f"💵 Цена +1 устройства: <b>{cfg.extra_device_price_rub} ₽</b>\n"
        f"📌 Fallback Remnawave: <b>{'♾ без лимита' if cfg.fallback_device_limit <= 0 else cfg.fallback_device_limit}</b>\n"
        f"🔝 Максимальный лимит: <b>{cfg.max_device_limit}</b>\n"
        f"🗑 Управление HWID клиентом: {'✅ включено' if cfg.user_device_management_enabled else '⛔ выключено'}\n"
        f"♻️ Перевыпуск ключа: {'✅ включён' if cfg.user_revoke_enabled else '⛔ выключен'}\n\n"
        "Важно: <code>0</code> означает безлимит. Если у пользователя <code>hwidDeviceLimit=null</code>, "
        "бот использует этот fallback так же, как Remnawave. Если в вашей панели глобальный fallback отключён, установите здесь 0."
    )
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="✅/⛔ Докупка устройств", callback_data="admin_device_toggle_buy")],
        [InlineKeyboardButton(text="💵 Цена +1 устройства", callback_data="admin_device_price")],
        [InlineKeyboardButton(text="📌 Fallback-лимит", callback_data="admin_device_fallback")],
        [InlineKeyboardButton(text="🔝 Максимальный лимит", callback_data="admin_device_max")],
        [InlineKeyboardButton(text="🗑 Вкл./выкл. удаление HWID", callback_data="admin_device_toggle_manage")],
        [InlineKeyboardButton(text="♻️ Вкл./выкл. перевыпуск", callback_data="admin_device_toggle_revoke")],
        [InlineKeyboardButton(text="⬅️ Система", callback_data="admin_system")],
    ])
    await callback.message.edit_text(text, reply_markup=kb)


@router.callback_query(F.data == "admin_device_settings")
async def admin_device_settings(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    await _render_device_settings(callback)
    await callback.answer()


@router.callback_query(F.data.in_({"admin_device_toggle_buy", "admin_device_toggle_manage", "admin_device_toggle_revoke"}))
async def admin_device_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    async with SessionFactory() as session:
        cfg = await ensure_device_settings(session)
        if callback.data == "admin_device_toggle_buy":
            cfg.extra_device_enabled = not cfg.extra_device_enabled
        elif callback.data == "admin_device_toggle_manage":
            cfg.user_device_management_enabled = not cfg.user_device_management_enabled
        else:
            cfg.user_revoke_enabled = not cfg.user_revoke_enabled
        await session.commit()
    await _render_device_settings(callback)
    await callback.answer("Сохранено")


@router.callback_query(F.data == "admin_device_price")
async def admin_device_price(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(SystemEdit.device_price)
    await callback.message.edit_text("💵 <b>Цена дополнительного устройства</b>\n\nВведите цену в рублях от 1 до 100000.\n/cancel — отмена")
    await callback.answer()


@router.message(SystemEdit.device_price)
async def admin_device_price_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear(); await message.answer("Отменено."); return
    try:
        value = int(raw)
        if not 1 <= value <= 100000:
            raise ValueError
    except ValueError:
        await message.answer("Введите целое число от 1 до 100000."); return
    async with SessionFactory() as session:
        cfg = await ensure_device_settings(session); cfg.extra_device_price_rub = value; await session.commit()
    await state.clear()
    await message.answer(f"✅ Цена +1 устройства: {value} ₽", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="📱 Настройки устройств", callback_data="admin_device_settings")]]))


@router.callback_query(F.data == "admin_device_fallback")
async def admin_device_fallback(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(SystemEdit.device_fallback)
    await callback.message.edit_text("📌 <b>Fallback Remnawave</b>\n\nВведите значение от 0 до 100. Оно применяется, когда <code>hwidDeviceLimit=null</code>. Значение <code>0</code> означает без ограничения устройств.\n/cancel — отмена")
    await callback.answer()


@router.message(SystemEdit.device_fallback)
async def admin_device_fallback_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id): return
    raw=(message.text or "").strip()
    if raw=="/cancel": await state.clear(); await message.answer("Отменено."); return
    try:
        value=int(raw)
        if not 0<=value<=100: raise ValueError
    except ValueError:
        await message.answer("Введите число от 0 до 100."); return
    async with SessionFactory() as session:
        cfg=await ensure_device_settings(session); cfg.fallback_device_limit=value; await session.commit()
    await state.clear(); await message.answer(f"✅ Fallback: {'♾ без лимита' if value == 0 else value}", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="📱 Настройки устройств",callback_data="admin_device_settings")]]))


@router.callback_query(F.data == "admin_device_max")
async def admin_device_max(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id): return
    await state.set_state(SystemEdit.device_max)
    await callback.message.edit_text("🔝 <b>Максимальный лимит после докупок</b>\n\nВведите число от 2 до 100.\n/cancel — отмена"); await callback.answer()


@router.message(SystemEdit.device_max)
async def admin_device_max_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id): return
    raw=(message.text or "").strip()
    if raw=="/cancel": await state.clear(); await message.answer("Отменено."); return
    try:
        value=int(raw)
        if not 2<=value<=100: raise ValueError
    except ValueError:
        await message.answer("Введите число от 2 до 100."); return
    async with SessionFactory() as session:
        cfg=await ensure_device_settings(session); cfg.max_device_limit=value; await session.commit()
    await state.clear(); await message.answer(f"✅ Максимальный лимит: {value}", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="📱 Настройки устройств",callback_data="admin_device_settings")]]))
