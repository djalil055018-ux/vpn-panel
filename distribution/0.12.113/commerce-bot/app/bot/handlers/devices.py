from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

import hashlib
from html import escape

from aiogram import F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.commerce import PaymentGateway
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.devices import (
    device_display_name,
    device_hwid,
    resolve_device_limit_state,
    ensure_device_settings,
)
from app.services.affiliate import customer_subscription_url
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.ui import device_button
from app.services.message_ui import get_message_icons
from app.services.client_ui import panel_checkout_keyboard

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


def _token(hwid: str) -> str:
    return hashlib.sha256(hwid.encode("utf-8")).hexdigest()[:10]


async def _owned_account(session, telegram_id: int, account_id: int) -> tuple[TelegramUser | None, VpnAccount | None]:
    user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == telegram_id))
    if user is None:
        return None, None
    account = await session.get(VpnAccount, account_id)
    if account is None or account.telegram_user_id != user.id:
        return user, None
    return user, account


async def _accounts_for_user(session, telegram_id: int) -> tuple[TelegramUser | None, list[VpnAccount]]:
    user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == telegram_id))
    if user is None:
        return None, []
    accounts = (
        await session.execute(
            select(VpnAccount).where(VpnAccount.telegram_user_id == user.id).order_by(VpnAccount.id)
        )
    ).scalars().all()
    return user, list(accounts)


async def _device_rows(session, account_id: int, devices: list[dict], *, force_fallback: bool = False) -> list[list[InlineKeyboardButton]]:
    rows: list[list[InlineKeyboardButton]] = []
    for index, device in enumerate(devices, start=1):
        hwid = device_hwid(device)
        if not hwid:
            continue
        item_button = await device_button(
            session,
            "device_item",
            callback_data=f"device_item:{account_id}:{_token(hwid)}",
            label_override=device_display_name(device, index),
            force_fallback=force_fallback,
        )
        rows.append([item_button])
    return rows


async def _render_account(callback: CallbackQuery, account: VpnAccount, *, force_fallback: bool = False) -> None:
    async with SessionFactory() as session:
        cfg = await ensure_device_settings(session)
        msg_icons = await get_message_icons(session, "devices", "warning", "paid", "key_reissue")
        gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB"))
        try:
            rw_user = await remnawave.get_user(account.remnawave_user_id)
            if not rw_user:
                raise RemnawaveError("Подписка Remnawave не найдена")
            devices = await remnawave.get_hwid_devices(account.remnawave_user_id)
            limit_state = await resolve_device_limit_state(
                remnawave, account.remnawave_user_id, rw_user, cfg.fallback_device_limit
            )
        except RemnawaveError as exc:
            await callback.message.edit_text(
                "📱 <b>Мои устройства</b>\n\nНе удалось получить список устройств.\n\n"
                f"<code>{escape(str(exc)[:500])}</code>",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                    [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")]
                ]),
            )
            return

        used = len(devices)
        if limit_state.unlimited:
            limit_text = "♾ Отключён"
            free_text = "♾ Без ограничения"
            connected_text = f"{used} · без ограничения"
        elif limit_state.limit is not None:
            limit_text = str(limit_state.limit)
            free_text = str(max(limit_state.limit - used, 0))
            connected_text = f"{used} из {limit_text}"
        else:
            limit_text = "—"
            free_text = "—"
            connected_text = str(used)

        rows = await _device_rows(session, account.id, devices, force_fallback=force_fallback)
        yoomoney_ready = bool(
            gateway and gateway.is_active and (gateway.requisites or "").strip().startswith("41001")
        )
        if (
            cfg.extra_device_enabled
            and yoomoney_ready
            and not limit_state.unlimited
            and limit_state.limit is not None
            and limit_state.limit < cfg.max_device_limit
        ):
            rows.append([await device_button(
                session, "device_buy", callback_data=f"device_buy:{account.id}",
                suffix=f" · {cfg.extra_device_price_rub} ₽",
                force_fallback=force_fallback,
            )])
        if cfg.user_revoke_enabled:
            rows.append([await device_button(session, "device_revoke", callback_data=f"device_revoke:{account.id}", force_fallback=force_fallback)])
        if cfg.user_device_management_enabled and devices:
            rows.append([await device_button(session, "device_delete_all", callback_data=f"device_delete_all:{account.id}", force_fallback=force_fallback)])
        rows.append([await device_button(session, "device_refresh", callback_data=f"devices_account:{account.id}", force_fallback=force_fallback)])
        rows.append([await device_button(session, "device_back", callback_data="home", force_fallback=force_fallback)])

    note = ""
    if not devices:
        note = "\nСейчас Remnawave не зарегистрировал ни одного HWID-устройства для этой подписки."
    elif limit_state.unlimited:
        note = "\nHWID-лимит для этой подписки отключён. Зарегистрированные устройства показаны только для управления/очистки списка."

    price_line = ""
    if not limit_state.unlimited and limit_state.limit is not None and cfg.extra_device_enabled:
        price_line = f"\nЦена +1 устройства: <b>{cfg.extra_device_price_rub} ₽</b>"

    device_cards = "\n".join(
        "<blockquote>📱 <b>"
        + escape(device_display_name(device, index))
        + "</b>\nЗарегистрировано в VPN</blockquote>"
        for index, device in enumerate(devices, start=1)
    )
    if not device_cards:
        device_cards = "<blockquote>Пока нет зарегистрированных устройств</blockquote>"

    page_text = (
        f"{msg_icons['devices']} <b>Мои устройства</b>\n\n"
        "<blockquote>"
        f"Подписка: <b>{escape(account.remnawave_username or str(account.remnawave_user_id))}</b>\n"
        f"Подключено: <b>{connected_text}</b>\n"
        f"Свободно: <b>{free_text}</b>"
        f"{price_line}"
        "</blockquote>"
        f"\n\n{device_cards}"
        f"{note}\n\n"
        "Нажмите устройство ниже, чтобы управлять им отдельно."
    )
    try:
        await callback.message.edit_text(page_text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    except TelegramBadRequest as exc:
        if force_fallback or "custom emoji" not in str(exc).lower():
            raise
        await _render_account(callback, account, force_fallback=True)


@router.callback_query(F.data == "devices")
async def devices(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        _, accounts = await _accounts_for_user(session, callback.from_user.id)
    if not accounts:
        await callback.message.edit_text(
            "📱 <b>Мои устройства</b>\n\nУ вас пока нет VPN-подписки.",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="⚡ Подключиться", callback_data="buy", style="success")],
                [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
            ]),
        )
        await callback.answer()
        return
    if len(accounts) == 1:
        await _render_account(callback, accounts[0])
        await callback.answer()
        return
    rows = []
    for i, account in enumerate(accounts, start=1):
        rows.append([InlineKeyboardButton(
            text=f"🔑 {i}. {account.remnawave_username or account.remnawave_user_id}",
            callback_data=f"devices_account:{account.id}",
        )])
    rows.append([InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")])
    await callback.message.edit_text(
        "📱 <b>Мои устройства</b>\n\nВыберите подписку:",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("devices_account:"))
async def devices_account(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    try:
        account_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректная подписка", show_alert=True); return
    async with SessionFactory() as session:
        _, account = await _owned_account(session, callback.from_user.id, account_id)
    if not account:
        await callback.answer("Подписка не найдена", show_alert=True); return
    await _render_account(callback, account)
    await callback.answer()


@router.callback_query(F.data.startswith("device_item:"))
async def device_item(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    parts = callback.data.split(":")
    if len(parts) != 3:
        return
    try:
        account_id = int(parts[1])
    except ValueError:
        return
    token = parts[2]
    async with SessionFactory() as session:
        owned_user, account = await _owned_account(session, callback.from_user.id, account_id)
        cfg = await ensure_device_settings(session)
    if not account:
        await callback.answer("Подписка не найдена", show_alert=True); return
    if not cfg.user_device_management_enabled:
        await callback.answer("Удаление устройств отключено администратором", show_alert=True); return
    try:
        devices = await remnawave.get_hwid_devices(account.remnawave_user_id)
    except RemnawaveError as exc:
        await callback.answer(str(exc)[:180], show_alert=True); return
    selected = next((d for d in devices if (device_hwid(d) and _token(device_hwid(d)) == token)), None)
    if not selected:
        await callback.answer("Устройство уже удалено или список изменился", show_alert=True); return
    hwid = device_hwid(selected) or ""
    name = device_display_name(selected, 1)
    async with SessionFactory() as session:
        delete_button = await device_button(
            session, "device_delete_one", callback_data=f"device_delete_confirm:{account_id}:{token}"
        )
        back_button = await device_button(
            session, "device_back_list", callback_data=f"devices_account:{account_id}"
        )
    await callback.message.edit_text(
        "📱 <b>Устройство</b>\n\n"
        "<blockquote>"
        f"Название: <b>{escape(name)}</b>\n"
        f"HWID: <code>{escape(hwid)}</code>\n"
        f"IP: <code>{escape(str(selected.get('requestIp') or '—'))}</code>"
        "</blockquote>\n"
        "Удаление освободит один занятый слот. На самом устройстве VPN-профиль не удаляется, но при следующем обращении оно зарегистрируется заново, если есть свободный слот.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[delete_button], [back_button]]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("device_delete_confirm:"))
async def device_delete_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    parts = callback.data.split(":")
    if len(parts) != 3:
        return
    try:
        account_id = int(parts[1])
    except ValueError:
        return
    token = parts[2]
    async with SessionFactory() as session:
        _, account = await _owned_account(session, callback.from_user.id, account_id)
        cfg = await ensure_device_settings(session)
    if not account or not cfg.user_device_management_enabled:
        await callback.answer("Операция недоступна", show_alert=True); return
    devices = await remnawave.get_hwid_devices(account.remnawave_user_id)
    selected = next((d for d in devices if (device_hwid(d) and _token(device_hwid(d)) == token)), None)
    if not selected:
        await callback.answer("Устройство уже отсутствует", show_alert=True)
        await _render_account(callback, account)
        return
    await remnawave.delete_hwid_device(account.remnawave_user_id, device_hwid(selected) or "")
    await callback.answer("Устройство удалено", show_alert=True)
    await _render_account(callback, account)


@router.callback_query(F.data.startswith("device_delete_all:"))
async def device_delete_all(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    try:
        account_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        return
    async with SessionFactory() as session:
        _, account = await _owned_account(session, callback.from_user.id, account_id)
        cfg = await ensure_device_settings(session)
    if not account or not cfg.user_device_management_enabled:
        await callback.answer("Операция недоступна", show_alert=True); return
    devices = await remnawave.get_hwid_devices(account.remnawave_user_id)
    async with SessionFactory() as session:
        confirm_button = await device_button(
            session, "device_confirm_delete_all", callback_data=f"device_delete_all_confirm:{account_id}"
        )
        cancel_button = await device_button(
            session, "device_cancel", callback_data=f"devices_account:{account_id}"
        )
    await callback.message.edit_text(
        "⚠️ <b>Удалить все устройства?</b>\n\n"
        f"Сейчас зарегистрировано: <b>{len(devices)}</b>.\n"
        "Все HWID-записи этой подписки будут очищены. Ключ подписки при этом не меняется.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[confirm_button], [cancel_button]]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("device_delete_all_confirm:"))
async def device_delete_all_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    try:
        account_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        return
    async with SessionFactory() as session:
        _, account = await _owned_account(session, callback.from_user.id, account_id)
        cfg = await ensure_device_settings(session)
    if not account or not cfg.user_device_management_enabled:
        await callback.answer("Операция недоступна", show_alert=True); return
    await remnawave.delete_all_hwid_devices(account.remnawave_user_id)
    await callback.answer("Все устройства удалены", show_alert=True)
    await _render_account(callback, account)


@router.callback_query(F.data.startswith("device_revoke:"))
async def device_revoke(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    try:
        account_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        return
    async with SessionFactory() as session:
        _, account = await _owned_account(session, callback.from_user.id, account_id)
        cfg = await ensure_device_settings(session)
    if not account or not cfg.user_revoke_enabled:
        await callback.answer("Перевыпуск ключа сейчас недоступен", show_alert=True); return
    async with SessionFactory() as session:
        confirm_button = await device_button(
            session, "device_confirm_revoke", callback_data=f"device_revoke_confirm:{account_id}"
        )
        cancel_button = await device_button(
            session, "device_cancel", callback_data=f"devices_account:{account_id}"
        )
    await callback.message.edit_text(
        "⚠️ <b>Перевыпустить ключ подписки?</b>\n\n"
        "Старая ссылка подписки перестанет быть действительной. После перевыпуска нужно заново добавить новую ссылку на ваших устройствах.\n\n"
        "Срок, трафик и лимит устройств не изменятся.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[confirm_button], [cancel_button]]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("device_revoke_confirm:"))
async def device_revoke_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    try:
        account_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        return
    async with SessionFactory() as session:
        _, account = await _owned_account(session, callback.from_user.id, account_id)
        cfg = await ensure_device_settings(session)
    if not account or not cfg.user_revoke_enabled:
        await callback.answer("Операция недоступна", show_alert=True); return
    updated = await remnawave.with_operation(f"telegram-callback:{callback.id}").revoke_subscription(account.remnawave_user_id)
    if not updated:
        updated = await remnawave.get_user(account.remnawave_user_id)
    raw_url = str((updated or {}).get("subscriptionUrl") or "")
    async with SessionFactory() as session:
        new_url = await customer_subscription_url(
            session,
            telegram_user_id=owned_user.id,
            account=account,
            upstream_url=raw_url,
        )
    await callback.message.edit_text(
        "✅ <b>Ключ подписки перевыпущен</b>\n\n"
        "Старая ссылка больше не используется. Новая ссылка:\n"
        f"<code>{escape(new_url)}</code>\n\n"
        "Добавьте новую ссылку в VPN-приложение на нужных устройствах.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="📱 Устройства", callback_data=f"devices_account:{account_id}")],
            [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
        ]),
    )
    await callback.answer("Ключ перевыпущен")


@router.callback_query(F.data.startswith("device_buy:"))
async def device_buy(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    try:
        account_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        return
    async with SessionFactory() as session:
        user, account = await _owned_account(session, callback.from_user.id, account_id)
        if not user or not account:
            await callback.answer("Подписка не найдена", show_alert=True)
            return
    await callback.message.edit_text(
        "➕ <b>Дополнительное устройство</b>\n\n"
        "Откройте панель PAUK и войдите через Telegram. "
        "В разделе «Устройства» выберите подписку: кабинет покажет цену и новый лимит перед оплатой.",
        reply_markup=panel_checkout_keyboard(back=f"devices_account:{account_id}", back_label="К устройствам"),
    )
    await callback.answer()
