from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

from html import escape
from io import BytesIO

import qrcode
from aiogram import F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import BufferedInputFile, CallbackQuery, InlineKeyboardMarkup
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.client_ui import back_home_keyboard
from app.services.affiliate import customer_subscription_url
from app.services.message_ui import get_message_icons, status_label
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.setup_center import ensure_setup_defaults, get_setup_platform
from app.services.ui import ui_button

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


def _fmt_date(value: str | None) -> str:
    if not value:
        return "—"
    try:
        from datetime import datetime
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.strftime("%d.%m.%Y %H:%M")
    except Exception:
        return str(value)


async def _primary_account(telegram_id: int) -> tuple[VpnAccount | None, dict | None]:
    async with SessionFactory() as session:
        local = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == telegram_id))
        if local:
            accounts = list((await session.execute(
                select(VpnAccount).where(VpnAccount.telegram_user_id == local.id).order_by(VpnAccount.id)
            )).scalars().all())
        else:
            accounts = []
    for account in accounts:
        try:
            rw = await remnawave.get_user(account.remnawave_user_id)
        except RemnawaveError:
            continue
        if rw:
            return account, rw
    try:
        remote = await remnawave.get_users_by_telegram_id(telegram_id)
    except RemnawaveError:
        remote = []
    if remote:
        return None, remote[0]
    return None, None


async def _customer_url(session, telegram_id: int, account: VpnAccount | None, rw_user: dict | None) -> str:
    raw_url = str((rw_user or {}).get("subscriptionUrl") or "")
    if account is None:
        return raw_url
    local = await session.scalar(
        select(TelegramUser).where(TelegramUser.telegram_id == telegram_id)
    )
    if local is None:
        return raw_url
    return await customer_subscription_url(
        session,
        telegram_user_id=local.id,
        account=account,
        upstream_url=raw_url,
    )


async def render_setup_root(callback: CallbackQuery, *, force_fallback: bool = False) -> None:
    async with SessionFactory() as session:
        platforms = [p for p in await ensure_setup_defaults(session) if p.enabled]
        icons = await get_message_icons(session, "connect", "subscription", force_fallback=force_fallback)
        rows = []
        pairs = []
        for platform in platforms:
            key = f"setup_{platform.platform_key}"
            pairs.append(await ui_button(
                session,
                key,
                callback_data=f"setup_platform:{platform.platform_key}",
                label_override=platform.title,
                force_fallback=force_fallback,
            ))
        for i in range(0, len(pairs), 2):
            rows.append(pairs[i:i+2])
        rows.append([await ui_button(session, "setup_check", callback_data="setup_check", force_fallback=force_fallback)])
        rows.append([await ui_button(session, "my_subscription", callback_data="my_subscriptions", force_fallback=force_fallback)])
        rows.append([await ui_button(session, "client_back", callback_data="home", force_fallback=force_fallback)])
        kb = InlineKeyboardMarkup(inline_keyboard=rows)
    text = (
        f"{icons['connect']} <b>Подключить PAUK VPN</b>\n\n"
        "Выберите ваше устройство. Бот покажет рекомендуемое приложение, шаги подключения и ваш действующий ключ.\n\n"
        "<blockquote>Если VPN уже установлен, можно сразу проверить подписку или открыть её.</blockquote>"
    )
    try:
        await callback.message.edit_text(text, reply_markup=kb)
    except TelegramBadRequest as exc:
        if "custom emoji" not in str(exc).lower() or force_fallback:
            raise
        await render_setup_root(callback, force_fallback=True)


@router.callback_query(F.data == "setup_help")
async def setup_help(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    await render_setup_root(callback)
    await callback.answer()


@router.callback_query(F.data.startswith("setup_platform:"))
async def setup_platform(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    key = callback.data.split(":", 1)[1]
    account, rw_user = await _primary_account(callback.from_user.id)
    async with SessionFactory() as session:
        platform = await get_setup_platform(session, key)
        icons = await get_message_icons(session, "connect", "subscription", "warning")
        if platform is None or not platform.enabled:
            kb = await back_home_keyboard(session)
            await callback.message.edit_text("Платформа сейчас недоступна.", reply_markup=kb)
            await callback.answer(); return
        rows = []
        if platform.download_url.startswith(("https://", "http://")):
            rows.append([await ui_button(session, "setup_download", url=platform.download_url, label_override=f"Скачать {platform.app_name}")])
        sub_url = await _customer_url(
            session, callback.from_user.id, account, rw_user
        )
        if sub_url.startswith(("https://", "http://")):
            rows.append([await ui_button(session, "setup_open", url=sub_url)])
            rows.append([
                await ui_button(session, "setup_show_key", callback_data=f"setup_key:{key}"),
                await ui_button(session, "setup_qr", callback_data=f"setup_qr:{key}"),
            ])
        rows.append([await ui_button(session, "setup_check", callback_data=f"setup_check:{key}")])
        if account is not None:
            rows.append([await ui_button(session, "setup_reissue", callback_data=f"device_revoke:{account.id}")])
        rows.append([await ui_button(session, "setup_back", callback_data="setup_help")])
        kb = InlineKeyboardMarkup(inline_keyboard=rows)

    status_line = "Активной подписки пока нет. Сначала приобретите VPN."
    if rw_user:
        status = str(rw_user.get("status") or "—")
        status_line = f"Подписка: <b>{escape(status_label(status))}</b> · до <b>{_fmt_date(rw_user.get('expireAt'))}</b>"
    text = (
        f"{icons['connect']} <b>{escape(platform.title)}</b>\n\n"
        f"Рекомендуемое приложение: <b>{escape(platform.app_name)}</b>\n"
        f"{status_line}\n\n"
        f"<blockquote>{escape(platform.instruction_text)}</blockquote>\n\n"
        "Если после импорта VPN не подключается, сначала нажмите «Проверить подписку». Перевыпускайте ключ только если это действительно требуется."
    )
    await callback.message.edit_text(text, reply_markup=kb)
    await callback.answer()


@router.callback_query(F.data.startswith("setup_key:"))
async def setup_show_key(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    key = callback.data.split(":", 1)[1]
    account, rw_user = await _primary_account(callback.from_user.id)
    async with SessionFactory() as session:
        sub_url = await _customer_url(
            session, callback.from_user.id, account, rw_user
        )
        rows = []
        if sub_url.startswith(("https://", "http://")):
            rows.append([await ui_button(session, "setup_open", url=sub_url)])
        rows.append([await ui_button(session, "setup_back_platform", callback_data=f"setup_platform:{key}")])
        kb = InlineKeyboardMarkup(inline_keyboard=rows)
    if not sub_url:
        await callback.message.edit_text("⚠️ У этой подписки сейчас нет subscription URL.", reply_markup=kb)
    else:
        await callback.message.edit_text(
            "🔗 <b>Ваш ключ подписки</b>\n\n"
            f"<code>{escape(sub_url)}</code>\n\n"
            "Скопируйте ссылку и добавьте её в VPN-приложение как подписку по URL. Не публикуйте этот ключ.",
            reply_markup=kb,
        )
    await callback.answer()


@router.callback_query(F.data.startswith("setup_qr:"))
async def setup_qr(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    key = callback.data.split(":", 1)[1]
    account, rw_user = await _primary_account(callback.from_user.id)
    async with SessionFactory() as session:
        sub_url = await _customer_url(
            session, callback.from_user.id, account, rw_user
        )
        if not sub_url:
            await callback.answer("У подписки нет URL", show_alert=True); return
        image = qrcode.make(sub_url)
        buf = BytesIO(); image.save(buf, format="PNG")
        kb = InlineKeyboardMarkup(inline_keyboard=[
            [await ui_button(session, "setup_back_platform", callback_data=f"setup_platform:{key}")]
        ])
    await callback.message.answer_photo(
        BufferedInputFile(buf.getvalue(), filename="pauk_subscription_qr.png"),
        caption="▦ <b>QR-код PAUK VPN</b>\n\nОтсканируйте его на другом устройстве или в совместимом приложении. QR содержит ваш личный ключ — не пересылайте его посторонним.",
        reply_markup=kb,
    )
    await callback.answer("QR создан")


@router.callback_query(F.data.startswith("setup_check"))
async def setup_check(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    key = callback.data.split(":", 1)[1] if ":" in callback.data else None
    account, rw_user = await _primary_account(callback.from_user.id)
    async with SessionFactory() as session:
        icons = await get_message_icons(session, "paid", "warning", "error", "subscription")
        rows = []
        sub_url = await _customer_url(
            session, callback.from_user.id, account, rw_user
        )
        if sub_url.startswith(("https://", "http://")):
            rows.append([await ui_button(session, "setup_open", url=sub_url)])
        if account is not None:
            rows.append([await ui_button(session, "setup_reissue", callback_data=f"device_revoke:{account.id}")])
        rows.append([await ui_button(session, "setup_back_platform", callback_data=(f"setup_platform:{key}" if key else "setup_help"))])
        kb = InlineKeyboardMarkup(inline_keyboard=rows)
    if not rw_user:
        text = f"{icons['error']} <b>Подписка не найдена</b>\n\nУ вашего Telegram-аккаунта нет доступной VPN-подписки."
    else:
        status = str(rw_user.get("status") or "—")
        has_url = bool(rw_user.get("subscriptionUrl"))
        ok = status.upper() in {"ACTIVE", "ENABLED"} and has_url
        icon = icons['paid'] if ok else icons['warning']
        conclusion = (
            "Серверная часть подписки выглядит исправной. Если приложение всё равно не подключается — обновите профиль, попробуйте другой сервер или обратитесь в поддержку."
            if ok else
            "Подписка требует внимания. Проверьте статус и срок. Перевыпуск ключа используйте только после проверки."
        )
        text = (
            f"{icon} <b>Проверка подписки</b>\n\n"
            "<blockquote>"
            f"Статус: <b>{escape(status_label(status))}</b>\n"
            f"Действует до: <b>{_fmt_date(rw_user.get('expireAt'))}</b>\n"
            f"Subscription URL: <b>{'✅ есть' if has_url else '❌ отсутствует'}</b>"
            "</blockquote>\n\n"
            f"{conclusion}"
        )
    await callback.message.edit_text(text, reply_markup=kb)
    await callback.answer()
