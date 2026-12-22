from __future__ import annotations

from datetime import UTC, datetime
from html import escape

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.support import SupportTicket
from app.models.user import TelegramUser
from app.models.web_portal import WebCustomer, WebSupportMessage, WebSupportTicket
from app.services.audit import audit_admin_action
from app.services.message_ui import get_message_icons
from app.services.support import (
    CATEGORY_LABELS,
    STATUS_LABELS,
    add_ticket_message,
    admin_ticket_keyboard,
    close_ticket,
    create_ticket,
    ensure_support_settings,
    notify_admins_new_message,
    open_ticket_count,
    reopen_ticket,
    ticket_messages,
)
from app.services.ui import ui_button
from app.services.users import upsert_telegram_user

router = Router()
settings = get_settings()


class SupportState(StatesGroup):
    new_message = State()
    user_reply = State()
    admin_reply = State()
    web_admin_reply = State()


def _is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


def _media(message: Message) -> tuple[str | None, str | None, str | None]:
    if message.photo:
        return "PHOTO", message.photo[-1].file_id, None
    if message.document:
        return "DOCUMENT", message.document.file_id, message.document.file_name
    if message.video:
        return "VIDEO", message.video.file_id, message.video.file_name
    return None, None, None


def _message_text(message: Message) -> str | None:
    value = message.text if message.text is not None else message.caption
    value = (value or "").strip()
    return value[:4000] if value else None


def _format_history(rows) -> str:
    if not rows:
        return "Сообщений пока нет."
    parts = []
    for row in rows:
        who = "👤 Вы" if row.sender_type == "USER" else "🎧 Поддержка" if row.sender_type == "ADMIN" else "ℹ️ Система"
        body = escape((row.text or "").strip()[:500]) if row.text else {
            "PHOTO": "📷 Фото",
            "DOCUMENT": f"📎 {escape(row.file_name or 'Документ')}",
            "VIDEO": "🎞 Видео",
        }.get(row.media_type or "", "Сообщение")
        parts.append(f"<b>{who}</b>: {body}")
    return "\n\n".join(parts)


async def _support_home(callback: CallbackQuery) -> None:
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        cfg = await ensure_support_settings(session)
        user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id))
        active = await open_ticket_count(session, user.id) if user else 0
        icons = await get_message_icons(session, "support")
        rows = []
        if cfg.enabled:
            rows.append([await ui_button(session, "support_new", callback_data="support_new")])
        rows.append([await ui_button(session, "support_my", callback_data="support_my")])
        if cfg.external_support_enabled and settings.support_url.startswith(("http://", "https://", "tg://")):
            rows.append([await ui_button(session, "support_external", url=settings.support_url)])
        rows.append([await ui_button(session, "client_back", callback_data="home")])
    text = (
        f"{icons['support']} <b>Поддержка PAUK VPN</b>\n\n"
        "Создайте обращение прямо здесь. Переписка с поддержкой останется в боте, а история сохранится.\n\n"
        f"Открытых обращений: <b>{active}</b>\n"
        f"Статус центра: {'✅ работает' if cfg.enabled else '⛔ временно закрыт'}"
    )
    await callback.message.edit_text(text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data == "support")
async def support_home(callback: CallbackQuery, state: FSMContext):
    await state.clear()
    await _support_home(callback)


@router.callback_query(F.data == "support_new")
async def support_new(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        cfg = await ensure_support_settings(session)
        user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id))
        if not cfg.enabled:
            await callback.answer("Поддержка временно не принимает новые обращения.", show_alert=True)
            return
        if user and await open_ticket_count(session, user.id) >= cfg.max_open_per_user:
            await callback.answer(f"У вас уже {cfg.max_open_per_user} открытых обращения. Ответьте в существующем тикете.", show_alert=True)
            return
    rows = [
        [InlineKeyboardButton(text="🌐 VPN не подключается", callback_data="support_cat:VPN")],
        [InlineKeyboardButton(text="💳 Оплата", callback_data="support_cat:PAYMENT")],
        [InlineKeyboardButton(text="📱 Устройства / ключ", callback_data="support_cat:DEVICE")],
        [InlineKeyboardButton(text="💬 Другое", callback_data="support_cat:OTHER")],
        [InlineKeyboardButton(text="⬅️ Поддержка", callback_data="support")],
    ]
    await callback.message.edit_text(
        "🎧 <b>Новое обращение</b>\n\nВыберите тему вопроса:",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("support_cat:"))
async def support_category(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not callback.data:
        return
    category = callback.data.split(":", 1)[1]
    if category not in CATEGORY_LABELS:
        return
    await state.set_state(SupportState.new_message)
    await state.update_data(category=category)
    await callback.message.edit_text(
        "🎧 <b>Опишите проблему</b>\n\n"
        f"Тема: <b>{escape(CATEGORY_LABELS[category])}</b>\n\n"
        "Отправьте одно сообщение. Можно приложить скриншот, фото, видео или документ.\n\n"
        "/cancel — отмена"
    )
    await callback.answer()


@router.message(SupportState.new_message)
async def support_new_message(message: Message, state: FSMContext):
    if not message.from_user:
        return
    if (message.text or "").strip().lower() == "/cancel":
        await state.clear(); await message.answer("Обращение отменено."); return
    text = _message_text(message)
    media_type, file_id, file_name = _media(message)
    if not text and not file_id:
        await message.answer("Отправьте текст, фото, видео или документ. Или /cancel.")
        return
    data = await state.get_data()
    category = str(data.get("category") or "OTHER")
    async with SessionFactory() as session:
        cfg = await ensure_support_settings(session)
        if media_type and not cfg.allow_media:
            await message.answer("Вложения сейчас отключены. Отправьте вопрос текстом.")
            return
        user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == message.from_user.id))
        if user is None:
            user = await upsert_telegram_user(session, message.from_user)
        if await open_ticket_count(session, user.id) >= cfg.max_open_per_user:
            await state.clear()
            await message.answer("Достигнут лимит открытых обращений. Ответьте в одном из существующих тикетов.")
            return
        ticket = await create_ticket(
            session, user=user, category=category, text=text,
            media_type=media_type, file_id=file_id, file_name=file_name,
        )
        notify = cfg.notify_admins
    await state.clear()
    if notify:
        await notify_admins_new_message(
            message.bot, ticket=ticket, user=user, text=text, media_type=media_type,
            file_id=file_id, is_new_ticket=True,
        )
    await message.answer(
        f"✅ <b>Обращение #{ticket.id} создано</b>\n\n"
        "Поддержка получила сообщение. Ответ придёт прямо сюда в Telegram.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="💬 Открыть обращение", callback_data=f"support_ticket:{ticket.id}")],
            [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
        ]),
    )


@router.callback_query(F.data == "support_my")
async def support_my(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id))
        tickets = [] if user is None else list((await session.execute(
            select(SupportTicket).where(SupportTicket.telegram_user_id == user.id)
            .order_by(SupportTicket.last_message_at.desc(), SupportTicket.id.desc()).limit(20)
        )).scalars().all())
    rows = []
    for t in tickets:
        label = f"#{t.id} · {STATUS_LABELS.get(t.status, t.status)} · {CATEGORY_LABELS.get(t.category, t.category)}"
        rows.append([InlineKeyboardButton(text=label[:64], callback_data=f"support_ticket:{t.id}")])
    rows.append([InlineKeyboardButton(text="➕ Новое обращение", callback_data="support_new")])
    rows.append([InlineKeyboardButton(text="⬅️ Поддержка", callback_data="support")])
    await callback.message.edit_text(
        "🎧 <b>Мои обращения</b>\n\n" + (f"Показано: <b>{len(tickets)}</b>" if tickets else "Обращений пока нет."),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


async def _load_user_ticket(session, telegram_id: int, ticket_id: int):
    user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == telegram_id))
    if user is None:
        return None, None
    ticket = await session.get(SupportTicket, ticket_id)
    if ticket is None or ticket.telegram_user_id != user.id:
        return user, None
    return user, ticket


@router.callback_query(F.data.startswith("support_ticket:"))
async def support_ticket_view(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        _, ticket = await _load_user_ticket(session, callback.from_user.id, ticket_id)
        if not ticket:
            await callback.answer("Обращение не найдено.", show_alert=True); return
        history = await ticket_messages(session, ticket.id)
    rows = []
    if ticket.status != "CLOSED":
        rows.append([InlineKeyboardButton(text="✍️ Ответить", callback_data=f"support_reply:{ticket.id}")])
        rows.append([InlineKeyboardButton(text="✅ Закрыть обращение", callback_data=f"support_close:{ticket.id}")])
    else:
        rows.append([InlineKeyboardButton(text="↩️ Открыть снова", callback_data=f"support_reopen:{ticket.id}")])
    rows.append([InlineKeyboardButton(text="⬅️ Мои обращения", callback_data="support_my")])
    text = (
        f"🎧 <b>Обращение #{ticket.id}</b>\n\n"
        f"Тема: <b>{escape(CATEGORY_LABELS.get(ticket.category, ticket.category))}</b>\n"
        f"Статус: <b>{escape(STATUS_LABELS.get(ticket.status, ticket.status))}</b>\n\n"
        f"{_format_history(history)}"
    )
    await callback.message.edit_text(text[:4000], reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data.startswith("support_reply:"))
async def support_reply_start(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        _, ticket = await _load_user_ticket(session, callback.from_user.id, ticket_id)
        if not ticket or ticket.status == "CLOSED":
            await callback.answer("Обращение закрыто или не найдено.", show_alert=True); return
    await state.set_state(SupportState.user_reply)
    await state.update_data(ticket_id=ticket_id)
    await callback.message.edit_text(
        f"✍️ <b>Ответ в обращение #{ticket_id}</b>\n\nОтправьте текст или вложение.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(SupportState.user_reply)
async def support_reply_message(message: Message, state: FSMContext):
    if not message.from_user:
        return
    if (message.text or "").strip().lower() == "/cancel":
        await state.clear(); await message.answer("Отменено."); return
    text = _message_text(message); media_type, file_id, file_name = _media(message)
    if not text and not file_id:
        await message.answer("Отправьте текст или вложение. Или /cancel."); return
    data = await state.get_data(); ticket_id = int(data.get("ticket_id", 0))
    async with SessionFactory() as session:
        cfg = await ensure_support_settings(session)
        user, ticket = await _load_user_ticket(session, message.from_user.id, ticket_id)
        if not user or not ticket or ticket.status == "CLOSED":
            await state.clear(); await message.answer("Обращение закрыто или не найдено."); return
        if media_type and not cfg.allow_media:
            await message.answer("Вложения сейчас отключены. Отправьте ответ текстом."); return
        await add_ticket_message(
            session, ticket=ticket, sender_type="USER", sender_telegram_id=message.from_user.id,
            text=text, media_type=media_type, file_id=file_id, file_name=file_name,
        )
        notify = cfg.notify_admins
    await state.clear()
    if notify:
        await notify_admins_new_message(
            message.bot, ticket=ticket, user=user, text=text, media_type=media_type,
            file_id=file_id, is_new_ticket=False,
        )
    await message.answer(
        f"✅ Ответ добавлен в обращение #{ticket.id}.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="💬 Открыть обращение", callback_data=f"support_ticket:{ticket.id}")]
        ]),
    )


@router.callback_query(F.data.startswith("support_close:"))
async def support_close(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        _, ticket = await _load_user_ticket(session, callback.from_user.id, ticket_id)
        if not ticket:
            await callback.answer("Обращение не найдено.", show_alert=True); return
        await close_ticket(session, ticket)
    await callback.message.edit_text(
        f"✅ <b>Обращение #{ticket_id} закрыто</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="↩️ Открыть снова", callback_data=f"support_reopen:{ticket_id}")],
            [InlineKeyboardButton(text="⬅️ Мои обращения", callback_data="support_my")],
        ]),
    )
    await callback.answer("Обращение закрыто")


@router.callback_query(F.data.startswith("support_reopen:"))
async def support_reopen(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        _, ticket = await _load_user_ticket(session, callback.from_user.id, ticket_id)
        if not ticket:
            await callback.answer("Обращение не найдено.", show_alert=True); return
        await reopen_ticket(session, ticket)
    await callback.message.edit_text(
        f"↩️ <b>Обращение #{ticket_id} снова открыто</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="💬 Открыть обращение", callback_data=f"support_ticket:{ticket_id}")],
            [InlineKeyboardButton(text="⬅️ Мои обращения", callback_data="support_my")],
        ]),
    )
    await callback.answer("Обращение открыто снова")


# ----------------------- ADMIN -----------------------

@router.callback_query(F.data == "admin_support")
async def admin_support(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        cfg = await ensure_support_settings(session)
        open_count = int(await session.scalar(select(func.count()).select_from(SupportTicket).where(SupportTicket.status == "OPEN")) or 0)
        answered_count = int(await session.scalar(select(func.count()).select_from(SupportTicket).where(SupportTicket.status == "ANSWERED")) or 0)
        closed_count = int(await session.scalar(select(func.count()).select_from(SupportTicket).where(SupportTicket.status == "CLOSED")) or 0)
        tickets = list((await session.execute(
            select(SupportTicket).where(SupportTicket.status.in_(["OPEN", "ANSWERED"]))
            .order_by(SupportTicket.last_message_at.desc()).limit(20)
        )).scalars().all())
        web_open_count = int(await session.scalar(
            select(func.count()).select_from(WebSupportTicket).where(
                WebSupportTicket.status.in_(["OPEN", "IN_PROGRESS", "ANSWERED"])
            )
        ) or 0)
    rows = [
        [InlineKeyboardButton(text=f"{'✅' if cfg.enabled else '⛔'} Новые обращения", callback_data="admin_support_toggle")],
        [InlineKeyboardButton(text=f"{'✅' if cfg.notify_admins else '⛔'} Уведомлять админов", callback_data="admin_support_notify_toggle")],
        [InlineKeyboardButton(text=f"{'✅' if cfg.allow_media else '⛔'} Вложения", callback_data="admin_support_media_toggle")],
        [InlineKeyboardButton(text=f"🌐 Обращения сайта · {web_open_count}", callback_data="admin_web_support")],
    ]
    for t in tickets:
        label = f"#{t.id} · {STATUS_LABELS.get(t.status, t.status)} · {CATEGORY_LABELS.get(t.category, t.category)}"
        rows.append([InlineKeyboardButton(text=label[:64], callback_data=f"admin_support_ticket:{t.id}")])
    rows.append([InlineKeyboardButton(text="📚 Последние 50", callback_data="admin_support_all")])
    rows.append([InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")])
    text = (
        "🎧 <b>Центр поддержки</b> · v1.1.0\n\n"
        f"🟠 Открыты: <b>{open_count}</b>\n"
        f"🔵 Ответ поддержки: <b>{answered_count}</b>\n"
        f"✅ Закрыты: <b>{closed_count}</b>\n\n"
        f"🌐 С сайта: <b>{web_open_count}</b> активных\n\n"
        "Ниже показаны активные обращения, начиная с самых свежих."
    )
    await callback.message.edit_text(text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data == "admin_web_support")
async def admin_web_support(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        tickets = list((await session.execute(
            select(WebSupportTicket)
            .order_by(WebSupportTicket.updated_at.desc(), WebSupportTicket.id.desc())
            .limit(50)
        )).scalars().all())
    rows = [[InlineKeyboardButton(
        text=f"🌐 #{ticket.id} · {ticket.status} · {ticket.subject}"[:64],
        callback_data=f"admin_web_ticket:{ticket.id}",
    )] for ticket in tickets]
    rows.append([InlineKeyboardButton(text="⬅️ Центр поддержки", callback_data="admin_support")])
    await callback.message.edit_text(
        "🌐 <b>Обращения с сайта</b>\n\n" + (
            f"Показано: <b>{len(tickets)}</b>" if tickets else "Обращений пока нет."
        ),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_web_ticket:"))
async def admin_web_ticket(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        ticket = await session.get(WebSupportTicket, ticket_id)
        if ticket is None:
            await callback.answer("Обращение не найдено.", show_alert=True)
            return
        customer = await session.get(WebCustomer, ticket.web_customer_id)
        messages = list((await session.execute(
            select(WebSupportMessage)
            .where(WebSupportMessage.ticket_id == ticket.id)
            .order_by(WebSupportMessage.id)
        )).scalars().all())
    history = "\n\n".join(
        f"<b>{'🎧 Поддержка' if row.sender_type == 'ADMIN' else '🌐 Клиент'}</b>: "
        f"{escape(row.text[:700])}"
        for row in messages[-12:]
    ) or "Сообщений пока нет."
    rows = []
    if ticket.status != "CLOSED":
        rows.append([InlineKeyboardButton(text="✍️ Ответить", callback_data=f"admin_web_reply:{ticket.id}")])
        rows.append([InlineKeyboardButton(text="✅ Закрыть", callback_data=f"admin_web_close:{ticket.id}")])
    rows.append([InlineKeyboardButton(text="⬅️ Обращения сайта", callback_data="admin_web_support")])
    await callback.message.edit_text(
        (
            f"🌐 <b>Обращение с сайта #{ticket.id}</b>\n\n"
            f"Статус: <b>{escape(ticket.status)}</b>\n"
            f"Категория: <b>{escape(ticket.category)}</b>\n"
            f"Тема: <b>{escape(ticket.subject)}</b>\n"
            f"Клиент: <code>{escape(customer.public_id if customer else '—')}</code>\n\n"
            f"{history}"
        )[:4000],
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_web_reply:"))
async def admin_web_reply_start(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        ticket = await session.get(WebSupportTicket, ticket_id)
        if ticket is None or ticket.status == "CLOSED":
            await callback.answer("Обращение закрыто или не найдено.", show_alert=True)
            return
    await state.set_state(SupportState.web_admin_reply)
    await state.update_data(web_ticket_id=ticket_id)
    await callback.message.edit_text(
        f"✍️ <b>Ответ на веб-обращение #{ticket_id}</b>\n\n"
        "Отправьте текст. Клиент увидит его в личном разделе поддержки на сайте.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(SupportState.web_admin_reply)
async def admin_web_reply_message(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    if (message.text or "").strip().lower() == "/cancel":
        await state.clear()
        await message.answer("Отменено.")
        return
    text = _message_text(message)
    if not text:
        await message.answer("Для сайта отправьте текстовый ответ или /cancel.")
        return
    data = await state.get_data()
    ticket_id = int(data.get("web_ticket_id", 0))
    async with SessionFactory() as session:
        ticket = await session.get(WebSupportTicket, ticket_id)
        if ticket is None or ticket.status == "CLOSED":
            await state.clear()
            await message.answer("Обращение закрыто или не найдено.")
            return
        session.add(WebSupportMessage(
            ticket_id=ticket.id,
            sender_type="ADMIN",
            sender_admin_telegram_id=message.from_user.id,
            text=text,
        ))
        ticket.status = "ANSWERED"
        ticket.last_message_preview = text[:240]
        await session.commit()
        await audit_admin_action(
            session,
            admin_telegram_id=message.from_user.id,
            action="web_support_ticket_reply",
            details={"web_ticket_id": ticket.id, "web_customer_id": ticket.web_customer_id},
        )
    await state.clear()
    await message.answer(
        f"✅ Ответ сохранён в веб-обращении #{ticket_id}.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[
            InlineKeyboardButton(text="🌐 Открыть обращение", callback_data=f"admin_web_ticket:{ticket_id}")
        ]]),
    )


@router.callback_query(F.data.startswith("admin_web_close:"))
async def admin_web_close(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        ticket = await session.get(WebSupportTicket, ticket_id)
        if ticket is None:
            await callback.answer("Обращение не найдено.", show_alert=True)
            return
        ticket.status = "CLOSED"
        ticket.closed_at = datetime.now(UTC)
        await session.commit()
    await callback.message.edit_text(
        f"✅ <b>Веб-обращение #{ticket_id} закрыто</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[
            InlineKeyboardButton(text="⬅️ Обращения сайта", callback_data="admin_web_support")
        ]]),
    )
    await callback.answer("Закрыто")


@router.callback_query(F.data == "admin_support_all")
async def admin_support_all(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        tickets = list((await session.execute(
            select(SupportTicket).order_by(SupportTicket.last_message_at.desc()).limit(50)
        )).scalars().all())
    rows = [[InlineKeyboardButton(
        text=f"#{t.id} · {STATUS_LABELS.get(t.status, t.status)} · {CATEGORY_LABELS.get(t.category, t.category)}"[:64],
        callback_data=f"admin_support_ticket:{t.id}",
    )] for t in tickets]
    rows.append([InlineKeyboardButton(text="⬅️ Поддержка", callback_data="admin_support")])
    await callback.message.edit_text(
        "📚 <b>Последние обращения</b>\n\n" + (f"Показано: <b>{len(tickets)}</b>" if tickets else "Обращений нет."),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_support_ticket:"))
async def admin_support_ticket(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        ticket = await session.get(SupportTicket, ticket_id)
        if not ticket:
            await callback.answer("Обращение не найдено.", show_alert=True); return
        user = await session.get(TelegramUser, ticket.telegram_user_id)
        history = await ticket_messages(session, ticket.id)
    username = f"@{user.username}" if user and user.username else "—"
    text = (
        f"🎧 <b>Обращение #{ticket.id}</b>\n\n"
        f"Статус: <b>{escape(STATUS_LABELS.get(ticket.status, ticket.status))}</b>\n"
        f"Тема: <b>{escape(CATEGORY_LABELS.get(ticket.category, ticket.category))}</b>\n"
        f"Клиент: <code>{user.telegram_id if user else '—'}</code> · {username}\n"
        f"Назначен: <code>{ticket.assigned_admin_telegram_id or '—'}</code>\n\n"
        f"{_format_history(history)}"
    )
    await callback.message.edit_text(text[:4000], reply_markup=admin_ticket_keyboard(ticket.id, closed=ticket.status == "CLOSED"))
    await callback.answer()


@router.callback_query(F.data.startswith("admin_support_reply:"))
async def admin_support_reply_start(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        ticket = await session.get(SupportTicket, ticket_id)
        if not ticket or ticket.status == "CLOSED":
            await callback.answer("Обращение закрыто или не найдено.", show_alert=True); return
    await state.set_state(SupportState.admin_reply)
    await state.update_data(ticket_id=ticket_id)
    await callback.message.edit_text(
        f"✍️ <b>Ответ клиенту по обращению #{ticket_id}</b>\n\n"
        "Отправьте текст, фото, видео или документ.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(SupportState.admin_reply)
async def admin_support_reply_message(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    if (message.text or "").strip().lower() == "/cancel":
        await state.clear(); await message.answer("Отменено."); return
    text = _message_text(message); media_type, file_id, file_name = _media(message)
    if not text and not file_id:
        await message.answer("Отправьте текст или вложение. Или /cancel."); return
    data = await state.get_data(); ticket_id = int(data.get("ticket_id", 0))
    async with SessionFactory() as session:
        cfg = await ensure_support_settings(session)
        if media_type and not cfg.allow_media:
            await message.answer("Вложения отключены в настройках поддержки."); return
        ticket = await session.get(SupportTicket, ticket_id)
        if not ticket or ticket.status == "CLOSED":
            await state.clear(); await message.answer("Обращение закрыто или не найдено."); return
        user = await session.get(TelegramUser, ticket.telegram_user_id)
        await add_ticket_message(
            session, ticket=ticket, sender_type="ADMIN", sender_telegram_id=message.from_user.id,
            text=text, media_type=media_type, file_id=file_id, file_name=file_name,
        )
        await audit_admin_action(
            session, admin_telegram_id=message.from_user.id, action="support_ticket_reply",
            telegram_user_id=ticket.telegram_user_id, details={"ticket_id": ticket.id}, commit=True,
        )
    await state.clear()
    if user:
        caption = f"🎧 <b>Ответ поддержки по обращению #{ticket.id}</b>"
        try:
            if media_type == "PHOTO" and file_id:
                await message.bot.send_photo(user.telegram_id, file_id, caption=caption + (f"\n\n{escape(text)}" if text else ""), reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="💬 Ответить", callback_data=f"support_reply:{ticket.id}")],[InlineKeyboardButton(text="✅ Закрыть", callback_data=f"support_close:{ticket.id}")]]))
            elif media_type == "DOCUMENT" and file_id:
                await message.bot.send_document(user.telegram_id, file_id, caption=caption + (f"\n\n{escape(text)}" if text else ""), reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="💬 Ответить", callback_data=f"support_reply:{ticket.id}")],[InlineKeyboardButton(text="✅ Закрыть", callback_data=f"support_close:{ticket.id}")]]))
            elif media_type == "VIDEO" and file_id:
                await message.bot.send_video(user.telegram_id, file_id, caption=caption + (f"\n\n{escape(text)}" if text else ""), reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="💬 Ответить", callback_data=f"support_reply:{ticket.id}")],[InlineKeyboardButton(text="✅ Закрыть", callback_data=f"support_close:{ticket.id}")]]))
            else:
                await message.bot.send_message(user.telegram_id, caption + f"\n\n{escape(text or '')}", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="💬 Ответить", callback_data=f"support_reply:{ticket.id}")],[InlineKeyboardButton(text="✅ Закрыть", callback_data=f"support_close:{ticket.id}")]]))
        except Exception as exc:
            await message.answer(f"⚠️ Ответ сохранён, но клиенту не удалось доставить сообщение: {escape(str(exc)[:300])}")
            return
    await message.answer(
        f"✅ Ответ отправлен по обращению #{ticket.id}.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🎧 Открыть обращение", callback_data=f"admin_support_ticket:{ticket.id}")]]),
    )


@router.callback_query(F.data.startswith("admin_support_close:"))
async def admin_support_close(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        ticket = await session.get(SupportTicket, ticket_id)
        if not ticket:
            await callback.answer("Не найдено", show_alert=True); return
        user = await session.get(TelegramUser, ticket.telegram_user_id)
        await close_ticket(session, ticket)
        await audit_admin_action(session, admin_telegram_id=callback.from_user.id, action="support_ticket_close", telegram_user_id=ticket.telegram_user_id, details={"ticket_id": ticket.id})
    if user:
        try:
            await callback.bot.send_message(user.telegram_id, f"✅ Обращение #{ticket.id} закрыто поддержкой.")
        except Exception:
            pass
    await callback.message.edit_text(
        f"✅ <b>Обращение #{ticket_id} закрыто</b>",
        reply_markup=admin_ticket_keyboard(ticket_id, closed=True),
    )
    await callback.answer("Закрыто")


@router.callback_query(F.data.startswith("admin_support_reopen:"))
async def admin_support_reopen(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        ticket = await session.get(SupportTicket, ticket_id)
        if not ticket:
            await callback.answer("Не найдено", show_alert=True); return
        await reopen_ticket(session, ticket)
    await callback.message.edit_text(
        f"↩️ <b>Обращение #{ticket_id} открыто снова</b>",
        reply_markup=admin_ticket_keyboard(ticket_id, closed=False),
    )
    await callback.answer("Открыто снова")


@router.callback_query(F.data.startswith("admin_support_client:"))
async def admin_support_client(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    ticket_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        ticket = await session.get(SupportTicket, ticket_id)
    if not ticket:
        await callback.answer("Не найдено", show_alert=True); return
    callback.data = f"admin_client:{ticket.telegram_user_id}"
    # Reuse existing admin client handler through Telegram callback on the next click.
    await callback.message.edit_text(
        f"👤 Клиент обращения #{ticket.id}",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="👤 Открыть карточку клиента", callback_data=f"admin_client:{ticket.telegram_user_id}")],
            [InlineKeyboardButton(text="⬅️ Обращение", callback_data=f"admin_support_ticket:{ticket.id}")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_support_toggle")
async def admin_support_toggle(callback: CallbackQuery, state: FSMContext):
    if not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session:
        cfg = await ensure_support_settings(session); cfg.enabled = not cfg.enabled; await session.commit()
    await admin_support(callback, state)


@router.callback_query(F.data == "admin_support_notify_toggle")
async def admin_support_notify_toggle(callback: CallbackQuery, state: FSMContext):
    if not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session:
        cfg = await ensure_support_settings(session); cfg.notify_admins = not cfg.notify_admins; await session.commit()
    await admin_support(callback, state)


@router.callback_query(F.data == "admin_support_media_toggle")
async def admin_support_media_toggle(callback: CallbackQuery, state: FSMContext):
    if not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session:
        cfg = await ensure_support_settings(session); cfg.allow_media = not cfg.allow_media; await session.commit()
    await admin_support(callback, state)
