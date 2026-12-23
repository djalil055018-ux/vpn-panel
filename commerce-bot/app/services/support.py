from __future__ import annotations

from datetime import UTC, datetime
from html import escape
from uuid import uuid4

from aiogram import Bot
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models.support import SupportMessage, SupportSettings, SupportTicket
from app.models.user import TelegramUser

settings = get_settings()

CATEGORY_LABELS = {
    "VPN": "VPN не подключается",
    "PAYMENT": "Оплата",
    "DEVICE": "Устройства / ключ",
    "OTHER": "Другое",
}
STATUS_LABELS = {
    "OPEN": "🟠 Открыт",
    "ANSWERED": "🔵 Ответ поддержки",
    "CLOSED": "✅ Закрыт",
}


async def ensure_support_settings(session: AsyncSession) -> SupportSettings:
    cfg = await session.get(SupportSettings, 1)
    if cfg is None:
        cfg = SupportSettings(id=1)
        session.add(cfg)
        await session.commit()
        await session.refresh(cfg)
    return cfg


async def open_ticket_count(session: AsyncSession, telegram_user_id: int) -> int:
    value = await session.scalar(
        select(func.count()).select_from(SupportTicket).where(
            SupportTicket.telegram_user_id == telegram_user_id,
            SupportTicket.status.in_(["OPEN", "ANSWERED"]),
        )
    )
    return int(value or 0)


def _preview(text: str | None, media_type: str | None) -> str:
    cleaned = " ".join((text or "").split()).strip()
    if cleaned:
        return cleaned[:240]
    return {
        "PHOTO": "📷 Фото",
        "DOCUMENT": "📎 Документ",
        "VIDEO": "🎞 Видео",
    }.get(media_type or "", "Сообщение")


async def create_ticket(
    session: AsyncSession,
    *,
    user: TelegramUser,
    category: str,
    text: str | None,
    media_type: str | None = None,
    file_id: str | None = None,
    file_name: str | None = None,
) -> SupportTicket:
    now = datetime.now(UTC)
    ticket = SupportTicket(
        public_id=str(uuid4()),
        telegram_user_id=user.id,
        category=category if category in CATEGORY_LABELS else "OTHER",
        status="OPEN",
        last_message_preview=_preview(text, media_type),
        last_message_at=now,
    )
    session.add(ticket)
    await session.flush()
    session.add(SupportMessage(
        ticket_id=ticket.id,
        sender_type="USER",
        sender_telegram_id=user.telegram_id,
        text=text,
        media_type=media_type,
        file_id=file_id,
        file_name=file_name,
    ))
    await session.commit()
    await session.refresh(ticket)
    return ticket


async def add_ticket_message(
    session: AsyncSession,
    *,
    ticket: SupportTicket,
    sender_type: str,
    sender_telegram_id: int | None,
    text: str | None,
    media_type: str | None = None,
    file_id: str | None = None,
    file_name: str | None = None,
) -> SupportMessage:
    row = SupportMessage(
        ticket_id=ticket.id,
        sender_type=sender_type,
        sender_telegram_id=sender_telegram_id,
        text=text,
        media_type=media_type,
        file_id=file_id,
        file_name=file_name,
    )
    session.add(row)
    ticket.last_message_preview = _preview(text, media_type)
    ticket.last_message_at = datetime.now(UTC)
    ticket.closed_at = None
    ticket.status = "OPEN" if sender_type == "USER" else "ANSWERED"
    if sender_type == "ADMIN":
        ticket.assigned_admin_telegram_id = sender_telegram_id
    await session.commit()
    await session.refresh(row)
    return row


async def close_ticket(session: AsyncSession, ticket: SupportTicket) -> None:
    ticket.status = "CLOSED"
    ticket.closed_at = datetime.now(UTC)
    await session.commit()


async def reopen_ticket(session: AsyncSession, ticket: SupportTicket) -> None:
    ticket.status = "OPEN"
    ticket.closed_at = None
    ticket.last_message_at = datetime.now(UTC)
    await session.commit()


async def ticket_messages(session: AsyncSession, ticket_id: int, limit: int = 8) -> list[SupportMessage]:
    rows = list((await session.execute(
        select(SupportMessage)
        .where(SupportMessage.ticket_id == ticket_id)
        .order_by(SupportMessage.id.desc())
        .limit(limit)
    )).scalars().all())
    rows.reverse()
    return rows


def admin_ticket_keyboard(ticket_id: int, *, closed: bool = False) -> InlineKeyboardMarkup:
    rows = []
    if not closed:
        rows.append([InlineKeyboardButton(text="✍️ Ответить", callback_data=f"admin_support_reply:{ticket_id}")])
        rows.append([InlineKeyboardButton(text="✅ Закрыть", callback_data=f"admin_support_close:{ticket_id}")])
    else:
        rows.append([InlineKeyboardButton(text="↩️ Открыть снова", callback_data=f"admin_support_reopen:{ticket_id}")])
    rows.append([InlineKeyboardButton(text="👤 Карточка клиента", callback_data=f"admin_support_client:{ticket_id}")])
    rows.append([InlineKeyboardButton(text="🎧 Все обращения", callback_data="admin_support")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def notify_admins_new_message(
    bot: Bot,
    *,
    ticket: SupportTicket,
    user: TelegramUser,
    text: str | None,
    media_type: str | None,
    file_id: str | None,
    is_new_ticket: bool,
) -> None:
    if not settings.admin_ids:
        return
    title = "🆕 Новое обращение" if is_new_ticket else "💬 Новый ответ клиента"
    username = f"@{user.username}" if user.username else "—"
    body = (
        f"{title} <b>#{ticket.id}</b>\n\n"
        f"Категория: <b>{CATEGORY_LABELS.get(ticket.category, ticket.category)}</b>\n"
        f"Клиент: <code>{user.telegram_id}</code> · {username}\n"
        f"Сообщение: {escape(_preview(text, media_type))}"
    )
    for admin_id in settings.admin_ids:
        try:
            await bot.send_message(admin_id, body, reply_markup=admin_ticket_keyboard(ticket.id))
            if media_type == "PHOTO" and file_id:
                await bot.send_photo(admin_id, file_id, caption=f"Вложение к обращению #{ticket.id}")
            elif media_type == "DOCUMENT" and file_id:
                await bot.send_document(admin_id, file_id, caption=f"Вложение к обращению #{ticket.id}")
            elif media_type == "VIDEO" and file_id:
                await bot.send_video(admin_id, file_id, caption=f"Вложение к обращению #{ticket.id}")
        except Exception:
            # One unavailable admin must not break ticket creation.
            continue
