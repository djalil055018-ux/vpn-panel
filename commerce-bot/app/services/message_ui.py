from __future__ import annotations

from html import escape

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ui import UiSettings
from app.models.ui_emoji import UiEmojiAsset


STATUS_ASSET_MAP: dict[str, str] = {
    "ACTIVE": "paid",
    "ENABLED": "paid",
    "PAID": "paid",
    "APPLIED": "paid",
    "COMPLETED": "paid",
    "EXPIRED": "error",
    "DISABLED": "warning",
    "LIMITED": "warning",
    "ERROR": "error",
    "FAILED": "error",
    "APPLY_FAILED": "warning",
    "CANCELED": "error",
    "PAYMENT_REJECTED": "error",
    "PAYMENT_MISMATCH": "warning",
    "PAID_AFTER_CANCEL": "warning",
    "WAITING_PAYMENT": "warning",
    "PAYMENT_PENDING": "warning",
    "PENDING": "warning",
}


async def get_message_icons(
    session: AsyncSession,
    *asset_keys: str,
    force_fallback: bool = False,
) -> dict[str, str]:
    """Return HTML snippets for WPS custom emoji with Unicode fallbacks.

    Telegram HTML supports <tg-emoji emoji-id="...">fallback</tg-emoji>.
    Keeping a valid Unicode fallback means the same text remains readable in
    clients or contexts where custom emoji cannot be rendered.
    """
    keys = list(dict.fromkeys(asset_keys))
    if not keys:
        return {}
    cfg = await session.get(UiSettings, 1)
    rows = list(
        (await session.execute(select(UiEmojiAsset).where(UiEmojiAsset.asset_key.in_(keys))))
        .scalars()
        .all()
    )
    by_key = {row.asset_key: row for row in rows}
    out: dict[str, str] = {}
    for key in keys:
        row = by_key.get(key)
        fallback = row.alt_emoji if row and row.alt_emoji else "•"
        if (
            not force_fallback
            and cfg is not None
            and cfg.custom_emoji_enabled
            and row is not None
            and row.custom_emoji_id
        ):
            emoji_id = escape(str(row.custom_emoji_id), quote=True)
            out[key] = f'<tg-emoji emoji-id="{emoji_id}">{escape(fallback)}</tg-emoji>'
        else:
            out[key] = escape(fallback)
    return out


def asset_for_status(status: str | None) -> str:
    return STATUS_ASSET_MAP.get(str(status or "").upper(), "warning")


def status_label(status: str | None) -> str:
    value = str(status or "—").upper()
    return {
        "ACTIVE": "Активна",
        "ENABLED": "Активна",
        "DISABLED": "Отключена",
        "EXPIRED": "Истекла",
        "LIMITED": "Ограничена",
        "PAID": "Оплачено",
        "APPLIED": "Выполнено",
        "COMPLETED": "Выполнено",
        "APPLY_FAILED": "Оплачено, ожидает применения",
        "WAITING_PAYMENT": "Ожидает оплаты",
        "PAYMENT_PENDING": "Ожидает оплаты",
        "PENDING": "Создано",
        "CANCELED": "Отменено",
        "PAYMENT_REJECTED": "Чек не подтверждён",
        "WAITING_PROOF": "Ожидает чека",
        "PAYMENT_REVIEW": "Платёж проверяется",
        "PAYMENT_MISMATCH": "Требует проверки",
        "PAID_AFTER_CANCEL": "Оплачено после отмены",
        "REFUNDED": "Возвращено",
    }.get(value, value)


def payment_method_label(method: str | None) -> str:
    return {
        "TELEGRAM_STARS": "Telegram Stars",
        "YOOMONEY_RUB": "ЮMoney",
        "YOOMONEY_DEVICE": "ЮMoney",
        "MANUAL_RUB": "Перевод по реквизитам",
    }.get(str(method or "").upper(), "Другой способ оплаты")
