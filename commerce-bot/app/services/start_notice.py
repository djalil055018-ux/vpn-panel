import logging
from datetime import UTC, datetime

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramRetryAfter
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions
from sqlalchemy import select, update

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.engagement import Broadcast, BroadcastDelivery
from app.models.user import TelegramUser
from app.services.message_cleanup import begin_outgoing_capture, end_outgoing_capture


log = logging.getLogger(__name__)


async def _deliver(bot: Bot, telegram_id: int, broadcast_id: int) -> bool:
    async with SessionFactory() as session:
        result = (await session.execute(
            select(BroadcastDelivery, Broadcast.text)
            .join(Broadcast, Broadcast.id == BroadcastDelivery.broadcast_id)
            .join(TelegramUser, TelegramUser.id == BroadcastDelivery.telegram_user_id)
            .where(
                BroadcastDelivery.broadcast_id == broadcast_id,
                TelegramUser.telegram_id == telegram_id,
                BroadcastDelivery.status.in_(("FAILED", "PENDING")),
            )
            .with_for_update(of=BroadcastDelivery, skip_locked=True)
        )).one_or_none()
        if result is None:
            return False
        delivery, text = result
        old_status = delivery.status
        error = None
        # Keep the notice outside the transient menu's message list so opening
        # another menu does not remove the subscription migration instructions.
        _, capture = begin_outgoing_capture(telegram_id)
        try:
            await bot.send_message(
                telegram_id, text, parse_mode=None, request_timeout=8,
                reply_markup=InlineKeyboardMarkup(inline_keyboard=[[
                    InlineKeyboardButton(text="🔑 Получить новую ссылку", callback_data="my_subscriptions"),
                ]]),
                link_preview_options=LinkPreviewOptions(is_disabled=True),
            )
        except TelegramRetryAfter:
            error = "RATE_LIMIT"
        except TelegramForbiddenError:
            error = "BOT_UNAVAILABLE_FOR_RECIPIENT"
        except TelegramBadRequest:
            error = "TELEGRAM_REJECTED_MESSAGE"
        except Exception as exc:
            error = "UNCONFIRMED_" + type(exc).__name__
        finally:
            end_outgoing_capture(capture)
        if error:
            delivery.status = "FAILED"
            delivery.error_message = error
            if old_status == "PENDING":
                await session.execute(update(Broadcast).where(Broadcast.id == broadcast_id).values(
                    failed_count=Broadcast.failed_count + 1,
                ))
        else:
            delivery.status = "SENT"
            delivery.error_message = None
            delivery.sent_at = datetime.now(UTC)
            values = {"success_count": Broadcast.success_count + 1}
            if old_status == "FAILED":
                values["failed_count"] = Broadcast.failed_count - 1
            await session.execute(update(Broadcast).where(Broadcast.id == broadcast_id).values(**values))
            await session.execute(update(TelegramUser).where(TelegramUser.telegram_id == telegram_id).values(is_blocked=False))
        await session.commit()
        return error is None


async def deliver_start_notice(bot: Bot, telegram_id: int) -> bool:
    broadcast_id = get_settings().start_notice_broadcast_id
    if not broadcast_id:
        return False
    try:
        return await _deliver(bot, telegram_id, broadcast_id)
    except Exception as exc:
        log.warning("Deferred subscription notice failed (%s)", type(exc).__name__)
        return False
