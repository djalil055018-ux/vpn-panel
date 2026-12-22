import asyncio
import logging
from datetime import UTC, datetime, timedelta

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramRetryAfter
from sqlalchemy import select, update

from app.db.session import SessionFactory
from app.models.affiliate import AffiliatePayoutNotice, AffiliateWithdrawal
from app.services.affiliate import format_minor


log = logging.getLogger(__name__)


async def deliver_payout_notice(bot: Bot, withdrawal_id: int | None = None) -> bool:
    query = (
        select(AffiliatePayoutNotice, AffiliateWithdrawal)
        .join(AffiliateWithdrawal, AffiliateWithdrawal.id == AffiliatePayoutNotice.withdrawal_id)
        .where(AffiliatePayoutNotice.state == "READY", AffiliatePayoutNotice.next_attempt_at <= datetime.now(UTC))
        .order_by(AffiliatePayoutNotice.next_attempt_at, AffiliatePayoutNotice.withdrawal_id)
        .limit(1)
        .with_for_update(of=AffiliatePayoutNotice, skip_locked=True)
    )
    if withdrawal_id is not None:
        query = query.where(AffiliatePayoutNotice.withdrawal_id == withdrawal_id)
    async with SessionFactory() as session:
        result = (await session.execute(query)).one_or_none()
        if result is None:
            return False
        notice, payout = result
        notice.state = "SENDING"
        withdrawal_id = payout.id
        telegram_id = notice.telegram_id
        amount = format_minor(payout.amount_minor, payout.currency, payout.minor_scale)
        remainder = format_minor(notice.remaining_minor, payout.currency, payout.minor_scale)
        text = f"💸 Реферальная выплата №{withdrawal_id}\nПереведено: {amount}\nОсталось к выплате сейчас: {remainder}"
        if notice.held_minor:
            text += f"\nНа удержании: {format_minor(notice.held_minor, payout.currency, payout.minor_scale)}"
        await session.commit()

    # Telegram does not provide an idempotency key for sendMessage. Only repeat
    # requests explicitly rejected with a rate-limit response.
    fields = {"state": "SENT"}
    try:
        await asyncio.wait_for(bot.send_message(telegram_id, text), timeout=8)
    except TelegramRetryAfter as exc:
        fields = {"state": "READY", "next_attempt_at": datetime.now(UTC) + timedelta(seconds=max(1, exc.retry_after))}
    except (TelegramForbiddenError, TelegramBadRequest):
        fields = {"state": "UNAVAILABLE"}
        log.info("Telegram refused affiliate payout notice %s", withdrawal_id)
    except Exception as exc:
        fields = {"state": "UNCERTAIN"}
        log.warning("Unconfirmed affiliate payout notice %s (%s)", withdrawal_id, type(exc).__name__)
    async with SessionFactory() as session:
        await session.execute(update(AffiliatePayoutNotice).where(
            AffiliatePayoutNotice.withdrawal_id == withdrawal_id,
            AffiliatePayoutNotice.state == "SENDING",
        ).values(**fields))
        await session.commit()
    return True


async def payout_notice_loop(bot: Bot) -> None:
    while True:
        try:
            for _ in range(20):
                if not await deliver_payout_notice(bot):
                    break
        except Exception as exc:
            log.warning("Affiliate payout notice queue check failed (%s)", type(exc).__name__)
        await asyncio.sleep(10)
