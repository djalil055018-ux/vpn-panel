import asyncio
from datetime import UTC, datetime, timedelta
import logging

from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramRetryAfter
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions
from sqlalchemy import func, or_, select, text, update

from app.db.session import SessionFactory, engine
from app.models.engagement import Broadcast, BroadcastDelivery
from app.models.subscription_reminder import SubscriptionReminderRecipient as Recipient, SubscriptionReminderRun as Run
from app.models.user import TelegramUser
from app.services.message_cleanup import begin_outgoing_capture, end_outgoing_capture
from app.services.subscription_activity import read_activity, transition
from app.services.subscription_audience import subscription_accounts

ACTIVE = ('QUEUED','RUNNING','WAITING_ACTIVITY')
BLOCK_REPEAT = ('SENT','SENDING','UNCONFIRMED')
DISPATCH_LOCK = 711_062_211_220
def reminder_message():
    from app.core.config import get_settings
    from app.services.public_urls import subscription_reminder_text
    return subscription_reminder_text(get_settings())

log = logging.getLogger(__name__)


def parsed(value):
    return datetime.fromisoformat(value.replace('Z','+00:00'))


async def last_attempts(session, parent_id):
    rows = (await session.execute(select(Recipient.user_id,func.max(Recipient.observed_legacy_at))
        .join(Run,Run.id == Recipient.run_id).where(Run.parent_id == parent_id,Recipient.status.in_(BLOCK_REPEAT))
        .group_by(Recipient.user_id))).all()
    return dict(rows)


async def run_summary(session, run):
    counts = dict((await session.execute(select(Recipient.status,func.count())
        .where(Recipient.run_id == run.id).group_by(Recipient.status))).all())
    return {'id':run.id,'status':run.status,'total':run.total,'counts':counts,
            'created_at':run.created_at,'completed_at':run.completed_at,'error':run.error}


async def reminder_overview(session, parent_id, transitions):
    attempts = await last_attempts(session,parent_id)
    ready = sum(item['status']=='legacy' and (person not in attempts or attempts[person] < parsed(item['legacy_at']))
                for person,item in transitions.items())
    latest = await session.scalar(select(Run).where(Run.parent_id == parent_id).order_by(Run.created_at.desc(),Run.id.desc()).limit(1))
    active = await session.scalar(select(Run.id).where(Run.parent_id == parent_id,Run.status.in_(ACTIVE)).limit(1))
    return {'eligible':ready,'active':bool(active),'text':reminder_message(),'latest':await run_summary(session,latest) if latest else None}


class ReminderUnavailable(Exception):
    pass


async def queue_reminders(parent_id, request_id, owner_account_id):
    activity = await read_activity()
    if activity is None:
        raise ReminderUnavailable('activity_unavailable')
    async with SessionFactory() as session, session.begin():
        await session.execute(text('SELECT pg_advisory_xact_lock(711062,:parent)'),{'parent':parent_id})
        existing = await session.get(Run,request_id)
        if existing:
            if existing.parent_id != parent_id or existing.owner_account_id != owner_account_id:
                raise ReminderUnavailable('request_conflict')
            return await run_summary(session,existing)
        active = await session.scalar(select(Run).where(Run.parent_id == parent_id,Run.status.in_(ACTIVE)).order_by(Run.created_at).limit(1))
        if active:
            return await run_summary(session,active)
        if await session.get(Broadcast,parent_id) is None:
            raise ReminderUnavailable('broadcast_missing')
        people = list(await session.scalars(select(BroadcastDelivery.telegram_user_id).where(BroadcastDelivery.broadcast_id == parent_id)))
        accounts = await subscription_accounts(session,parent_id)
        attempts = await last_attempts(session,parent_id)
        eligible = []
        for person in people:
            state = transition(accounts.get(person,[]),activity)
            if state['status'] != 'legacy':
                continue
            old = parsed(state['legacy_at'])
            if person not in attempts or attempts[person] < old:
                eligible.append((person,old))
        run = Run(id=request_id,parent_id=parent_id,owner_account_id=owner_account_id,total=len(eligible),
                  status='QUEUED' if eligible else 'COMPLETED',completed_at=None if eligible else datetime.now(UTC))
        session.add(run)
        await session.flush()
        for person,old in eligible:
            session.add(Recipient(run_id=run.id,user_id=person,observed_legacy_at=old))
        await session.flush()
        return await run_summary(session,run)


async def finish_if_done(session, run):
    remaining = await session.scalar(select(func.count()).select_from(Recipient).where(
        Recipient.run_id == run.id,Recipient.status.in_(('PENDING','SENDING'))))
    if not remaining:
        run.status='COMPLETED';run.completed_at=datetime.now(UTC);run.error=None


async def send_recipient(bot, run_id, recipient_id):
    activity = await read_activity()
    if activity is None:
        async with SessionFactory() as session, session.begin():
            run=await session.get(Run,run_id)
            if run:
                run.status='WAITING_ACTIVITY';run.error='ACTIVITY_UNAVAILABLE'
        return False
    async with SessionFactory() as session, session.begin():
        recipient=await session.get(Recipient,recipient_id)
        run=await session.get(Run,run_id)
        if not recipient or not run or recipient.status != 'PENDING':
            return True
        user=await session.get(TelegramUser,recipient.user_id)
        accounts=await subscription_accounts(session,run.parent_id,recipient.user_id)
        state=transition(accounts.get(recipient.user_id,[]),activity)
        if not user or state['status'] != 'legacy':
            recipient.status='SKIPPED';recipient.error='NO_LONGER_LEGACY'
            return True
        old=parsed(state['legacy_at'])
        previous=await session.scalar(select(func.max(Recipient.observed_legacy_at))
            .join(Run,Run.id == Recipient.run_id).where(Run.parent_id == run.parent_id,
                Recipient.user_id == user.id,Recipient.status.in_(BLOCK_REPEAT)))
        if previous is not None and previous >= old:
            recipient.status='SKIPPED';recipient.error='ALREADY_REMINDED'
            return True
        recipient.status='SENDING';recipient.observed_legacy_at=old;recipient.attempted_at=datetime.now(UTC)
        run.status='RUNNING';run.error=None
        telegram_id=user.telegram_id
    # The committed SENDING marker prevents resending an ambiguous delivery
    # after a process restart. The dispatcher owns one dedicated advisory lock.
    outcome,error,next_attempt='SENT',None,None
    _,capture=begin_outgoing_capture(telegram_id)
    try:
        await bot.send_message(telegram_id,reminder_message(),parse_mode=None,request_timeout=8,
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[[
                InlineKeyboardButton(text='🔑 Получить новую ссылку',callback_data='my_subscriptions')]]),
            link_preview_options=LinkPreviewOptions(is_disabled=True))
    except TelegramRetryAfter as exc:
        outcome,error='PENDING','RATE_LIMIT'
        next_attempt=datetime.now(UTC)+timedelta(seconds=max(1,exc.retry_after))
    except TelegramForbiddenError:
        outcome,error='FAILED','BOT_UNAVAILABLE_FOR_RECIPIENT'
    except TelegramBadRequest:
        outcome,error='FAILED','TELEGRAM_REJECTED_MESSAGE'
    except Exception as exc:
        outcome,error='UNCONFIRMED','UNCONFIRMED_'+type(exc).__name__[:40]
    finally:
        end_outgoing_capture(capture)
    async with SessionFactory() as session, session.begin():
        recipient=await session.get(Recipient,recipient_id)
        if recipient and recipient.status == 'SENDING':
            recipient.status=outcome;recipient.error=error;recipient.next_attempt_at=next_attempt
            recipient.sent_at=datetime.now(UTC) if outcome == 'SENT' else None
    return outcome != 'PENDING'


async def dispatch_reminders(bot):
    async with engine.connect() as connection:
        locked=await connection.scalar(text('SELECT pg_try_advisory_lock(:key)'),{'key':DISPATCH_LOCK})
        await connection.commit()
        if not locked:
            return
        try:
            async with SessionFactory() as session, session.begin():
                await session.execute(update(Recipient).where(Recipient.status == 'SENDING')
                    .values(status='UNCONFIRMED',error='PROCESS_INTERRUPTED'))
                run=await session.scalar(select(Run).where(Run.status.in_(ACTIVE)).order_by(Run.created_at).limit(1))
                if not run:
                    return
                run_id=run.id
                due=list(await session.scalars(select(Recipient.id).where(Recipient.run_id == run.id,
                    Recipient.status == 'PENDING',or_(Recipient.next_attempt_at.is_(None),Recipient.next_attempt_at <= datetime.now(UTC)))
                    .order_by(Recipient.id).limit(25)))
            for recipient_id in due:
                if not await send_recipient(bot,run_id,recipient_id):
                    break
                await asyncio.sleep(.05)
            async with SessionFactory() as session, session.begin():
                run=await session.get(Run,run_id)
                if run:
                    await finish_if_done(session,run)
        finally:
            try:
                await connection.execute(text('SELECT pg_advisory_unlock(:key)'),{'key':DISPATCH_LOCK})
                await connection.commit()
            except BaseException:
                await connection.invalidate()
                raise


async def subscription_reminder_loop(bot):
    while True:
        try:
            await dispatch_reminders(bot)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning('Subscription reminder worker unavailable (%s)',type(exc).__name__)
        await asyncio.sleep(5)
