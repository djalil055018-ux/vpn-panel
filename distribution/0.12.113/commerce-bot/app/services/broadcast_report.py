from datetime import UTC, datetime

from sqlalchemy import func, select, text

from app.models.engagement import Broadcast, BroadcastDelivery
from app.models.user import TelegramUser
from app.services.subscription_activity import transition
from app.services.subscription_audience import subscription_accounts
from app.services.subscription_reminders import reminder_overview


WAITING = ("FAILED", "PENDING")


async def broadcast_report(session, broadcast_id: int, status: str, page: int, activity=None, migration='all'):
    # The list and counters describe the same committed snapshot, even if a
    # returning customer receives their notice while this report is loading.
    await session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
    broadcast = await session.get(Broadcast, broadcast_id)
    if broadcast is None:
        return None
    counts = dict((await session.execute(
        select(BroadcastDelivery.status, func.count())
        .where(BroadcastDelivery.broadcast_id == broadcast_id)
        .group_by(BroadcastDelivery.status)
    )).all())
    sent = counts.get("SENT", 0)
    waiting = sum(counts.get(item, 0) for item in WAITING)
    total = sum(counts.values())
    query = (
        select(BroadcastDelivery, TelegramUser)
        .join(TelegramUser, TelegramUser.id == BroadcastDelivery.telegram_user_id)
        .where(BroadcastDelivery.broadcast_id == broadcast_id)
    )
    rows = (await session.execute(query.order_by(BroadcastDelivery.id))).all()
    accounts = await subscription_accounts(session,broadcast_id)
    transitions = {user.id: transition(accounts.get(user.id, []), activity) for _, user in rows}
    reminders = await reminder_overview(session,broadcast_id,transitions)
    migration_counts = {name:0 for name in ('current','legacy','both','unknown')}
    if activity is not None:
        for value in transitions.values():
            migration_counts[value['status']] += 1
    rows = [(delivery, user) for delivery, user in rows if
        (status == 'all' or (status == 'sent' and delivery.status == 'SENT') or (status == 'waiting' and delivery.status in WAITING))
        and (migration == 'all' or transitions[user.id]['status'] == migration)]
    filtered = len(rows)
    size = 25
    rows = rows[page*size:(page+1)*size]
    return {
        "broadcast_id": broadcast_id, "text": broadcast.text, "created_at": broadcast.created_at,
        "summary": {"total": total, "sent": sent, "waiting": waiting, "other": total - sent - waiting},
        "total": filtered, "page": page, "size": size, "updated_at": datetime.now(UTC),
        "reminders": reminders,
        "migration": {"available": activity is not None, "started_at":activity['started_at'] if activity else None,
                      "summary": migration_counts if activity is not None else None},
        "recipients": [
            {
                "id": delivery.id, "telegram_id": str(user.telegram_id), "username": user.username,
                "name": " ".join(part for part in (user.first_name, user.last_name) if part),
                "status": "sent" if delivery.status == "SENT" else "waiting" if delivery.status in WAITING else "other",
                "sent_at": delivery.sent_at, "reason": delivery.error_message,
                "migration": transitions[user.id],
            }
            for delivery, user in rows
        ],
    }
