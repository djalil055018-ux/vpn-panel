"""Website suspension is independent of Telegram message deliverability.

TelegramUser.is_blocked is also set by notification/broadcast failures. It
cannot authorize or deny website access. Explicit admin decisions are already
recorded in AdminAuditLog; consult them even when made before a web identity
existed. WebCustomer.is_blocked additionally covers direct web suspension.
"""
from sqlalchemy import select
from app.models.audit import AdminAuditLog
from app.models.web_portal import WebIdentity


async def telegram_access_suspended(session, user_id):
    decision = await session.scalar(select(AdminAuditLog.action).where(
        AdminAuditLog.telegram_user_id == user_id,
        AdminAuditLog.action.in_(['WEB_CLIENT_BLOCK', 'WEB_CLIENT_UNBLOCK']),
        AdminAuditLog.status == 'SUCCESS',
    ).order_by(AdminAuditLog.id.desc()).limit(1))
    return decision == 'WEB_CLIENT_BLOCK'


async def web_access_suspended(session, customer):
    if customer.is_blocked:
        return True
    user_id = await session.scalar(select(WebIdentity.telegram_user_id).where(
        WebIdentity.web_customer_id == customer.id))
    user_id = user_id or customer.telegram_user_id
    return bool(user_id and await telegram_access_suspended(session, user_id))
