from sqlalchemy import select
from app.models.engagement import BroadcastDelivery
from app.models.vpn_account import VpnAccount
from app.models.web_portal import WebIdentity, WebVpnAccount


async def subscription_accounts(session, parent_id, user_id=None):
    audience = select(BroadcastDelivery.telegram_user_id).where(BroadcastDelivery.broadcast_id == parent_id)
    if user_id is not None:
        audience = audience.where(BroadcastDelivery.telegram_user_id == user_id)
    query = select(VpnAccount.telegram_user_id,VpnAccount.remnawave_user_id).where(
        VpnAccount.telegram_user_id.in_(audience)).union(
        select(WebIdentity.telegram_user_id,WebVpnAccount.remnawave_user_id)
        .join(WebVpnAccount,WebVpnAccount.web_customer_id == WebIdentity.web_customer_id)
        .where(WebIdentity.telegram_user_id.in_(audience)))
    accounts = {}
    for person, account in (await session.execute(query)).all():
        accounts.setdefault(person,[]).append(account)
    return accounts
