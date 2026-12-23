from __future__ import annotations

from types import SimpleNamespace
from sqlalchemy import and_, exists, func, or_, select
from app.models.web_portal import WebCustomer, WebIdentity, WebVpnAccount

from app.models.affiliate import BrandedSubscriptionLink, ResellerProfile
from app.services.seller_lifecycle import ARCHIVED
from app.models.engagement import ReferralRelation
from app.models.store import StoreIssuance
from app.models.store_channels import StoreChannel
from app.models.reseller_cabinet import ResellerAccountBinding, ResellerCommission, ResellerOrderTerms
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.remnawave import RemnawaveError


def customer_ids(profile: ResellerProfile):
    return (
        select(ReferralRelation.referred_user_id.label("customer_id"))
        .where(ReferralRelation.referrer_user_id == profile.owner_user_id)
        .union(
            select(ResellerAccountBinding.buyer_user_id).where(ResellerAccountBinding.profile_id==profile.id),
            select(StoreIssuance.customer_user_id).where(
                StoreIssuance.reseller_profile_id == profile.id, StoreIssuance.status == "APPLIED",
            ),
            select(VpnAccount.telegram_user_id)
            .join(BrandedSubscriptionLink, BrandedSubscriptionLink.vpn_account_id == VpnAccount.id)
            .where(BrandedSubscriptionLink.reseller_profile_id == profile.id),
        )
    )


def store_accounts(profile: ResellerProfile):
    binding=select(ResellerAccountBinding.profile_id).where(ResellerAccountBinding.remote_id==VpnAccount.remnawave_user_id)
    branding = select(BrandedSubscriptionLink.reseller_profile_id).where(
        BrandedSubscriptionLink.vpn_account_id == VpnAccount.id,
    )
    issuance = select(StoreIssuance.reseller_profile_id).where(
        StoreIssuance.vpn_account_id == VpnAccount.id, StoreIssuance.status == "APPLIED",
    ).order_by(StoreIssuance.id).limit(1)
    referred_sale = exists(select(ReferralRelation.id).where(
        ReferralRelation.referrer_user_id == profile.owner_user_id,
        ReferralRelation.referred_user_id == VpnAccount.telegram_user_id,
        ReferralRelation.created_at <= VpnAccount.created_at,
    ))
    return select(VpnAccount).where(or_(
        profile.id == binding.scalar_subquery(),
        and_(~binding.exists(),profile.id == branding.scalar_subquery()),
        and_(~binding.exists(),~branding.exists(), profile.id == issuance.scalar_subquery()),
        and_(~binding.exists(),~branding.exists(), ~issuance.exists(), referred_sale, VpnAccount.source.in_(("purchase", "trial"))),
    ))


def _web_clients(profile):
    from app.services.web_storefront import original_sales
    sales = original_sales().subquery()
    # Negative keys distinguish web-only customers inside reports. They are never Telegram IDs.
    return (select(func.coalesce(WebIdentity.telegram_user_id, -sales.c.customer).label("customer_id"),
                   sales.c.customer, sales.c.remote, sales.c.paid_at)
            .select_from(sales).outerjoin(WebIdentity, WebIdentity.web_customer_id == sales.c.customer)
            .where(sales.c.profile == profile.id))


def _directory_ids(profile):
    web = _web_clients(profile).subquery()
    customers = customer_ids(profile).subquery()
    return select(customers.c.customer_id).union(select(web.c.customer_id))


async def client_page(session, profile: ResellerProfile, page: int, size: int, *, include_web=False):
    if not include_web:
        service = select(TelegramUser).where(TelegramUser.id.in_(customer_ids(profile)))
        total = await session.scalar(select(func.count()).select_from(service.subquery()))
        records = await session.scalars(service.order_by(TelegramUser.id.desc()).offset(page * size).limit(size))
        return list(records), total or 0
    from app.services.web_storefront import buyer_details
    keys = _directory_ids(profile).subquery()
    total = await session.scalar(select(func.count()).select_from(keys))
    ids = list(await session.scalars(select(keys.c.customer_id).order_by(
        func.abs(keys.c.customer_id).desc(), keys.c.customer_id.desc()).offset(page * size).limit(size)))
    clients = {}
    if any(i > 0 for i in ids):
        for row in await session.scalars(select(TelegramUser).where(TelegramUser.id.in_([i for i in ids if i > 0]))):
            clients[row.id] = row
    if any(i < 0 for i in ids):
        for row in await session.scalars(select(WebCustomer).where(WebCustomer.id.in_([-i for i in ids if i < 0]))):
            info = buyer_details(row)
            clients[-row.id] = SimpleNamespace(id=-row.id, telegram_id=None, username=None,
                                               first_name=info["name"], last_name=None, email=info["email"])
    return [clients[i] for i in ids if i in clients], total or 0


async def shop_page(session, page: int, size: int, *, archived: bool = False):
    condition = ResellerProfile.status == ARCHIVED if archived else ResellerProfile.status != ARCHIVED
    total = await session.scalar(select(func.count()).select_from(ResellerProfile).where(condition))
    # Only public status is needed in this view. Do not select any bot credentials.
    stores = (await session.execute(
        select(ResellerProfile, TelegramUser.telegram_id, TelegramUser.username, StoreChannel.bot_status)
        .outerjoin(TelegramUser, TelegramUser.id == ResellerProfile.owner_user_id)
        .outerjoin(StoreChannel, StoreChannel.profile_id == ResellerProfile.id)
        .where(condition).order_by(ResellerProfile.id.desc()).offset(page * size).limit(size)
    )).all()
    result = []
    for profile, telegram_id, username, bot_status in stores:
        count = await session.scalar(select(func.count()).select_from(_directory_ids(profile).subquery()))
        result.append({
            "id": profile.id, "name": profile.store_name, "slug": profile.slug, "status": profile.status,
            "owner_id": str(telegram_id) if telegram_id is not None else None,
            "owner_username": username,
            "bot_status": bot_status if bot_status in {"PENDING", "REQUESTED", "ACTIVE", "REJECTED", "DISCONNECTED"} else "NONE",
            "client_count": count or 0,
        })
    return result, total or 0


async def client_details(session, profile: ResellerProfile, *, customer_ids_on_page: list[int]):
    if not customer_ids_on_page:
        return {}, {}
    rows = await session.scalars(store_accounts(profile)
        .where(VpnAccount.telegram_user_id.in_(customer_ids_on_page)).order_by(VpnAccount.id))
    accounts = {}
    for row in rows:
        accounts.setdefault(row.telegram_user_id, []).append(row)
    referrals = await session.scalars(select(ReferralRelation).where(
        ReferralRelation.referrer_user_id == profile.owner_user_id,
        ReferralRelation.referred_user_id.in_(customer_ids_on_page),
    ))
    dates = {row.referred_user_id: row.created_at.isoformat() for row in referrals}
    web = _web_clients(profile).subquery()
    linked = (select(web.c.customer_id, web.c.paid_at, WebVpnAccount)
              .select_from(web).join(WebVpnAccount, and_(WebVpnAccount.web_customer_id == web.c.customer,
                                                         WebVpnAccount.remnawave_user_id == web.c.remote))
              .where(web.c.customer_id.in_(customer_ids_on_page)).order_by(web.c.paid_at, WebVpnAccount.id))
    seen = {(key, a.remnawave_user_id) for key, items in accounts.items() for a in items}
    for key, purchased, account in await session.execute(linked):
        dates.setdefault(key, purchased.isoformat())
        if (key, account.remnawave_user_id) not in seen:
            accounts.setdefault(key, []).append(account)
            seen.add((key, account.remnawave_user_id))
    return accounts, dates


async def shops_for_customer(session, customer_id: int):
    referred_by = select(ReferralRelation.referrer_user_id).where(ReferralRelation.referred_user_id == customer_id)
    issued_by = select(StoreIssuance.reseller_profile_id).where(
        StoreIssuance.customer_user_id == customer_id, StoreIssuance.status == "APPLIED",
    )
    branded_by = select(BrandedSubscriptionLink.reseller_profile_id).join(
        VpnAccount, VpnAccount.id == BrandedSubscriptionLink.vpn_account_id,
    ).where(VpnAccount.telegram_user_id == customer_id)
    return list(await session.scalars(select(ResellerProfile.store_name).where(or_(
        ResellerProfile.owner_user_id.in_(referred_by),
        ResellerProfile.id.in_(issued_by),
        ResellerProfile.id.in_(branded_by),
    )).order_by(ResellerProfile.id)))


async def account_summary(provider, account: VpnAccount):
    try:
        current = await provider.get_user(account.remnawave_user_id) or {}
    except RemnawaveError:
        current = {}
    return {
        "account_id": str(account.remnawave_user_id),
        "name": current.get("username") or account.remnawave_username,
        "status": current.get("status"),
        "expires_at": current.get("expireAt"),
        "device_limit": current.get("hwidDeviceLimit"),
        "source": account.source,
        "traffic_limit_bytes":current.get("trafficLimitBytes"),
        "used_traffic_bytes":(current.get("userTraffic") or {}).get("usedTrafficBytes",current.get("usedTrafficBytes")),
    }
