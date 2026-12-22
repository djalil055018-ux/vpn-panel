from __future__ import annotations

from sqlalchemy import and_, exists, func, or_, select

from app.models.affiliate import BrandedSubscriptionLink, ResellerProfile
from app.models.engagement import ReferralRelation
from app.models.store import StoreIssuance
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


async def client_page(session, profile: ResellerProfile, page: int, size: int):
    service = select(TelegramUser).where(TelegramUser.id.in_(customer_ids(profile)))
    total = await session.scalar(select(func.count()).select_from(service.subquery()))
    records = await session.scalars(service.order_by(TelegramUser.id.desc()).offset(page * size).limit(size))
    return list(records), total or 0


async def shop_page(session, page: int, size: int):
    total = await session.scalar(select(func.count()).select_from(ResellerProfile))
    stores = await session.scalars(select(ResellerProfile).order_by(ResellerProfile.id.desc()).offset(page * size).limit(size))
    result = []
    for profile in stores:
        owner = await session.get(TelegramUser, profile.owner_user_id)
        count = await session.scalar(select(func.count()).select_from(customer_ids(profile).subquery()))
        result.append({
            "id": profile.id, "name": profile.store_name, "slug": profile.slug, "status": profile.status,
            "owner_id": str(owner.telegram_id) if owner else None,
            "owner_username": owner.username if owner else None,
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
    return accounts, {row.referred_user_id: row.created_at.isoformat() for row in referrals}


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
