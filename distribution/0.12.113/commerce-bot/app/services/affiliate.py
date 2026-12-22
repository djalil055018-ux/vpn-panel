from __future__ import annotations

from app.services.seller_lifecycle import ARCHIVED, seller_referrals_allowed

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlsplit

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models.affiliate import (
    AffiliateCommission,
    AffiliateManualPayout,
    AffiliatePayoutNotice,
    AffiliateSettings,
    AffiliateWithdrawal,
    BrandedSubscriptionLink,
    ResellerProfile,
)
from app.models.commerce import Order
from app.models.engagement import ReferralRelation, ReferralSettings
from app.models.user import TelegramUser
from app.models.ui import UiButton
from app.models.vpn_account import VpnAccount


settings = get_settings()


@dataclass(slots=True)
class AffiliateBalance:
    currency: str
    minor_scale: int
    earned_minor: int
    hold_minor: int
    reserved_minor: int
    paid_minor: int
    available_minor: int


def currency_minor_scale(currency: str) -> int:
    return 100 if currency.upper() == "RUB" else 1


def format_minor(amount_minor: int, currency: str, minor_scale: int | None = None) -> str:
    code = currency.upper()
    scale = minor_scale or currency_minor_scale(code)
    if code == "RUB":
        sign = "-" if amount_minor < 0 else ""
        whole, fraction = divmod(abs(int(amount_minor)), scale)
        return f"{sign}{whole:,}.{fraction:02d} ₽".replace(",", " ")
    if code == "XTR":
        return f"{amount_minor} ⭐"
    return f"{amount_minor / scale:g} {code}"


def _is_reached(value: datetime, now: datetime) -> bool:
    if value.tzinfo is None:
        return value <= now.replace(tzinfo=None)
    return value <= now


async def ensure_affiliate_defaults(session: AsyncSession) -> AffiliateSettings:
    row = await session.get(AffiliateSettings, 1)
    created = row is None
    if row is None:
        row = AffiliateSettings(
            id=1,
            enabled=True,
            platform_fee_bps=300,
            partner_share_bps=5000,
            hold_days=7,
            min_withdrawal_rub_minor=50_000,
            min_withdrawal_xtr_minor=500,
        )
        session.add(row)
    legacy = await session.get(ReferralSettings, 1)
    if created and legacy is not None and not legacy.enabled:
        legacy.enabled = True
    referral_button = await session.scalar(
        select(UiButton).where(UiButton.button_key == "referral")
    )
    if referral_button is not None and referral_button.label == "Пригласить друга":
        referral_button.label = "Партнёрская программа"
    await session.commit()
    return row


async def credit_affiliate_commission(session: AsyncSession, *, order: Order) -> AffiliateCommission | None:
    if order.status != "APPLIED":
        return None
    from app.models.reseller_cabinet import ResellerOrderTerms
    if await session.scalar(select(ResellerOrderTerms.id).where(ResellerOrderTerms.order_id==order.id)) is not None:
        return None
    existing = await session.scalar(
        select(AffiliateCommission).where(AffiliateCommission.order_id == order.id)
    )
    if existing is not None:
        return existing
    cfg = await session.get(AffiliateSettings, 1)
    if cfg is None:
        cfg = await ensure_affiliate_defaults(session)
    if not cfg.enabled:
        return None
    relation = await session.scalar(
        select(ReferralRelation).where(ReferralRelation.referred_user_id == order.telegram_user_id)
    )
    if relation is None or not await seller_referrals_allowed(session, relation.referrer_user_id, ordered_at=order.created_at):
        return None

    currency = str(order.currency or "").upper()
    scale = currency_minor_scale(currency)
    gross_minor = max(0, int(order.amount)) * scale
    fee_bps = max(0, min(10_000, int(cfg.platform_fee_bps)))
    share_bps = max(0, min(10_000, int(cfg.partner_share_bps)))
    # The fee is rounded up so the configured expense is never understated;
    # the partner share is rounded down to spendable minor currency units.
    fee_minor = min(gross_minor, (gross_minor * fee_bps + 9_999) // 10_000)
    net_minor = gross_minor - fee_minor
    commission_minor = (net_minor * share_bps) // 10_000
    now = datetime.now(UTC)
    row = AffiliateCommission(
        order_id=order.id,
        relation_id=relation.id,
        referrer_user_id=relation.referrer_user_id,
        referred_user_id=relation.referred_user_id,
        payment_method=order.payment_method,
        currency=currency,
        minor_scale=scale,
        gross_minor=gross_minor,
        platform_fee_minor=fee_minor,
        net_minor=net_minor,
        commission_minor=commission_minor,
        platform_fee_bps=fee_bps,
        partner_share_bps=share_bps,
        status="CREDITED",
        available_at=now + timedelta(days=max(0, int(cfg.hold_days))),
    )
    session.add(row)
    try:
        await session.commit()
        await session.refresh(row)
        return row
    except IntegrityError:
        await session.rollback()
        return await session.scalar(
            select(AffiliateCommission).where(AffiliateCommission.order_id == order.id)
        )


async def affiliate_balance(
    session: AsyncSession,
    *,
    referrer_user_id: int,
    currency: str,
) -> AffiliateBalance:
    code = currency.upper()
    now = datetime.now(UTC)
    commissions = (
        await session.execute(
            select(AffiliateCommission).where(
                AffiliateCommission.referrer_user_id == referrer_user_id,
                AffiliateCommission.currency == code,
                AffiliateCommission.status == "CREDITED",
            )
        )
    ).scalars().all()
    withdrawals = (
        await session.execute(
            select(AffiliateWithdrawal).where(
                AffiliateWithdrawal.referrer_user_id == referrer_user_id,
                AffiliateWithdrawal.currency == code,
            )
        )
    ).scalars().all()
    from app.models.reseller_cabinet import ResellerCommission
    reseller=(await session.scalars(select(ResellerCommission).where(ResellerCommission.seller_user_id==referrer_user_id,
        ResellerCommission.currency==code,ResellerCommission.status=='CREDITED'))).all()
    earned = sum(int(row.commission_minor) for row in commissions)+sum(row.seller_minor for row in reseller)
    matured = sum(
        int(row.commission_minor)
        for row in commissions
        if _is_reached(row.available_at, now)
    )+sum(row.seller_minor for row in reseller if _is_reached(row.available_at,now))
    hold = max(0, earned - matured)
    paid = sum(int(row.amount_minor) for row in withdrawals if row.status == "PAID")
    reserved = sum(
        int(row.amount_minor)
        for row in withdrawals
        if row.status in {"REQUESTED", "APPROVED"}
    )
    return AffiliateBalance(
        currency=code,
        minor_scale=currency_minor_scale(code),
        earned_minor=earned,
        hold_minor=hold,
        reserved_minor=reserved,
        paid_minor=paid,
        available_minor=max(0, matured - paid - reserved),
    )


async def request_full_withdrawal(
    session: AsyncSession,
    *,
    referrer_user_id: int,
    currency: str,
) -> AffiliateWithdrawal:
    cfg = await lock_affiliate_settings(session)
    code = currency.upper()
    balance = await affiliate_balance(
        session,
        referrer_user_id=referrer_user_id,
        currency=code,
    )
    minimum = cfg.min_withdrawal_rub_minor if code == "RUB" else cfg.min_withdrawal_xtr_minor
    if balance.available_minor < int(minimum):
        raise ValueError(
            f"Минимум для заявки: {format_minor(int(minimum), code, balance.minor_scale)}. "
            f"Сейчас доступно: {format_minor(balance.available_minor, code, balance.minor_scale)}."
        )
    row = AffiliateWithdrawal(
        referrer_user_id=referrer_user_id,
        currency=code,
        minor_scale=balance.minor_scale,
        amount_minor=balance.available_minor,
        status="REQUESTED",
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


async def lock_affiliate_settings(session: AsyncSession) -> AffiliateSettings:
    query = select(AffiliateSettings).where(AffiliateSettings.id == 1).with_for_update()
    cfg = await session.scalar(query)
    if cfg is None:
        await ensure_affiliate_defaults(session)
        cfg = (await session.execute(query)).scalar_one()
    return cfg


class ManualPayoutError(ValueError):
    pass


async def record_manual_payout(
    session: AsyncSession, *, partner_id: int, currency: str, amount_minor: int,
    request_id: str, owner_account_id: str,
) -> int:
    await lock_affiliate_settings(session)
    previous = await session.get(AffiliateManualPayout, request_id)
    if previous is not None:
        row = await session.get(AffiliateWithdrawal, previous.withdrawal_id)
        if row is None or (row.referrer_user_id, row.currency, row.amount_minor, previous.owner_account_id) != (
            partner_id, currency, amount_minor, owner_account_id,
        ):
            raise ManualPayoutError("request_conflict")
        return row.id
    partner = await session.get(TelegramUser, partner_id)
    if partner is None:
        raise ManualPayoutError("partner_missing")
    balance = await affiliate_balance(session, referrer_user_id=partner_id, currency=currency)
    if not 0 < amount_minor <= balance.available_minor:
        raise ManualPayoutError("insufficient_available")
    now = datetime.now(UTC)
    row = AffiliateWithdrawal(
        referrer_user_id=partner_id, currency=currency, minor_scale=balance.minor_scale,
        amount_minor=amount_minor, status="PAID", requested_at=now, reviewed_at=now, paid_at=now,
    )
    session.add(row)
    await session.flush()
    session.add(AffiliateManualPayout(
        request_id=request_id, withdrawal_id=row.id, owner_account_id=owner_account_id,
    ))
    session.add(AffiliatePayoutNotice(
        withdrawal_id=row.id, telegram_id=partner.telegram_id,
        remaining_minor=max(0, balance.earned_minor - balance.hold_minor - balance.paid_minor - amount_minor),
        held_minor=balance.hold_minor,
    ))
    await session.commit()
    return row.id


def validate_store_name(raw_name: str) -> str:
    name = " ".join(raw_name.strip().split())
    if not 2 <= len(name) <= 64:
        raise ValueError("Название магазина должно содержать от 2 до 64 символов.")
    if any(ord(ch) < 32 for ch in name) or "<" in name or ">" in name:
        raise ValueError("В названии магазина есть недопустимые символы.")
    return name


async def create_or_update_reseller_profile(
    session: AsyncSession,
    *,
    owner: TelegramUser,
    store_name: str,
) -> ResellerProfile:
    clean_name = validate_store_name(store_name)
    row = await session.scalar(
        select(ResellerProfile).where(ResellerProfile.owner_user_id == owner.id)
        .with_for_update().execution_options(populate_existing=True)
    )
    if row is None:
        row = ResellerProfile(
            owner_user_id=owner.id,
            store_name=clean_name,
            slug=f"shop-{secrets.token_hex(6)}",
            status="PENDING",
        )
        session.add(row)
    else:
        if row.status == ARCHIVED:
            raise ValueError("Магазин в архиве. Изменение названия недоступно.")
        changed = row.store_name != clean_name
        row.store_name = clean_name
        if changed or row.status in {"REJECTED", "SUSPENDED"}:
            row.status = "PENDING"
            row.reviewed_by_telegram_id = None
            row.reviewed_at = None
    await session.commit()
    await session.refresh(row)
    return row


async def reseller_for_customer(
    session: AsyncSession,
    *,
    telegram_user_id: int,
    active_only: bool = True,
) -> ResellerProfile | None:
    query = (
        select(ResellerProfile)
        .join(ReferralRelation, ReferralRelation.referrer_user_id == ResellerProfile.owner_user_id)
        .where(ReferralRelation.referred_user_id == telegram_user_id)
    )
    if active_only:
        query = query.where(ResellerProfile.status.in_(("ACTIVE", "APPROVED")))
    return await session.scalar(query.limit(1))


async def customer_subscription_url(
    session: AsyncSession,
    *,
    telegram_user_id: int,
    account: VpnAccount | None,
    upstream_url: str,
) -> str:
    raw_url = str(upstream_url or "").strip()
    if account is None or not raw_url.startswith(("https://", "http://")):
        return raw_url
    if account.telegram_user_id != telegram_user_id:
        raise ValueError("Subscription ownership mismatch")
    from app.services.reseller_pricing import shop_for_purchase
    from fastapi import HTTPException
    try:reseller = await shop_for_purchase(session, telegram_user_id, account.id)
    except HTTPException:
        # Suspending shop sales must not hide a customer's already paid key.
        return raw_url
    link = await session.scalar(select(BrandedSubscriptionLink).where(
        BrandedSubscriptionLink.vpn_account_id == account.id))
    if reseller is None:
        return raw_url
    if link is None:
        link = BrandedSubscriptionLink(
            token=secrets.token_urlsafe(32),
            vpn_account_id=account.id,
            reseller_profile_id=reseller.id,
            upstream_url=raw_url,
            is_active=True,
        )
        session.add(link)
    else:
        if link.reseller_profile_id != reseller.id:
            raise ValueError("Subscription merchant mismatch")
        link.upstream_url = raw_url
        link.is_active = True
    await session.commit()
    fragment = quote(reseller.store_name, safe="")
    origin = urlsplit(settings.subscription_public_url or settings.public_base_url)
    if (origin.scheme != "https" or not origin.hostname or origin.username or origin.password
            or origin.path not in ("", "/") or origin.query or origin.fragment):
        raise ValueError("Subscription public origin must be an HTTPS origin")
    return f"{origin.scheme}://{origin.netloc}/s/{link.token}#{fragment}"


async def branded_link_context(
    session: AsyncSession,
    *,
    token: str,
) -> tuple[BrandedSubscriptionLink, VpnAccount, ResellerProfile] | None:
    link = await session.scalar(
        select(BrandedSubscriptionLink).where(
            BrandedSubscriptionLink.token == token,
            BrandedSubscriptionLink.is_active.is_(True),
        )
    )
    if link is None:
        return None
    account = await session.get(VpnAccount, link.vpn_account_id)
    reseller = await session.get(ResellerProfile, link.reseller_profile_id)
    if account is None or reseller is None:
        return None
    return link, account, reseller
