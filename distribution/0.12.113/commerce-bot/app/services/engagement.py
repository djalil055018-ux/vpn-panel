from __future__ import annotations

from app.services.seller_lifecycle import seller_referrals_allowed

import secrets
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.commerce import Order
from app.models.affiliate import AffiliateSettings
from app.models.engagement import (
    NotificationSettings,
    PromoActivation,
    PromoCode,
    PromoOrderUsage,
    ReferralCode,
    ReferralRelation,
    ReferralReward,
    ReferralSettings,
)
from app.models.legacy import LegacyCustomer
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.remnawave import RemnawaveClient
from app.services.affiliate import credit_affiliate_commission


async def ensure_engagement_defaults(session: AsyncSession) -> None:
    if await session.get(ReferralSettings, 1) is None:
        session.add(ReferralSettings(id=1, enabled=False, reward_days=7, reward_on_first_payment=True))
    if await session.get(NotificationSettings, 1) is None:
        session.add(NotificationSettings(id=1, enabled=False, thresholds_hours=[72, 24, 3], expired_enabled=True))
    await session.commit()


def _new_referral_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(8))


async def get_or_create_referral_code(session: AsyncSession, user: TelegramUser) -> ReferralCode:
    existing = await session.scalar(select(ReferralCode).where(ReferralCode.telegram_user_id == user.id))
    if existing:
        return existing

    preferred = await session.scalar(
        select(LegacyCustomer.referral_code)
        .where(LegacyCustomer.telegram_user_id == user.id, LegacyCustomer.referral_code.is_not(None))
        .limit(1)
    )
    code = (preferred or "").strip()
    if code:
        duplicate = await session.scalar(select(ReferralCode.id).where(ReferralCode.code == code))
        if duplicate is not None:
            code = ""
    while not code:
        candidate = _new_referral_code()
        duplicate = await session.scalar(select(ReferralCode.id).where(ReferralCode.code == candidate))
        if duplicate is None:
            code = candidate

    row = ReferralCode(telegram_user_id=user.id, code=code)
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


async def attach_referral_by_code(
    session: AsyncSession,
    *,
    referred_user: TelegramUser,
    code: str,
    source: str = "deep_link",
) -> ReferralRelation | None:
    affiliate_settings = await session.get(AffiliateSettings, 1)
    if affiliate_settings and not affiliate_settings.enabled:
        return None
    if await session.scalar(
        select(ReferralRelation.id).where(ReferralRelation.referred_user_id == referred_user.id)
    ) is not None:
        return None
    ref_code = await session.scalar(select(ReferralCode).where(ReferralCode.code == code.strip()))
    if not ref_code or ref_code.telegram_user_id == referred_user.id:
        return None
    if not await seller_referrals_allowed(session, ref_code.telegram_user_id):
        return None
    row = ReferralRelation(
        referrer_user_id=ref_code.telegram_user_id,
        referred_user_id=referred_user.id,
        source=source,
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


async def referral_stats(session: AsyncSession, user: TelegramUser) -> tuple[int, int, int]:
    invited = int(
        await session.scalar(
            select(func.count()).select_from(ReferralRelation).where(ReferralRelation.referrer_user_id == user.id)
        )
        or 0
    )
    rewarded = int(
        await session.scalar(
            select(func.count())
            .select_from(ReferralReward)
            .join(ReferralRelation, ReferralRelation.id == ReferralReward.relation_id)
            .where(ReferralRelation.referrer_user_id == user.id, ReferralReward.status == "ISSUED")
        )
        or 0
    )
    pending = int(
        await session.scalar(
            select(func.count())
            .select_from(ReferralReward)
            .join(ReferralRelation, ReferralRelation.id == ReferralReward.relation_id)
            .where(ReferralRelation.referrer_user_id == user.id, ReferralReward.status == "PENDING")
        )
        or 0
    )
    return invited, rewarded, pending


async def _first_vpn_account(session: AsyncSession, telegram_user_id: int) -> VpnAccount | None:
    return await session.scalar(
        select(VpnAccount).where(VpnAccount.telegram_user_id == telegram_user_id).order_by(VpnAccount.id).limit(1)
    )


async def claim_pending_referral_rewards(
    session: AsyncSession,
    *,
    referrer: TelegramUser,
    remnawave: RemnawaveClient,
) -> int:
    account = await _first_vpn_account(session, referrer.id)
    if account is None:
        return 0
    rewards = (
        await session.execute(
            select(ReferralReward)
            .join(ReferralRelation, ReferralRelation.id == ReferralReward.relation_id)
            .where(ReferralRelation.referrer_user_id == referrer.id, ReferralReward.status == "PENDING")
            .order_by(ReferralReward.id)
        )
    ).scalars().all()
    issued = 0
    for reward in rewards:
        await remnawave.with_operation(f"referral-reward:{reward.id}").extend_user(account.remnawave_user_id, reward.reward_days)
        reward.status = "ISSUED"
        reward.applied_remnawave_user_id = account.remnawave_user_id
        reward.issued_at = datetime.now(UTC)
        issued += 1
    if issued:
        await session.commit()
    return issued


async def maybe_issue_referral_reward_for_order(
    session: AsyncSession,
    *,
    order: Order,
    remnawave: RemnawaveClient,
) -> None:
    settings = await session.get(ReferralSettings, 1)
    if not settings or not settings.enabled:
        return
    relation = await session.scalar(
        select(ReferralRelation).where(ReferralRelation.referred_user_id == order.telegram_user_id)
    )
    if relation is None or not await seller_referrals_allowed(session, relation.referrer_user_id, ordered_at=order.created_at):
        return
    existing_reward = await session.scalar(
        select(ReferralReward).where(ReferralReward.relation_id == relation.id)
    )
    if existing_reward is not None:
        return
    if settings.reward_on_first_payment:
        applied_count = int(
            await session.scalar(
                select(func.count())
                .select_from(Order)
                .where(Order.telegram_user_id == order.telegram_user_id, Order.status == "APPLIED")
            )
            or 0
        )
        if applied_count > 1:
            return
    reward = ReferralReward(
        relation_id=relation.id,
        reward_days=max(1, int(settings.reward_days)),
        status="PENDING",
    )
    session.add(reward)
    await session.commit()
    referrer = await session.get(TelegramUser, relation.referrer_user_id)
    if referrer:
        await claim_pending_referral_rewards(session, referrer=referrer, remnawave=remnawave)


async def activate_promo(
    session: AsyncSession,
    *,
    user: TelegramUser,
    raw_code: str,
    remnawave: RemnawaveClient,
) -> tuple[PromoCode, PromoActivation, str]:
    code_value = raw_code.strip().upper()
    promo = await session.scalar(select(PromoCode).where(func.upper(PromoCode.code) == code_value))
    if promo is None or not promo.is_active:
        raise ValueError("Промокод не найден или выключен.")
    now = datetime.now(UTC)
    if promo.expires_at is not None:
        expires = promo.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        if expires <= now:
            raise ValueError("Срок действия промокода закончился.")
    if promo.max_activations is not None:
        used = int(
            await session.scalar(
                select(func.count()).select_from(PromoActivation).where(PromoActivation.promo_code_id == promo.id)
            )
            or 0
        )
        if used >= promo.max_activations:
            raise ValueError("Лимит активаций промокода исчерпан.")
    existing = await session.scalar(
        select(PromoActivation).where(
            PromoActivation.promo_code_id == promo.id,
            PromoActivation.telegram_user_id == user.id,
        )
    )
    if existing is not None:
        raise ValueError("Вы уже активировали этот промокод.")

    activation = PromoActivation(
        promo_code_id=promo.id,
        telegram_user_id=user.id,
        status="AVAILABLE" if promo.reward_type == "DISCOUNT" else "PENDING",
    )
    session.add(activation)
    await session.commit()
    await session.refresh(activation)

    if promo.reward_type == "DAYS":
        account = await _first_vpn_account(session, user.id)
        if account is not None:
            await remnawave.with_operation(f"promo-activation:{activation.id}").extend_user(account.remnawave_user_id, max(1, promo.reward_value))
            activation.status = "APPLIED"
            activation.applied_remnawave_user_id = account.remnawave_user_id
            activation.applied_at = datetime.now(UTC)
            await session.commit()
            return promo, activation, f"✅ Добавлено {promo.reward_value} дней к вашей VPN-подписке."
        return promo, activation, (
            f"✅ Промокод активирован. Бонус {promo.reward_value} дней будет применён после первой покупки VPN."
        )

    return promo, activation, f"✅ Скидка {promo.reward_value}% будет применена к следующему заказу."


async def reserve_discount_for_order(
    session: AsyncSession,
    *,
    order: Order,
) -> PromoOrderUsage | None:
    # Replaying an interrupted website checkout must not stack a second promo.
    existing = await session.scalar(select(PromoOrderUsage).where(PromoOrderUsage.order_id == order.id))
    if existing is not None:
        return existing
    rows = (
        await session.execute(
            select(PromoActivation, PromoCode)
            .join(PromoCode, PromoCode.id == PromoActivation.promo_code_id)
            .where(
                PromoActivation.telegram_user_id == order.telegram_user_id,
                PromoActivation.status == "AVAILABLE",
                PromoActivation.applied_at.is_(None),
                PromoCode.reward_type == "DISCOUNT",
                PromoCode.is_active.is_(True),
            )
            .order_by(PromoCode.reward_value.desc(), PromoActivation.id)
        )
    ).all()
    for activation, promo in rows:
        used = await session.scalar(
            select(PromoOrderUsage.id).where(PromoOrderUsage.activation_id == activation.id)
        )
        if used is not None:
            continue
        percent = max(1, min(95, int(promo.reward_value)))
        original = int(order.amount)
        final_amount = max(1, (original * (100 - percent) + 99) // 100)
        if order.currency=='XTR' and final_amount%2:
            from app.models.reseller_cabinet import ResellerOrderTerms
            if await session.scalar(select(ResellerOrderTerms.id).where(ResellerOrderTerms.order_id==order.id)):
                # Round a discounted shop payment down to whole pairs of Stars;
                # this improves the discount instead of charging an extra Star.
                final_amount-=1
                if final_amount<2:continue
        order.amount = final_amount
        usage = PromoOrderUsage(
            activation_id=activation.id,
            order_id=order.id,
            original_amount=original,
            discount_percent=percent,
            final_amount=final_amount,
        )
        session.add(usage)
        await session.commit()
        await session.refresh(usage)
        return usage
    return None


async def finalize_promos_after_order(
    session: AsyncSession,
    *,
    order: Order,
    remnawave: RemnawaveClient,
) -> None:
    usage = await session.scalar(select(PromoOrderUsage).where(PromoOrderUsage.order_id == order.id))
    if usage is not None and usage.applied_at is None:
        activation = await session.get(PromoActivation, usage.activation_id)
        if activation:
            activation.status = "APPLIED"
            activation.applied_at = datetime.now(UTC)
        usage.applied_at = datetime.now(UTC)
        await session.commit()

    if not order.applied_remnawave_user_id:
        return
    pending = (
        await session.execute(
            select(PromoActivation, PromoCode)
            .join(PromoCode, PromoCode.id == PromoActivation.promo_code_id)
            .where(
                PromoActivation.telegram_user_id == order.telegram_user_id,
                PromoActivation.status == "PENDING",
                PromoActivation.applied_at.is_(None),
                PromoCode.reward_type == "DAYS",
            )
            .order_by(PromoActivation.id)
        )
    ).all()
    for activation, promo in pending:
        await remnawave.with_operation(f"promo-activation:{activation.id}").extend_user(order.applied_remnawave_user_id, max(1, promo.reward_value))
        activation.status = "APPLIED"
        activation.applied_remnawave_user_id = order.applied_remnawave_user_id
        activation.applied_at = datetime.now(UTC)
    if pending:
        await session.commit()


async def finalize_engagement_after_order(
    session: AsyncSession,
    *,
    order: Order,
    remnawave: RemnawaveClient,
) -> None:
    await finalize_promos_after_order(session, order=order, remnawave=remnawave)
    from app.services.reseller_pricing import credit_after_fulfilment
    await credit_after_fulfilment(session,order=order)
    await credit_affiliate_commission(session, order=order)


async def seed_legacy_referral_relations(session: AsyncSession) -> int:
    """Rebuild legacy RemnaShop referral relations when both sides are linked to Telegram users."""
    customers = (
        await session.execute(
            select(LegacyCustomer).where(LegacyCustomer.telegram_user_id.is_not(None))
        )
    ).scalars().all()
    by_legacy = {str(c.legacy_user_id): c for c in customers}
    created = 0
    seen_pairs: set[tuple[int, int]] = set()
    for customer in customers:
        refs = (customer.raw_payload or {}).get("referrals") or []
        if not isinstance(refs, list):
            continue
        for ref in refs:
            if not isinstance(ref, dict):
                continue
            referrer = by_legacy.get(str(ref.get("referrer_id")))
            referred = by_legacy.get(str(ref.get("referred_id")))
            if not referrer or not referred or not referrer.telegram_user_id or not referred.telegram_user_id:
                continue
            pair = (int(referrer.telegram_user_id), int(referred.telegram_user_id))
            if pair in seen_pairs or pair[0] == pair[1]:
                continue
            seen_pairs.add(pair)
            exists = await session.scalar(
                select(ReferralRelation.id).where(ReferralRelation.referred_user_id == pair[1])
            )
            if exists is not None:
                continue
            session.add(
                ReferralRelation(
                    referrer_user_id=pair[0],
                    referred_user_id=pair[1],
                    source="legacy_remnashop",
                )
            )
            created += 1
    if created:
        await session.commit()
    return created
