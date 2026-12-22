from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AffiliateSettings(Base):
    __tablename__ = "affiliate_settings"

    id: Mapped[int] = mapped_column(primary_key=True, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    platform_fee_bps: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    partner_share_bps: Mapped[int] = mapped_column(Integer, nullable=False, default=5000)
    hold_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    min_withdrawal_rub_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=50_000)
    min_withdrawal_xtr_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=500)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class AffiliateCommission(Base):
    __tablename__ = "affiliate_commissions"
    __table_args__ = (UniqueConstraint("order_id", name="uq_affiliate_commission_order"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    order_id: Mapped[int] = mapped_column(ForeignKey("orders.id", ondelete="CASCADE"), index=True)
    relation_id: Mapped[int] = mapped_column(
        ForeignKey("referral_relations.id", ondelete="CASCADE"), index=True
    )
    referrer_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    referred_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    payment_method: Mapped[str] = mapped_column(String(32), nullable=False)
    currency: Mapped[str] = mapped_column(String(8), nullable=False, index=True)
    minor_scale: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    gross_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    platform_fee_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    net_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    commission_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    platform_fee_bps: Mapped[int] = mapped_column(Integer, nullable=False)
    partner_share_bps: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="CREDITED", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    reversed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reversal_reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class AffiliateWithdrawal(Base):
    __tablename__ = "affiliate_withdrawals"

    id: Mapped[int] = mapped_column(primary_key=True)
    referrer_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    currency: Mapped[str] = mapped_column(String(8), nullable=False, index=True)
    minor_scale: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="REQUESTED", index=True)
    admin_telegram_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    admin_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AffiliateManualPayout(Base):
    __tablename__ = "affiliate_manual_payouts"

    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    withdrawal_id: Mapped[int] = mapped_column(
        ForeignKey("affiliate_withdrawals.id", ondelete="CASCADE"), unique=True, nullable=False,
    )
    owner_account_id: Mapped[str] = mapped_column(String(36), nullable=False)


class AffiliatePayoutNotice(Base):
    __tablename__ = "affiliate_payout_notices"

    withdrawal_id: Mapped[int] = mapped_column(
        ForeignKey("affiliate_withdrawals.id", ondelete="CASCADE"), primary_key=True,
    )
    telegram_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    remaining_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    held_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="READY", index=True)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ResellerProfile(Base):
    __tablename__ = "reseller_profiles"
    __table_args__ = (
        UniqueConstraint("owner_user_id", name="uq_reseller_profile_owner"),
        UniqueConstraint("slug", name="uq_reseller_profile_slug"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    store_name: Mapped[str] = mapped_column(String(64), nullable=False)
    slug: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING", index=True)
    reviewed_by_telegram_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class BrandedSubscriptionLink(Base):
    __tablename__ = "branded_subscription_links"
    __table_args__ = (
        UniqueConstraint("token", name="uq_branded_subscription_token"),
        UniqueConstraint("vpn_account_id", name="uq_branded_subscription_account"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    token: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    vpn_account_id: Mapped[int] = mapped_column(
        ForeignKey("vpn_accounts.id", ondelete="CASCADE"), index=True
    )
    reseller_profile_id: Mapped[int] = mapped_column(
        ForeignKey("reseller_profiles.id", ondelete="CASCADE"), index=True
    )
    upstream_url: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
