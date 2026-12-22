from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class LegacyCustomer(Base):
    __tablename__ = "legacy_customers"
    __table_args__ = (
        UniqueConstraint("source_type", "legacy_user_id", name="uq_legacy_customer_source_user"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    migration_run_id: Mapped[int] = mapped_column(ForeignKey("migration_runs.id", ondelete="CASCADE"), index=True)
    telegram_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    legacy_user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    raw_telegram_identifier: Mapped[str | None] = mapped_column(String(64), nullable=True)
    identifier_kind: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False, index=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    display_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    language: Mapped[str | None] = mapped_column(String(16), nullable=True)
    personal_discount: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    purchase_discount: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    points: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    referral_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_bot_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    trial_available: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    current_subscription_legacy_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class LegacySubscription(Base):
    __tablename__ = "legacy_subscriptions"
    __table_args__ = (
        UniqueConstraint("legacy_customer_id", "legacy_subscription_id", name="uq_legacy_subscription_customer_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    legacy_customer_id: Mapped[int] = mapped_column(
        ForeignKey("legacy_customers.id", ondelete="CASCADE"), index=True
    )
    legacy_subscription_id: Mapped[int] = mapped_column(Integer, nullable=False)
    legacy_remnawave_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    remnawave_user_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True, index=True)
    status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_trial: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    traffic_limit: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    device_limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    internal_squads: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    expire_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    subscription_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    plan_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class LegacyTransaction(Base):
    __tablename__ = "legacy_transactions"
    __table_args__ = (
        UniqueConstraint("source_type", "legacy_transaction_id", name="uq_legacy_transaction_source_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    legacy_customer_id: Mapped[int] = mapped_column(
        ForeignKey("legacy_customers.id", ondelete="CASCADE"), index=True
    )
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    legacy_transaction_id: Mapped[int] = mapped_column(Integer, nullable=False)
    payment_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    purchase_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    gateway_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pricing: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    currency: Mapped[str | None] = mapped_column(String(16), nullable=True)
    plan_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
