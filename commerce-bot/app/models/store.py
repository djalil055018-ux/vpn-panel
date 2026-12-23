from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class StorePolicy(Base):
    __tablename__ = "store_policies"
    __table_args__ = (UniqueConstraint("reseller_profile_id", name="uq_store_policy_profile"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    reseller_profile_id: Mapped[int] = mapped_column(
        ForeignKey("reseller_profiles.id", ondelete="CASCADE"), index=True
    )
    allowed_duration_days: Mapped[list[int]] = mapped_column(JSON, nullable=False, default=lambda: [30, 90])
    max_devices: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    monthly_issue_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    can_issue: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    can_extend: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    can_change_devices: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    manual_issuance_commission_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class StoreIssuance(Base):
    __tablename__ = "store_issuances"
    __table_args__ = (UniqueConstraint("public_id", name="uq_store_issuance_public_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    reseller_profile_id: Mapped[int] = mapped_column(
        ForeignKey("reseller_profiles.id", ondelete="CASCADE"), index=True
    )
    customer_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    issuer_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    vpn_account_id: Mapped[int | None] = mapped_column(
        ForeignKey("vpn_accounts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    remnawave_user_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True, index=True)
    requested_days: Mapped[int] = mapped_column(Integer, nullable=False)
    requested_device_limit: Mapped[int] = mapped_column(Integer, nullable=False)
    operation_type: Mapped[str | None] = mapped_column(String(24), nullable=True)
    key_mode: Mapped[str | None] = mapped_column(String(24), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING", index=True)
    previous_expire_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expected_expire_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resulting_expire_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    previous_device_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    processing_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class StoreActionAudit(Base):
    __tablename__ = "store_action_audits"

    id: Mapped[int] = mapped_column(primary_key=True)
    reseller_profile_id: Mapped[int] = mapped_column(
        ForeignKey("reseller_profiles.id", ondelete="CASCADE"), index=True
    )
    issuance_id: Mapped[int | None] = mapped_column(
        ForeignKey("store_issuances.id", ondelete="SET NULL"), nullable=True, index=True
    )
    customer_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    actor_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_telegram_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    actor_role: Mapped[str] = mapped_column(String(16), nullable=False)
    action: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    before_data: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    after_data: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
