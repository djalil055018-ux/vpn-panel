from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class DeviceSettings(Base):
    __tablename__ = "device_settings"

    id: Mapped[int] = mapped_column(primary_key=True, default=1)
    extra_device_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    extra_device_price_rub: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    fallback_device_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_device_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    user_device_management_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    user_revoke_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class DevicePurchase(Base):
    __tablename__ = "device_purchases"
    __table_args__ = (
        UniqueConstraint("public_id", name="uq_device_purchases_public_id"),
        UniqueConstraint("provider_operation_id", name="uq_device_purchases_provider_operation_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    telegram_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    vpn_account_id: Mapped[int] = mapped_column(
        ForeignKey("vpn_accounts.id", ondelete="CASCADE"), index=True
    )
    remnawave_user_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    amount_rub: Mapped[int] = mapped_column(Integer, nullable=False)
    old_limit: Mapped[int] = mapped_column(Integer, nullable=False)
    new_limit: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="WAITING_PAYMENT", index=True)
    provider_operation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
