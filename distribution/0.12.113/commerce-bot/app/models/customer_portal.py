from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Integer, LargeBinary, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class CustomerPaymentReceipt(Base):
    """Private website receipt, reviewed in the existing manual-payment queue."""

    __tablename__ = "customer_payment_receipts"

    proof_id: Mapped[int] = mapped_column(
        ForeignKey("manual_payment_proofs.id", ondelete="CASCADE"), primary_key=True
    )
    media_type: Mapped[str] = mapped_column(String(32), nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class CustomerNativeOrder(Base):
    """Renew one proved native subscription without importing it into bot accounts."""

    __tablename__ = "customer_native_orders"
    order_id: Mapped[int] = mapped_column(ForeignKey("orders.id", ondelete="CASCADE"), primary_key=True)
    client_id: Mapped[str] = mapped_column(String(36), nullable=False)
    subscription_name: Mapped[str] = mapped_column(String(160), nullable=False)
    duration_days: Mapped[int] = mapped_column(Integer, nullable=False)


class CustomerDevicePurchase(Base):
    """A paid additional device slot for one owned web or proof-verified subscription."""

    __tablename__ = "customer_device_purchases"
    __table_args__ = (
        UniqueConstraint("public_id", name="uq_customer_device_purchase_public_id"),
        UniqueConstraint("web_customer_id", "request_hash", name="uq_customer_device_purchase_request"),
        UniqueConstraint("provider_operation_id", name="uq_customer_device_purchase_provider_operation_id"),
        CheckConstraint(
            "(target_kind = 'native' AND client_id IS NOT NULL AND remnawave_user_id IS NULL) OR "
            "(target_kind = 'web' AND client_id IS NULL AND remnawave_user_id IS NOT NULL)",
            name="ck_customer_device_purchase_target",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    web_customer_id: Mapped[int] = mapped_column(
        ForeignKey("web_customers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    target_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    client_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    remnawave_user_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True, index=True)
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
