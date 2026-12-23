from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class WebCustomer(Base):
    __tablename__ = "web_customers"
    __table_args__ = (
        UniqueConstraint("public_id", name="uq_web_customer_public_id"),
        UniqueConstraint("access_token_hash", name="uq_web_customer_access_hash"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    access_token_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    display_name: Mapped[str | None] = mapped_column(String(96), nullable=True)
    email: Mapped[str | None] = mapped_column(String(254), nullable=True, index=True)
    telegram_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    trial_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class WebVpnAccount(Base):
    __tablename__ = "web_vpn_accounts"
    __table_args__ = (UniqueConstraint("remnawave_user_id", name="uq_web_vpn_remnawave_user"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    web_customer_id: Mapped[int] = mapped_column(
        ForeignKey("web_customers.id", ondelete="CASCADE"), index=True
    )
    remnawave_user_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    remnawave_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    remnawave_short_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    remnawave_username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="web_purchase")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class WebOrder(Base):
    __tablename__ = "web_orders"
    __table_args__ = (UniqueConstraint("public_id", name="uq_web_order_public_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    web_customer_id: Mapped[int] = mapped_column(
        ForeignKey("web_customers.id", ondelete="CASCADE"), index=True
    )
    plan_id: Mapped[int] = mapped_column(ForeignKey("plans.id"), index=True)
    target_web_vpn_account_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_vpn_accounts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    currency: Mapped[str] = mapped_column(String(8), nullable=False, default="RUB")
    amount: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING", index=True)
    provider_operation_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    applied_remnawave_user_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    expected_expire_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class WebSupportTicket(Base):
    __tablename__ = "web_support_tickets"
    __table_args__ = (UniqueConstraint("public_id", name="uq_web_support_ticket_public"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    web_customer_id: Mapped[int] = mapped_column(
        ForeignKey("web_customers.id", ondelete="CASCADE"), index=True
    )
    category: Mapped[str] = mapped_column(String(32), nullable=False, default="OTHER", index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="OPEN", index=True)
    subject: Mapped[str] = mapped_column(String(160), nullable=False)
    last_message_preview: Mapped[str | None] = mapped_column(String(240), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), index=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WebSupportMessage(Base):
    __tablename__ = "web_support_messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    ticket_id: Mapped[int] = mapped_column(
        ForeignKey("web_support_tickets.id", ondelete="CASCADE"), index=True
    )
    sender_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    sender_admin_telegram_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


class WebIdentity(Base):
    __tablename__ = "web_identities"
    __table_args__ = (
        UniqueConstraint("web_customer_id", name="uq_web_identity_customer"),
        UniqueConstraint("email_normalized", name="uq_web_identity_email"),
        UniqueConstraint("telegram_user_id", name="uq_web_identity_telegram"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    web_customer_id: Mapped[int] = mapped_column(
        ForeignKey("web_customers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    email: Mapped[str | None] = mapped_column(String(254), nullable=True)
    email_normalized: Mapped[str | None] = mapped_column(String(254), nullable=True, index=True)
    password_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    telegram_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class WebCustomerSession(Base):
    __tablename__ = "web_customer_sessions"
    __table_args__ = (UniqueConstraint("token_hash", name="uq_web_session_token"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    web_customer_id: Mapped[int] = mapped_column(
        ForeignKey("web_customers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class WebTelegramChallenge(Base):
    __tablename__ = "web_telegram_challenges"
    __table_args__ = (
        UniqueConstraint("public_id", name="uq_web_telegram_challenge_public"),
        UniqueConstraint("code_hash", name="uq_web_telegram_challenge_code"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    public_id: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="LOGIN", index=True)
    requesting_web_customer_id: Mapped[int] = mapped_column(
        ForeignKey("web_customers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    resolved_web_customer_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_customers.id", ondelete="SET NULL"), nullable=True, index=True
    )
    telegram_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
