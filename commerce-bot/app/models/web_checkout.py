"""Immutable terms for website purchases; no Telegram identity is manufactured."""
from datetime import datetime
from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, JSON, String, func
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base


class WebCheckout(Base):
    __tablename__ = "web_checkout_terms"
    order_id: Mapped[int] = mapped_column(ForeignKey("web_orders.id", ondelete="CASCADE"), primary_key=True)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    plan_name: Mapped[str] = mapped_column(String(160), nullable=False)
    duration_days: Mapped[int] = mapped_column(Integer, nullable=False)
    traffic_gb: Mapped[int] = mapped_column(Integer, nullable=False)
    device_limit: Mapped[int] = mapped_column(Integer, nullable=False)
    squads: Mapped[list] = mapped_column(JSON, nullable=False)
    target_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    target_client_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    target_bot_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    target_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
