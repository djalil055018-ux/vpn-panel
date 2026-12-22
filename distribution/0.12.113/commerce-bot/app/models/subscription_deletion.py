"""Keep account references for paid invoices after customer deletion."""
from datetime import datetime
from sqlalchemy import BigInteger, DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base


class SubscriptionDeletion(Base):
    __tablename__ = "customer_subscription_deletions"

    remnawave_user_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    web_customer_id: Mapped[int | None] = mapped_column(ForeignKey("web_customers.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="DELETING")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
