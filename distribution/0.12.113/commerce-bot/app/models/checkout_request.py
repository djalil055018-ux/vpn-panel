"""Bind browser retries to their original order, including after a page reload."""
from datetime import datetime
from sqlalchemy import DateTime,String,func
from sqlalchemy.orm import Mapped,mapped_column
from app.db.base import Base

class CheckoutRequest(Base):
    __tablename__ = "checkout_requests"
    id: Mapped[str] = mapped_column(String(64),primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64),nullable=False)
    public_order_id: Mapped[str] = mapped_column(String(40),nullable=False,index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),server_default=func.now())
