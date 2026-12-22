"""Store publishing state. Only the authenticated ciphertext of a bot token is stored."""
from datetime import datetime
from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class StoreChannel(Base):
    __tablename__ = "reseller_store_channels"

    profile_id: Mapped[int] = mapped_column(ForeignKey("reseller_profiles.id", ondelete="RESTRICT"), primary_key=True)
    brand_name: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(String(240), nullable=False, default="")
    accent: Mapped[str] = mapped_column(String(7), nullable=False, default="#36DEC1")
    site_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    bot_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True, unique=True)
    bot_username: Mapped[str | None] = mapped_column(String(32), nullable=True)
    bot_status: Mapped[str] = mapped_column(String(16), nullable=False, default="NONE")
    bot_ciphertext: Mapped[str | None] = mapped_column(String(512), nullable=True, deferred=True)
    bot_reviewed_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    bot_reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
