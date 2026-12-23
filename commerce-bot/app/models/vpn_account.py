from datetime import datetime

from sqlalchemy import BigInteger, DateTime, ForeignKey, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class VpnAccount(Base):
    __tablename__ = "vpn_accounts"
    __table_args__ = (
        UniqueConstraint("remnawave_user_id", name="uq_vpn_accounts_remnawave_user_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    telegram_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    remnawave_user_id: Mapped[int] = mapped_column(BigInteger, index=True)
    remnawave_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    remnawave_short_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    remnawave_username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source: Mapped[str] = mapped_column(String(64), default="bot", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
