from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, DateTime, ForeignKey, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class VpnSyncExclusion(Base):
    __tablename__ = "vpn_sync_exclusions"
    __table_args__ = (
        UniqueConstraint("telegram_user_id", "remnawave_user_id", name="uq_vpn_sync_exclusion_pair"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    telegram_user_id: Mapped[int] = mapped_column(
        ForeignKey("telegram_users.id", ondelete="CASCADE"), index=True
    )
    remnawave_user_id: Mapped[int] = mapped_column(BigInteger, index=True)
    created_by_telegram_id: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
