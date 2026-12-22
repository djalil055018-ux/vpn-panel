from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class SystemSettings(Base):
    __tablename__ = "system_settings"

    id: Mapped[int] = mapped_column(primary_key=True, default=1)
    maintenance_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sales_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    maintenance_message: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="Сейчас идут технические работы. Покупка и выдача новых VPN-подписок временно приостановлены.",
    )
    auto_cancel_unpaid_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    unpaid_order_ttl_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
