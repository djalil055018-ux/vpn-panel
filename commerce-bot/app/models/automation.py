from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AutomationSettings(Base):
    __tablename__ = "automation_settings"

    id: Mapped[int] = mapped_column(primary_key=True, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    renewal_button_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    admin_expired_alert_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    admin_expiring_alert_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    expired_notify_window_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=168)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
