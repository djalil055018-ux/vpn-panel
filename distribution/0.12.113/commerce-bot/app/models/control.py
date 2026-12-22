from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ControlCenterSettings(Base):
    __tablename__ = "control_center_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    node_alerts_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    api_alerts_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    node_check_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    remnawave_failure_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_nodes_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_nodes_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class NodeHealthState(Base):
    __tablename__ = "node_health_state"

    node_uuid: Mapped[str] = mapped_column(String(64), primary_key=True)
    node_name: Mapped[str] = mapped_column(String(160), nullable=False)
    is_connected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    users_online: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_status_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
