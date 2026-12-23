from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AppMigration(Base):
    """Tiny idempotent upgrade ledger for data fixes between packaged releases."""

    __tablename__ = "app_migrations"

    key: Mapped[str] = mapped_column(String(96), primary_key=True)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
