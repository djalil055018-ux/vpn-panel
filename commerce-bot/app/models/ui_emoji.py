from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class UiEmojiPack(Base):
    __tablename__ = "ui_emoji_packs"

    id: Mapped[int] = mapped_column(primary_key=True, default=1)
    owner_telegram_id: Mapped[int | None] = mapped_column(nullable=True)
    sticker_set_name: Mapped[str | None] = mapped_column(String(80), nullable=True, unique=True)
    sticker_set_title: Mapped[str] = mapped_column(String(64), nullable=False, default="WPS VPN Icons")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="NOT_CREATED")
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class UiEmojiAsset(Base):
    __tablename__ = "ui_emoji_assets"
    __table_args__ = (UniqueConstraint("asset_key", name="uq_ui_emoji_assets_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_key: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(80), nullable=False)
    file_name: Mapped[str] = mapped_column(String(120), nullable=False)
    alt_emoji: Mapped[str] = mapped_column(String(16), nullable=False)
    custom_emoji_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    telegram_file_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    sort_order: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
