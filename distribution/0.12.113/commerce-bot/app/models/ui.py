from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class UiButton(Base):
    __tablename__ = "ui_buttons"
    __table_args__ = (UniqueConstraint("button_key", name="uq_ui_buttons_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    button_key: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    section: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(80), nullable=False)
    icon_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="emoji")
    emoji: Mapped[str | None] = mapped_column(String(32), nullable=True)
    custom_emoji_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fallback_emoji: Mapped[str | None] = mapped_column(String(32), nullable=True)
    button_style: Mapped[str | None] = mapped_column(String(16), nullable=True)
    visible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    sort_order: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    row_group: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class UiText(Base):
    __tablename__ = "ui_texts"
    __table_args__ = (UniqueConstraint("text_key", name="uq_ui_texts_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    text_key: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    section: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class UiMedia(Base):
    __tablename__ = "ui_media"
    __table_args__ = (UniqueConstraint("media_key", name="uq_ui_media_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    media_key: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    media_type: Mapped[str] = mapped_column(String(24), nullable=False, default="photo")
    telegram_file_id: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class UiSettings(Base):
    __tablename__ = "ui_settings"

    id: Mapped[int] = mapped_column(primary_key=True, default=1)
    preset: Mapped[str] = mapped_column(String(32), nullable=False, default="WPS_NEON")
    custom_emoji_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    button_styles_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    main_banner_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
