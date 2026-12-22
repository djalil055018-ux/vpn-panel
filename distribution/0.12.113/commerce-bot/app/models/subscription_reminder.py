from datetime import datetime
from sqlalchemy import DateTime, ForeignKey, Integer, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base


class SubscriptionReminderRun(Base):
    __tablename__ = 'subscription_reminder_runs'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey('broadcasts_v2.id', ondelete='CASCADE'), index=True)
    owner_account_id: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default='QUEUED', index=True)
    total: Mapped[int] = mapped_column(Integer, nullable=False)
    error: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SubscriptionReminderRecipient(Base):
    __tablename__ = 'subscription_reminder_recipients'
    __table_args__ = (UniqueConstraint('run_id','user_id',name='uq_subscription_reminder_recipient'),)
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey('subscription_reminder_runs.id',ondelete='CASCADE'),index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey('telegram_users.id',ondelete='CASCADE'),index=True)
    status: Mapped[str] = mapped_column(String(24),nullable=False,default='PENDING',index=True)
    observed_legacy_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),nullable=False)
    attempted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(String(64))
