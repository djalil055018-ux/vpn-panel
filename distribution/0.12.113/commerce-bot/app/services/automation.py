from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.automation import AutomationSettings
from app.models.meta import AppMigration
from app.models.ui import UiButton
from app.models.vpn_account import VpnAccount
from app.services.remnawave import RemnawaveClient, RemnawaveError


def parse_expire_at(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception:
        return None


async def ensure_automation_settings(session: AsyncSession) -> AutomationSettings:
    cfg = await session.get(AutomationSettings, 1)
    if cfg is None:
        cfg = AutomationSettings(
            id=1,
            enabled=True,
            renewal_button_enabled=True,
            admin_expired_alert_enabled=True,
            admin_expiring_alert_enabled=False,
            expired_notify_window_hours=168,
        )
        session.add(cfg)

    marker_key = "v1.0.6-admin-automation-label"
    if await session.get(AppMigration, marker_key) is None:
        button = await session.scalar(select(UiButton).where(UiButton.button_key == "admin_notifications"))
        if button is not None and button.label.strip() == "Уведомления":
            button.label = "Автоматизация"
            button.emoji = "🔔"
            button.fallback_emoji = "🔔"
        session.add(AppMigration(key=marker_key))

    await session.commit()
    await session.refresh(cfg)
    return cfg


@dataclass(frozen=True)
class SubscriptionStateStats:
    total: int = 0
    active: int = 0
    expiring: int = 0
    expired: int = 0
    unknown: int = 0
    errors: int = 0


async def scan_subscription_states(
    session: AsyncSession,
    remnawave: RemnawaveClient,
    *,
    expiring_hours: int = 72,
) -> SubscriptionStateStats:
    links = (await session.execute(select(VpnAccount).order_by(VpnAccount.id))).scalars().all()
    now = datetime.now(UTC)
    total = active = expiring = expired = unknown = errors = 0
    for link in links:
        total += 1
        try:
            rw_user = await remnawave.get_user(link.remnawave_user_id)
        except RemnawaveError:
            errors += 1
            continue
        if not rw_user:
            unknown += 1
            continue
        expire_at = parse_expire_at(rw_user.get("expireAt"))
        if not expire_at:
            unknown += 1
            continue
        hours = (expire_at - now).total_seconds() / 3600
        if hours < 0:
            expired += 1
        elif hours <= max(1, int(expiring_hours)):
            expiring += 1
        else:
            active += 1
    return SubscriptionStateStats(
        total=total,
        active=active,
        expiring=expiring,
        expired=expired,
        unknown=unknown,
        errors=errors,
    )
