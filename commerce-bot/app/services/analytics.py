from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.commerce import Order
from app.models.devices import DevicePurchase
from app.models.user import TelegramUser
from app.core.config import get_settings

settings = get_settings()


PAID_STATUSES = {"PAID", "APPLIED", "APPLY_FAILED"}
OPEN_STATUSES = {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT", "WAITING_PROOF", "PAYMENT_REVIEW"}


@dataclass(slots=True)
class FinancePeriod:
    orders: int = 0
    rub: int = 0
    stars: int = 0
    new_subscriptions: int = 0
    renewals: int = 0
    device_slots: int = 0


@dataclass(slots=True)
class DashboardStats:
    users: int
    today: FinancePeriod
    week: FinancePeriod
    month: FinancePeriod
    all_time: FinancePeriod
    open_orders: int
    apply_failed: int
    by_method_30d: dict[str, tuple[int, int, int]]


async def _period(session: AsyncSession, since: datetime | None) -> FinancePeriod:
    stmt = select(Order).where(Order.paid_at.is_not(None), Order.status.in_(PAID_STATUSES))
    if since is not None:
        stmt = stmt.where(Order.paid_at >= since)
    orders = (await session.execute(stmt)).scalars().all()
    out = FinancePeriod()
    for order in orders:
        out.orders += 1
        if order.currency == "RUB":
            out.rub += int(order.amount or 0)
        elif order.currency == "XTR":
            out.stars += int(order.amount or 0)
        if order.target_vpn_account_id is None:
            out.new_subscriptions += 1
        else:
            out.renewals += 1

    device_stmt = select(DevicePurchase).where(
        DevicePurchase.paid_at.is_not(None),
        DevicePurchase.status.in_({"PAID", "APPLIED", "APPLY_FAILED"}),
    )
    if since is not None:
        device_stmt = device_stmt.where(DevicePurchase.paid_at >= since)
    device_purchases = (await session.execute(device_stmt)).scalars().all()
    for purchase in device_purchases:
        out.orders += 1
        out.rub += int(purchase.amount_rub or 0)
        out.device_slots += 1
    return out


async def load_dashboard_stats(session: AsyncSession) -> DashboardStats:
    now = datetime.now(UTC)
    try:
        local_tz = ZoneInfo(settings.admin_timezone)
    except Exception:
        local_tz = ZoneInfo("Europe/Moscow")
    local_now = now.astimezone(local_tz)
    today_start = local_now.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(UTC)
    week_start = now - timedelta(days=7)
    month_start = now - timedelta(days=30)

    users = int(await session.scalar(select(func.count()).select_from(TelegramUser)) or 0)
    open_orders = int(
        await session.scalar(select(func.count()).select_from(Order).where(Order.status.in_(OPEN_STATUSES))) or 0
    )
    open_orders += int(
        await session.scalar(select(func.count()).select_from(DevicePurchase).where(DevicePurchase.status.in_(OPEN_STATUSES))) or 0
    )
    apply_failed = int(
        await session.scalar(select(func.count()).select_from(Order).where(Order.status == "APPLY_FAILED")) or 0
    )
    apply_failed += int(
        await session.scalar(select(func.count()).select_from(DevicePurchase).where(DevicePurchase.status == "APPLY_FAILED")) or 0
    )

    method_orders = (
        await session.execute(
            select(Order).where(
                Order.paid_at.is_not(None),
                Order.status.in_(PAID_STATUSES),
                Order.paid_at >= month_start,
            )
        )
    ).scalars().all()
    by_method: dict[str, tuple[int, int, int]] = {}
    for order in method_orders:
        count, rub, stars = by_method.get(order.payment_method, (0, 0, 0))
        count += 1
        if order.currency == "RUB":
            rub += int(order.amount or 0)
        elif order.currency == "XTR":
            stars += int(order.amount or 0)
        by_method[order.payment_method] = (count, rub, stars)

    device_method_rows = (
        await session.execute(
            select(DevicePurchase).where(
                DevicePurchase.paid_at.is_not(None),
                DevicePurchase.status.in_({"PAID", "APPLIED", "APPLY_FAILED"}),
                DevicePurchase.paid_at >= month_start,
            )
        )
    ).scalars().all()
    if device_method_rows:
        count, rub, stars = by_method.get("YOOMONEY_DEVICE", (0, 0, 0))
        count += len(device_method_rows)
        rub += sum(int(x.amount_rub or 0) for x in device_method_rows)
        by_method["YOOMONEY_DEVICE"] = (count, rub, stars)

    return DashboardStats(
        users=users,
        today=await _period(session, today_start),
        week=await _period(session, week_start),
        month=await _period(session, month_start),
        all_time=await _period(session, None),
        open_orders=open_orders,
        apply_failed=apply_failed,
        by_method_30d=by_method,
    )
