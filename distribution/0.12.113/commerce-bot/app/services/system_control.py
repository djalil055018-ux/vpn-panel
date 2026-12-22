from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.commerce import Order
from app.models.devices import DevicePurchase
from app.models.system import SystemSettings
from app.models.web_portal import WebOrder
from app.services.remnawave import RemnawaveClient

log = logging.getLogger(__name__)
settings = get_settings()

UNPAID_STATUSES = {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT"}


async def ensure_system_settings(session: AsyncSession) -> SystemSettings:
    obj = await session.get(SystemSettings, 1)
    if obj is None:
        obj = SystemSettings(
            id=1,
            maintenance_enabled=False,
            sales_enabled=True,
            auto_cancel_unpaid_enabled=True,
            unpaid_order_ttl_hours=24,
        )
        session.add(obj)
        await session.commit()
        await session.refresh(obj)
    return obj


async def sales_block_reason(session: AsyncSession) -> str | None:
    cfg = await ensure_system_settings(session)
    if cfg.maintenance_enabled:
        return cfg.maintenance_message or "Сейчас идут технические работы. Попробуйте позже."
    if not cfg.sales_enabled:
        return "Продажи VPN временно приостановлены администратором. Попробуйте позже."
    return None


async def cleanup_stale_unpaid_orders(session: AsyncSession, *, force: bool = False) -> int:
    cfg = await ensure_system_settings(session)
    if not force and not cfg.auto_cancel_unpaid_enabled:
        return 0
    ttl = max(1, min(int(cfg.unpaid_order_ttl_hours or 24), 720))
    cutoff = datetime.now(UTC) - timedelta(hours=ttl)
    rows = (
        await session.execute(
            select(Order).where(
                Order.status.in_(UNPAID_STATUSES),
                Order.created_at < cutoff,
            )
        )
    ).scalars().all()
    for order in rows:
        order.status = "CANCELED"
        order.error_message = f"Automatically canceled after {ttl}h without payment"

    device_rows = (
        await session.execute(
            select(DevicePurchase).where(
                DevicePurchase.status.in_(UNPAID_STATUSES),
                DevicePurchase.created_at < cutoff,
            )
        )
    ).scalars().all()
    for purchase in device_rows:
        purchase.status = "CANCELED"
        purchase.error_message = f"Automatically canceled after {ttl}h without payment"
    web_rows = (
        await session.execute(
            select(WebOrder).where(
                WebOrder.status.in_(UNPAID_STATUSES),
                WebOrder.created_at < cutoff,
            )
        )
    ).scalars().all()
    for web_order in web_rows:
        web_order.status = "CANCELED"
        web_order.error_message = f"Automatically canceled after {ttl}h without payment"
    if rows or device_rows or web_rows:
        await session.commit()
    return len(rows) + len(device_rows) + len(web_rows)


async def order_housekeeping_loop(interval_seconds: int = 600) -> None:
    while True:
        try:
            async with SessionFactory() as session:
                count = await cleanup_stale_unpaid_orders(session)
                if count:
                    log.info("Automatically canceled %s stale unpaid orders", count)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Order housekeeping failed")
        await asyncio.sleep(max(60, int(interval_seconds)))


@dataclass(slots=True)
class HealthResult:
    database: bool
    redis: bool
    remnawave: bool
    public_backend: bool
    database_error: str | None = None
    redis_error: str | None = None
    remnawave_error: str | None = None
    public_backend_error: str | None = None


async def check_system_health(remnawave: RemnawaveClient) -> HealthResult:
    db_ok = redis_ok = rw_ok = web_ok = False
    db_err = redis_err = rw_err = web_err = None

    try:
        async with SessionFactory() as session:
            await session.execute(text("SELECT 1"))
        db_ok = True
    except Exception as exc:
        db_err = str(exc)[:300]

    redis: Redis | None = None
    try:
        redis = Redis.from_url(settings.redis_url, decode_responses=True)
        redis_ok = bool(await redis.ping())
    except Exception as exc:
        redis_err = str(exc)[:300]
    finally:
        if redis is not None:
            try:
                await redis.aclose()
            except Exception:
                pass

    try:
        await remnawave.stream_users(size=1)
        rw_ok = True
    except Exception as exc:
        rw_err = str(exc)[:300]

    try:
        url = settings.public_base_url.rstrip("/") + "/health"
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
            response = await client.get(url)
        web_ok = response.status_code == 200
        if not web_ok:
            web_err = f"HTTP {response.status_code}"
    except Exception as exc:
        web_err = str(exc)[:300]

    return HealthResult(
        database=db_ok,
        redis=redis_ok,
        remnawave=rw_ok,
        public_backend=web_ok,
        database_error=db_err,
        redis_error=redis_err,
        remnawave_error=rw_err,
        public_backend_error=web_err,
    )
