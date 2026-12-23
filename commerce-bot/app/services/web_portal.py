from __future__ import annotations
from app.services.subscription_deletion import require_active_subscription
from app.services.payment_safety import serialized_application

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.commerce import Plan
from app.models.web_portal import WebCustomer, WebCustomerSession, WebOrder, WebVpnAccount
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.trials import ensure_trial_user_ready
from app.services.web_access import web_access_suspended


def hash_access_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


async def create_web_customer(session: AsyncSession) -> tuple[WebCustomer, str]:
    access_token = secrets.token_urlsafe(32)
    customer = WebCustomer(
        public_id=secrets.token_urlsafe(18),
        access_token_hash=hash_access_token(access_token),
    )
    session.add(customer)
    await session.commit()
    await session.refresh(customer)
    return customer, access_token


async def get_web_customer_by_token(session: AsyncSession, token: str) -> WebCustomer | None:
    if not 32 <= len(token) <= 256:
        return None
    token_hash = hash_access_token(token)
    now = datetime.now(UTC)
    web_session = await session.scalar(
        select(WebCustomerSession).where(
            WebCustomerSession.token_hash == token_hash,
            WebCustomerSession.revoked_at.is_(None),
            WebCustomerSession.expires_at > now,
        )
    )
    customer = await session.get(WebCustomer, web_session.web_customer_id) if web_session else None
    if web_session is not None:
        web_session.last_seen_at = now
        await session.commit()
    if customer is None:
        # Backward compatibility with v2.0.x anonymous browser sessions.
        customer = await session.scalar(
            select(WebCustomer).where(WebCustomer.access_token_hash == token_hash)
        )
    if customer is None or await web_access_suspended(session, customer):
        return None
    return customer


async def create_web_order(
    session: AsyncSession,
    *,
    customer: WebCustomer,
    plan: Plan,
    target_account_id: int | None = None,
) -> WebOrder:
    if int(plan.price_rub or 0) <= 0:
        raise ValueError("Тариф недоступен для оплаты в рублях")
    target = None
    if target_account_id is not None:
        target = await session.get(WebVpnAccount, int(target_account_id))
        if target is None or target.web_customer_id != customer.id:
            raise ValueError("Подписка не принадлежит этому покупателю")
    if target is None:
        target = await session.scalar(
            select(WebVpnAccount)
            .where(WebVpnAccount.web_customer_id == customer.id)
            .order_by(WebVpnAccount.id.asc())
            .limit(1)
        )
    if target is not None:
        await require_active_subscription(session, target.remnawave_user_id)
    order = WebOrder(
        public_id=secrets.token_urlsafe(18),
        web_customer_id=customer.id,
        plan_id=plan.id,
        target_web_vpn_account_id=target.id if target else None,
        currency="RUB",
        amount=int(plan.price_rub),
        status="PENDING",
    )
    session.add(order)
    await session.commit()
    await session.refresh(order)
    return order


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    except Exception:
        return None


async def _patch_plan_limits(remnawave: RemnawaveClient, user_id: int, plan: Plan) -> None:
    try:
        await remnawave.update_user(
            user_id,
            traffic_limit_bytes=max(0, int(plan.traffic_limit_gb)) * 1024**3,
            device_limit=max(0, int(plan.device_limit)),
            squad_uuids=plan.squad_uuids or None,
        )
    except RemnawaveError:
        if getattr(remnawave, "durable_operations", False):
            raise
        return


@serialized_application(WebOrder,"order")
async def apply_web_order(
    session: AsyncSession,
    *,
    order: WebOrder,
    remnawave: RemnawaveClient,
) -> dict[str, Any]:
    """Provision a web order exactly once, including retries after partial failures."""
    from app.models.web_checkout import WebCheckout
    if await session.get(WebCheckout, order.id):
        from app.services.web_checkout import apply_checkout
        result = await apply_checkout(order.id, remnawave)
        await session.refresh(order)
        return result
    if order.status == "APPLIED" and order.applied_remnawave_user_id:
        existing = await remnawave.get_user(order.applied_remnawave_user_id)
        if existing:
            return existing

    plan = await session.get(Plan, order.plan_id)
    customer = await session.get(WebCustomer, order.web_customer_id)
    if plan is None or customer is None:
        raise RuntimeError("Тариф или веб-покупатель больше не существует")

    try:
        if order.target_web_vpn_account_id:
            account = await session.get(WebVpnAccount, order.target_web_vpn_account_id)
            if account is None or account.web_customer_id != customer.id:
                raise RuntimeError("Целевая подписка не принадлежит покупателю")
            await require_active_subscription(session, account.remnawave_user_id)
            current = await remnawave.get_user(account.remnawave_user_id)
            if not current:
                raise RemnawaveError("Подписка Remnawave не найдена")
            now = datetime.now(UTC)
            if order.expected_expire_at is None:
                current_expire = _parse_dt(current.get("expireAt")) or now
                order.expected_expire_at = max(current_expire, now) + timedelta(days=plan.duration_days)
                await session.commit()
            current_expire = _parse_dt(current.get("expireAt"))
            already_extended = bool(
                current_expire
                and order.expected_expire_at
                and current_expire >= order.expected_expire_at - timedelta(minutes=2)
            )
            if already_extended and not getattr(remnawave, "durable_operations", False):
                rw_user = current
            else:
                rw_user = await remnawave.with_operation(f"web-order:{order.public_id}").extend_user(account.remnawave_user_id, plan.duration_days)
                if not rw_user:
                    rw_user = await remnawave.get_user(account.remnawave_user_id)
            if not rw_user:
                raise RemnawaveError("Remnawave не вернул продлённую подписку")
            await _patch_plan_limits(remnawave, account.remnawave_user_id, plan)
            if str(rw_user.get("status") or "").upper() in {"DISABLED", "EXPIRED"}:
                enabled = await remnawave.enable_user(account.remnawave_user_id)
                if enabled:
                    rw_user = enabled
            remnawave_user_id = account.remnawave_user_id
        else:
            if not plan.squad_uuids:
                raise RuntimeError("Для тарифа не настроена Internal Squad")
            username = remnawave.web_username(customer.public_id, order.public_id)
            rw_user = await remnawave.get_user_by_username(username)
            if not rw_user:
                rw_user = await remnawave.create_web_paid_user(
                    customer_ref=customer.public_id,
                    days=plan.duration_days,
                    traffic_gb=plan.traffic_limit_gb,
                    device_limit=plan.device_limit,
                    squad_uuids=plan.squad_uuids,
                    order_ref=order.public_id,
                )
            remnawave_user_id = int(rw_user["id"])
            account = await session.scalar(
                select(WebVpnAccount).where(WebVpnAccount.remnawave_user_id == remnawave_user_id)
            )
            if account is None:
                account = WebVpnAccount(
                    web_customer_id=customer.id,
                    remnawave_user_id=remnawave_user_id,
                    remnawave_uuid=rw_user.get("uuid"),
                    remnawave_short_uuid=rw_user.get("shortUuid"),
                    remnawave_username=rw_user.get("username"),
                    source="web_purchase",
                )
                session.add(account)
                await session.flush()
            order.target_web_vpn_account_id = account.id

        order.status = "APPLIED"
        order.applied_remnawave_user_id = remnawave_user_id
        order.applied_at = datetime.now(UTC)
        order.error_message = None
        await session.commit()
        return rw_user
    except Exception as exc:
        order.status = "APPLY_FAILED"
        order.error_message = str(exc)[:2000]
        await session.commit()
        raise


async def issue_web_trial(
    session: AsyncSession,
    *,
    customer: WebCustomer,
    remnawave: RemnawaveClient,
    days: int,
    traffic_gb: int,
    device_limit: int,
    squad_uuids: list[str],
) -> tuple[WebVpnAccount, dict[str, Any]]:
    if customer.trial_used:
        raise ValueError("Пробный период уже был использован")
    existing_account = await session.scalar(
        select(WebVpnAccount).where(WebVpnAccount.web_customer_id == customer.id).limit(1)
    )
    if existing_account is not None:
        raise ValueError("Пробный период доступен только до первой подписки")
    if not squad_uuids:
        raise RuntimeError("Для пробного периода не настроена Internal Squad")

    username = remnawave.web_username(customer.public_id, "trial")
    rw_user = await remnawave.get_user_by_username(username)
    if not rw_user:
        rw_user = await remnawave.create_web_trial_user(
            customer_ref=customer.public_id,
            days=days,
            traffic_gb=traffic_gb,
            device_limit=device_limit,
            squad_uuids=squad_uuids,
        )
    rw_user = await ensure_trial_user_ready(
        remnawave,
        rw_user,
        squad_uuids=squad_uuids,
        traffic_gb=traffic_gb,
        device_limit=device_limit,
    )
    account = WebVpnAccount(
        web_customer_id=customer.id,
        remnawave_user_id=int(rw_user["id"]),
        remnawave_uuid=rw_user.get("uuid"),
        remnawave_short_uuid=rw_user.get("shortUuid"),
        remnawave_username=rw_user.get("username"),
        source="web_trial",
    )
    customer.trial_used = True
    session.add(account)
    await session.commit()
    await session.refresh(account)
    return account, rw_user
