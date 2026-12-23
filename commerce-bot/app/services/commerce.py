from __future__ import annotations
from app.services.subscription_deletion import require_active_subscription
from app.core.config import get_settings

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.commerce import Order, PaymentGateway, Plan, TelegramOrderTerms
from app.models.customer_portal import CustomerNativeOrder
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.remnawave import RemnawaveClient, RemnawaveError

from app.services.payment_safety import serialized_application

DEFAULT_PLANS = [
    # Examples remain disabled until the owner reviews prices and access groups.
    ("1 месяц", 30, 60, 200, 2, 0, 10),
    ("2 месяца", 60, 60, 400, 2, 0, 20),
    ("3 месяца", 90, 60, 600, 2, 0, 30),
    ("4 месяца", 120, 60, 800, 2, 0, 40),
    ("5 месяцев", 150, 60, 1000, 2, 0, 50),
    ("6 месяцев", 180, 60, 1200, 2, 0, 60),
    ("12 месяцев", 365, 600, 2000, 2, 0, 70),
]




async def seed_payment_gateways(session: AsyncSession) -> None:
    existing = (await session.execute(select(PaymentGateway))).scalars().all()
    by_code = {g.code: g for g in existing}
    if "TELEGRAM_STARS" not in by_code:
        session.add(
            PaymentGateway(
                code="TELEGRAM_STARS",
                display_name="Telegram Stars",
                currency="XTR",
                is_active=True,
                instructions="Оплата проходит через встроенный счёт Telegram Stars.",
                sort_order=10,
            )
        )
    if "MANUAL_RUB" not in by_code:
        session.add(
            PaymentGateway(
                code="MANUAL_RUB",
                display_name="СБП / перевод",
                currency="RUB",
                is_active=False,
                instructions=(
                    "Оплатите точную сумму по реквизитам ниже, затем нажмите «Я оплатил» "
                    "и отправьте чек или скриншот перевода."
                ),
                requisites="Укажите реквизиты в админ-панели перед включением способа оплаты.",
                sort_order=20,
            )
        )
    if "YOOMONEY_RUB" not in by_code:
        session.add(
            PaymentGateway(
                code="YOOMONEY_RUB",
                display_name="ЮMoney — авто",
                currency="RUB",
                is_active=False,
                instructions=(
                    "Оплата проходит на защищённой странице ЮMoney. После подтверждения перевода "
                    "бот автоматически активирует или продлит VPN."
                ),
                requisites="Укажите номер кошелька ЮMoney (41001...) в админ-панели.",
                sort_order=15,
            )
        )
    await session.commit()


async def seed_default_plans(session: AsyncSession) -> None:
    existing = await session.scalar(select(Plan.id).limit(1))
    if existing is not None:
        return
    for name, days, stars, rub, devices, traffic, sort_order in DEFAULT_PLANS:
        session.add(
            Plan(
                name=name,
                duration_days=days,
                price_stars=stars,
                price_rub=rub,
                device_limit=devices,
                traffic_limit_gb=traffic,
                squad_uuids=get_settings().default_squad_uuids,
                sort_order=sort_order,
                is_active=False,
            )
        )
    await session.commit()


async def create_order(
    session: AsyncSession,
    *,
    user: TelegramUser,
    plan: Plan,
    target_vpn_account_id: int | None,
    payment_method: str = "TELEGRAM_STARS",
    currency: str | None = None,
    amount: int | None = None,
    public_id: str | None = None,
    native_target: dict | None = None,
) -> Order:
    if payment_method in {"MANUAL_RUB", "YOOMONEY_RUB"}:
        resolved_currency = currency or "RUB"
        resolved_amount = plan.price_rub if amount is None else int(amount)
    else:
        resolved_currency = currency or "XTR"
        resolved_amount = plan.price_stars if amount is None else int(amount)
    if target_vpn_account_id is not None:
        target = await session.get(VpnAccount, target_vpn_account_id)
        if target is None or target.telegram_user_id != user.id:
            raise ValueError("Подписка не принадлежит покупателю")
        await require_active_subscription(session, target.remnawave_user_id)
    from app.services.reseller_pricing import checkout_shop, prices_for_shop, capture_terms
    shop=await checkout_shop(session,user.id,target_vpn_account_id,native_target)
    if shop is not None:
        plan=(await prices_for_shop(session,shop,[plan]))[0]
        resolved_amount=plan.price_rub if resolved_currency=='RUB' else plan.price_stars
        if resolved_amount<=0 or (resolved_currency=='XTR' and resolved_amount%2):
            from fastapi import HTTPException
            raise HTTPException(409,'Цена магазина недоступна для выбранного способа оплаты')
    if resolved_amount<=0:raise ValueError('Payment amount must be greater than zero')
    order = Order(
        public_id=public_id or secrets.token_urlsafe(12),
        telegram_user_id=user.id,
        plan_id=plan.id,
        target_vpn_account_id=target_vpn_account_id,
        payment_method=payment_method,
        currency=resolved_currency,
        amount=resolved_amount,
        status="PENDING",
    )
    session.add(order)
    await session.flush()
    session.add(TelegramOrderTerms(order_id=order.id, plan_name=plan.name, duration_days=plan.duration_days))
    await capture_terms(session,profile=shop,plan=plan,buyer_user_id=user.id,order_id=order.id)
    if native_target is not None:
        if target_vpn_account_id is not None:
            raise ValueError("A native renewal cannot also create a bot subscription")
        session.add(CustomerNativeOrder(order_id=order.id, client_id=native_target["client_id"],
                    subscription_name=str(native_target["info"]["name"])[:160], duration_days=plan.duration_days))
    await session.commit()
    await session.refresh(order)

    # Reserve the best unused discount promo for this order. The reservation is
    # stored in a separate table, so no schema change is needed for legacy orders.
    from app.services.engagement import reserve_discount_for_order

    await reserve_discount_for_order(session, order=order)
    await session.refresh(order)
    return order


async def _patch_plan_limits(remnawave: RemnawaveClient, user_id: int, plan: Plan) -> None:
    try:
        await remnawave.update_user(
            user_id,
            traffic_limit_bytes=plan.traffic_limit_gb * 1024**3,
            squad_uuids=plan.squad_uuids or None,
        )
    except RemnawaveError:
        if getattr(remnawave, "durable_operations", False):
            raise
        # Renewal itself is the critical paid operation. Some panels can reject
        # a secondary limit field; never roll back a successful extension.
        return


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception:
        return None


@serialized_application(Order,"order")
async def apply_paid_order(
    session: AsyncSession,
    *,
    order: Order,
    remnawave: RemnawaveClient,
) -> dict[str, Any]:
    """Apply a paid order with retry-aware provisioning.

    The expected expiration timestamp is persisted before the Remnawave side
    effect. If a response/DB failure happens afterwards, a retry can detect that
    the extension already occurred instead of extending twice.
    """
    from app.services.reseller_pricing import credit_after_fulfilment
    if order.status == "APPLIED": await credit_after_fulfilment(session,order=order)
    if order.status == "APPLIED" and order.applied_remnawave_user_id:
        user = await remnawave.get_user(order.applied_remnawave_user_id)
        if user:
            return user

    native=await session.get(CustomerNativeOrder,order.id)
    if order.applied_at is not None or order.status=="APPLIED":
        if order.status!="APPLIED":order.status="APPLIED";await session.commit()
        if native:return {"customer_native":True,"username":native.subscription_name,"status":"ACTIVE"}
        if order.applied_remnawave_user_id:
            return await remnawave.get_user(order.applied_remnawave_user_id) or {"id":order.applied_remnawave_user_id}
        raise ValueError("Применённый заказ не содержит подписку")
    if order.status not in {"PAID","APPLY_FAILED"} or not order.paid_at:
        raise ValueError("Оплата не подтверждена")

    plan = await session.get(Plan, order.plan_id)
    tg_user = await session.get(TelegramUser, order.telegram_user_id)
    if plan is None or tg_user is None:
        raise RuntimeError("Plan or Telegram user no longer exists")
    from app.services.reseller_pricing import order_terms, frozen_plan
    merchant_terms=await order_terms(session,order_id=order.id)
    if merchant_terms: plan=frozen_plan(merchant_terms)
    terms = await session.get(TelegramOrderTerms, order.id)
    paid_days = terms.duration_days if terms is not None else plan.duration_days

    try:
        native = await session.get(CustomerNativeOrder, order.id)
        if native is not None:
            renew = getattr(remnawave, "renew_customer_native", None)
            if renew is None:
                raise RemnawaveError("Native subscription renewal is unavailable")
            result = await renew(native.client_id, native.duration_days, f"customer-native-order:{order.public_id}")
            order.status = "APPLIED"
            order.applied_at = order.applied_at or datetime.now(UTC)
            order.error_message = None
            await session.commit()
            return {"username": native.subscription_name, "expireAt": result.get("expires_at"),
                    "status": "ACTIVE", "customer_native": True}
        if order.target_vpn_account_id:
            link = await session.get(VpnAccount, order.target_vpn_account_id)
            if link is None or link.telegram_user_id != tg_user.id:
                raise RuntimeError("Target VPN account does not belong to this user")

            await require_active_subscription(session, link.remnawave_user_id)
            current = await remnawave.get_user(link.remnawave_user_id)
            if not current:
                raise RemnawaveError("Target Remnawave user was not found")

            now = datetime.now(UTC)
            if order.expected_expire_at is None:
                current_expire = _parse_dt(current.get("expireAt")) or now
                order.expected_expire_at = max(current_expire, now) + timedelta(days=paid_days)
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
                rw_user = await remnawave.with_operation(f"telegram-order:{order.public_id}").extend_user(link.remnawave_user_id, paid_days)
                if not rw_user:
                    rw_user = await remnawave.get_user(link.remnawave_user_id)
            if not rw_user:
                raise RemnawaveError("Remnawave did not return the renewed user")

            await _patch_plan_limits(remnawave, link.remnawave_user_id, plan)
            if rw_user.get("status") in {"DISABLED", "EXPIRED"}:
                try:
                    enabled = await remnawave.enable_user(link.remnawave_user_id)
                    if enabled:
                        rw_user = enabled
                except RemnawaveError:
                    if getattr(remnawave, "durable_operations", False):
                        raise
            remnawave_user_id = link.remnawave_user_id
        else:
            if not plan.squad_uuids:
                raise RuntimeError("Plan has no Internal Squad configured for a new subscription")
            deterministic_username = remnawave.purchase_username(tg_user.telegram_id, order.public_id)
            rw_user = await remnawave.get_user_by_username(deterministic_username)
            if not rw_user:
                rw_user = await remnawave.create_paid_user(
                    telegram_id=tg_user.telegram_id,
                    days=paid_days,
                    traffic_gb=plan.traffic_limit_gb,
                    device_limit=plan.device_limit,
                    squad_uuids=plan.squad_uuids,
                    order_ref=order.public_id,
                )
            remnawave_user_id = int(rw_user["id"])
            existing_link = await session.scalar(
                select(VpnAccount).where(VpnAccount.remnawave_user_id == remnawave_user_id)
            )
            if existing_link is None:
                session.add(
                    VpnAccount(
                        telegram_user_id=tg_user.id,
                        remnawave_user_id=remnawave_user_id,
                        remnawave_uuid=rw_user.get("uuid"),
                        remnawave_short_uuid=rw_user.get("shortUuid"),
                        remnawave_username=rw_user.get("username"),
                        source="purchase",
                    )
                )

        order.status = "APPLIED"
        order.applied_remnawave_user_id = remnawave_user_id
        order.applied_at = datetime.now(UTC)
        order.error_message = None
        await session.commit()
    except Exception as exc:
        order.status = "APPLY_FAILED"
        order.error_message = str(exc)[:2000]
        await session.commit()
        raise
    await credit_after_fulfilment(session,order=order)
    return rw_user
