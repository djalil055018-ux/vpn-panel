"""Customer actions share the bot's ownership records and authoritative orders."""
from __future__ import annotations
from app.services.payment_preflight import check_order_target, check_subscription_target, checked_payment_state, payment_block_message
from app.services.subscription_deletion import require_active_subscription

import base64
import binascii
import hashlib
from contextlib import asynccontextmanager
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select, text

from app.db.session import SessionFactory, engine
from app.models.commerce import ManualPaymentProof, Order, PaymentGateway, Plan
from app.models.customer_portal import CustomerPaymentReceipt, CustomerNativeOrder
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.commerce import create_order
from app.services.payment_safety import fingerprint,request_order,remember_request
from app.services.engagement import reserve_discount_for_order
from app.services.system_control import sales_block_reason
from app.services.web_auth import identity_for_customer, sync_web_telegram_accounts
from app.web.auth import authorized_customer


@asynccontextmanager
async def customer_session(authorization: str | None, *, write: bool = False):
    # Connection-scoped lock intentionally survives commits in shared bot
    # services. A second browser cannot create two orders with the same key or
    # submit duplicate receipts. Do not return this connection with a held lock.
    async with engine.connect() as connection:
        locked = False
        lock_id = None
        try:
            async with SessionFactory(bind=connection) as session:
                customer = await authorized_customer(session, authorization)
                identity = await identity_for_customer(session, customer.id)
                user = await session.get(TelegramUser, identity.telegram_user_id) if identity and identity.telegram_user_id else None
                if user is None:
                    raise HTTPException(403, "Подтвердите вход через Telegram, чтобы открыть подписки бота")
                # authorized_customer enforces web/admin suspension. The
                # Telegram delivery flag must not prevent website renewal.
                if write:
                    lock_id = int.from_bytes(hashlib.sha256(f"customer:{user.id}".encode()).digest()[:8], "big", signed=True)
                    locked = bool(await session.scalar(text("SELECT pg_try_advisory_lock(:key)"), {"key": lock_id}))
                    if not locked:
                        raise HTTPException(409, "Предыдущая операция ещё выполняется. Повторите через несколько секунд")
                yield session, customer, user
        finally:
            await connection.rollback()
            if locked:
                await connection.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": lock_id})
                await connection.commit()


async def owned_account(session, user: TelegramUser, account_id: int) -> VpnAccount:
    account = await session.scalar(select(VpnAccount).where(
        VpnAccount.id == account_id, VpnAccount.telegram_user_id == user.id,
    ))
    if account is None:
        raise HTTPException(404, "Подписка не найдена")
    await require_active_subscription(session, account.remnawave_user_id, lock=False)
    return account


async def owned_order(session, user: TelegramUser, public_id: str) -> Order:
    order = await session.scalar(select(Order).where(
        Order.public_id == public_id, Order.telegram_user_id == user.id,
    ))
    if order is None:
        raise HTTPException(404, "Заказ не найден")
    return order


async def require_sales(session):
    reason = await sales_block_reason(session)
    if reason:
        raise HTTPException(409, reason)


async def customer_order(session, *, user, plan_id, account_id, gateway_code, request_key, provider, native_target=None):
    try:
        request_key = str(UUID(request_key))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(400, "Обновите страницу перед созданием заказа") from None
    scope=f"telegram:{user.id}"
    from app.services.reseller_pricing import checkout_shop, prices_for_shop, order_terms
    shop=await checkout_shop(session,user.id,account_id,native_target)
    parameters=[plan_id,account_id,gateway_code,native_target["client_id"] if native_target else None]
    if shop: parameters.append({"shop":shop.id})
    terms=fingerprint(parameters)
    alias=await request_order(session,scope,request_key,terms)
    if alias:
        return await owned_order(session,user,alias)
    public_id = "site_" + hashlib.sha256(f"{user.id}:{request_key}".encode()).hexdigest()[:32]
    existing = await session.scalar(select(Order).where(Order.public_id == public_id))
    if existing:
        if (existing.telegram_user_id, existing.plan_id, existing.target_vpn_account_id, existing.payment_method) != (user.id, plan_id, account_id, gateway_code):
            raise HTTPException(409, "Этот запрос уже использован для другого заказа")
        prior_native = await session.get(CustomerNativeOrder, existing.id)
        if (prior_native.client_id if prior_native else None) != (native_target["client_id"] if native_target else None):
            raise HTTPException(409, "Этот запрос уже использован для другой подписки")
        merchant=await order_terms(session,order_id=existing.id)
        if (merchant.profile_id if merchant else None)!=(shop.id if shop else None):
            raise HTTPException(409,"Магазин заказа изменился. Обновите страницу")
        # The initial create may have committed before reserving the discount.
        if existing.status == "PENDING":
            await reserve_discount_for_order(session, order=existing)
        return existing
    await require_sales(session)
    if account_id is not None:
        account = await owned_account(session, user, account_id)
        await check_subscription_target(session, provider, remote_id=account.remnawave_user_id)
    elif native_target is not None:
        await check_subscription_target(session, provider, client_id=native_target["client_id"])
    plan = await session.get(Plan, plan_id)
    gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == gateway_code))
    if not plan or not plan.is_active:
        raise HTTPException(404, "Тариф недоступен")
    if not gateway or not gateway.is_active or gateway_code not in {"TELEGRAM_STARS", "YOOMONEY_RUB", "MANUAL_RUB"}:
        raise HTTPException(409, "Способ оплаты недоступен")
    if gateway_code != "TELEGRAM_STARS" and not (gateway.requisites or "").strip():
        raise HTTPException(409, "Способ оплаты ещё не настроен")
    offer=(await prices_for_shop(session,shop,[plan]))[0]
    price = offer.price_stars if gateway_code == "TELEGRAM_STARS" else offer.price_rub
    if price <= 0:
        raise HTTPException(409, "Тариф недоступен для выбранного способа оплаты")
    # Different page loads have different transport keys. Keep one unresolved
    # business purchase, and bind every transport key to that same order.
    candidates=(await session.scalars(select(Order).where(
        Order.telegram_user_id==user.id,Order.plan_id==plan_id,
        Order.target_vpn_account_id==account_id,Order.payment_method==gateway_code,
        Order.status.in_(["PENDING","PAYMENT_PENDING","WAITING_PAYMENT","PAYMENT_REVIEW","PAID","APPLY_FAILED"])
    ).order_by(Order.id.desc()))).all()
    for candidate in candidates:
        native=await session.get(CustomerNativeOrder,candidate.id)
        merchant=await order_terms(session,order_id=candidate.id)
        if ((native.client_id if native else None)==(native_target["client_id"] if native_target else None)
                and (merchant.profile_id if merchant else None)==(shop.id if shop else None)):
            await remember_request(session,scope,request_key,terms,candidate.public_id)
            return candidate
    return await create_order(session, user=user, plan=plan, target_vpn_account_id=account_id,
                              payment_method=gateway_code, public_id=public_id, native_target=native_target)


def decode_receipt(encoded: str) -> tuple[bytes, str]:
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise HTTPException(400, "Не удалось прочитать чек") from None
    if not 16 <= len(raw) <= 2 * 1024 * 1024:
        raise HTTPException(400, "Размер чека должен быть не больше 2 МБ")
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return raw, "image/png"
    if raw.startswith(b"\xff\xd8\xff"):
        return raw, "image/jpeg"
    if raw.startswith(b"%PDF-"):
        return raw, "application/pdf"
    raise HTTPException(400, "Прикрепите чек в формате PNG, JPEG или PDF")


async def submit_receipt(session, *, user, order, encoded):
    raw, media = decode_receipt(encoded)
    order=await session.scalar(select(Order).where(Order.id==order.id).with_for_update().execution_options(populate_existing=True))
    if order is None:raise HTTPException(404,"Заказ не найден")
    if order.payment_method != "MANUAL_RUB" or order.status not in {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT", "PAYMENT_REVIEW"}:
        raise HTTPException(409, "Этот заказ не ожидает ручного подтверждения")
    existing = await session.scalar(select(ManualPaymentProof).where(
        ManualPaymentProof.order_id == order.id, ManualPaymentProof.status == "PENDING",
    ))
    if existing:
        return existing
    proof = ManualPaymentProof(order_id=order.id, telegram_user_id=user.id,
                               telegram_file_id="website", file_type="WEB", status="PENDING")
    session.add(proof)
    await session.flush()
    session.add(CustomerPaymentReceipt(proof_id=proof.id, media_type=media,
                content_sha256=hashlib.sha256(raw).hexdigest(), content=raw))
    order.status = "PAYMENT_REVIEW"
    await session.commit()
    return proof


async def synchronize_customer(session, customer, user):
    await sync_web_telegram_accounts(session, customer=customer, telegram_user=user)


async def customer_trial(session, *, customer, user, provider, settings):
    from app.services.trials import resolve_trial_squad_uuids, find_existing_trial_user, ensure_trial_user_ready

    await require_sales(session)
    if not settings.trial_enabled:
        raise HTTPException(409, "Пробный период сейчас отключён")
    await synchronize_customer(session, customer, user)
    squads = await resolve_trial_squad_uuids(session, settings.trial_squad_uuids)
    remote_users = await provider.get_users_by_telegram_id(user.telegram_id)
    trial = await find_existing_trial_user(session, user, provider, remote_users)
    if trial is None:
        if user.trial_used or customer.trial_used or remote_users or await session.scalar(select(VpnAccount.id).where(VpnAccount.telegram_user_id == user.id).limit(1)):
            raise HTTPException(409, "Пробный период доступен один раз, до первой подписки")
        trial = await provider.create_trial_user(telegram_id=user.telegram_id, days=settings.trial_days,
                    traffic_gb=settings.trial_traffic_gb, device_limit=settings.trial_device_limit, squad_uuids=squads)
    trial = await ensure_trial_user_ready(provider, trial, squad_uuids=squads,
                 traffic_gb=settings.trial_traffic_gb, device_limit=settings.trial_device_limit)
    account = await session.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id == int(trial["id"])))
    if account and account.telegram_user_id != user.id:
        raise HTTPException(409, "Подписка уже принадлежит другому клиенту")
    if not account:
        account = VpnAccount(telegram_user_id=user.id, remnawave_user_id=int(trial["id"]),
                     remnawave_username=trial.get("username"), source="trial")
        session.add(account)
    user.trial_used = customer.trial_used = True
    await session.commit()
    await synchronize_customer(session, customer, user)
    return account
