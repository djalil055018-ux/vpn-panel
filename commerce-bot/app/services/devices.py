from __future__ import annotations
from app.services.payment_safety import serialized_application,serialized_device_creation,request_order,remember_request,fingerprint

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid5

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.commerce import PaymentGateway
from app.models.customer_portal import CustomerDevicePurchase
from app.models.devices import DevicePurchase, DeviceSettings
from app.models.meta import AppMigration
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.models.web_portal import WebCustomer, WebVpnAccount
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.vpn_provider import web_vpn_operation


async def ensure_device_settings(session: AsyncSession) -> DeviceSettings:
    cfg = await session.get(DeviceSettings, 1)
    if cfg is None:
        cfg = DeviceSettings(
            id=1,
            extra_device_enabled=True,
            extra_device_price_rub=100,
            fallback_device_limit=0,
            max_device_limit=10,
            user_device_management_enabled=True,
            user_revoke_enabled=True,
        )
        session.add(cfg)

    # v1.0.1 shipped a local fallback=2 even when the operator had disabled
    # the global HWID fallback in Remnawave. Correct only the untouched stock
    # configuration once; the ledger prevents us from overwriting a later
    # deliberate admin choice of 2.
    marker_key = "v1.0.2-device-fallback-unlimited"
    marker = await session.get(AppMigration, marker_key)
    if marker is None:
        if (
            int(cfg.fallback_device_limit or 0) == 2
            and int(cfg.extra_device_price_rub or 0) == 100
            and int(cfg.max_device_limit or 0) == 10
            and bool(cfg.extra_device_enabled)
        ):
            cfg.fallback_device_limit = 0
        session.add(AppMigration(key=marker_key))

    await session.commit()
    await session.refresh(cfg)
    return cfg


@dataclass(frozen=True)
class DeviceLimitState:
    mode: str  # unlimited | fallback_unlimited | custom | fallback | unknown
    limit: int | None
    raw_value: Any = None

    @property
    def unlimited(self) -> bool:
        return self.mode in {"unlimited", "fallback_unlimited"}


def _limit_state_from_value(value: Any, fallback: int) -> DeviceLimitState:
    if value is None:
        try:
            inherited = int(fallback)
        except (TypeError, ValueError):
            return DeviceLimitState("unknown", None, fallback)
        # Remnawave allows the global HWID fallback itself to be unlimited.
        # In this case a user with hwidDeviceLimit=null must also be shown as
        # unlimited instead of receiving an invented local limit.
        if inherited <= 0:
            return DeviceLimitState("fallback_unlimited", None, None)
        return DeviceLimitState("fallback", inherited, None)
    try:
        numeric = int(value)
    except (TypeError, ValueError):
        return DeviceLimitState("unknown", None, value)
    if numeric <= 0:
        return DeviceLimitState("unlimited", None, numeric)
    return DeviceLimitState("custom", numeric, numeric)


def effective_device_limit(rw_user: dict[str, Any], fallback: int) -> int | None:
    """Backward compatible helper. 0 means per-user HWID limit is disabled."""
    return _limit_state_from_value(rw_user.get("hwidDeviceLimit"), fallback).limit


async def resolve_device_limit_state(
    remnawave: RemnawaveClient,
    user_id: int,
    rw_user: dict[str, Any],
    fallback: int,
) -> DeviceLimitState:
    """Resolve HWID state using both user and subscription responses.

    Remnawave documents 0 as an unlimited/disabled per-user limit and null as
    inheritance of the fallback. Some panel/API builds expose the effective
    value more reliably from /api/subscriptions/by-id/{userId}, therefore we
    consult that endpoint before falling back to the user object.
    """
    raw = rw_user.get("hwidDeviceLimit")
    if raw is not None:
        return _limit_state_from_value(raw, fallback)
    try:
        subscription = await remnawave.get_subscription(user_id)
    except Exception:
        subscription = None
    if isinstance(subscription, dict):
        candidates = [subscription]
        for key in ("user", "subscription"):
            nested = subscription.get(key)
            if isinstance(nested, dict):
                candidates.append(nested)
        for candidate in candidates:
            if "hwidDeviceLimit" in candidate and candidate.get("hwidDeviceLimit") is not None:
                return _limit_state_from_value(candidate.get("hwidDeviceLimit"), fallback)
    return _limit_state_from_value(None, fallback)


def device_display_name(device: dict[str, Any], index: int) -> str:
    model = device.get("deviceModel") or device.get("model")
    os_name = device.get("deviceOs") or device.get("platform") or device.get("os")
    version = device.get("deviceOsVersion") or device.get("osVersion") or device.get("version")
    if model:
        base = str(model)
    elif os_name:
        base = str(os_name)
    else:
        base = f"Устройство {index}"
    if os_name and str(os_name).lower() not in base.lower():
        base += f" · {os_name}"
    if version:
        base += f" {version}"
    return base[:55]


def device_hwid(device: dict[str, Any]) -> str | None:
    for key in ("hwid", "hardwareId", "deviceHwid", "id"):
        value = device.get(key)
        if isinstance(value, str) and value:
            return value
    return None


@serialized_device_creation
async def create_device_purchase(
    session: AsyncSession,
    *,
    telegram_user: TelegramUser,
    account: VpnAccount,
    remnawave: RemnawaveClient,
    request_key: str | None = None,
) -> DevicePurchase:
    scope=f"device-bot:{telegram_user.id}"
    terms=fingerprint([account.id])
    if request_key is not None:
        try:request_key=str(UUID(request_key))
        except (ValueError,TypeError):raise ValueError("Обновите страницу и повторите попытку.") from None
        alias=await request_order(session,scope,request_key,terms)
        if alias:
            return await session.scalar(select(DevicePurchase).where(DevicePurchase.public_id==alias,DevicePurchase.telegram_user_id==telegram_user.id))
    cfg = await ensure_device_settings(session)
    if not cfg.extra_device_enabled:
        raise ValueError("Докупка устройств сейчас отключена.")
    if cfg.extra_device_price_rub <= 0:
        raise ValueError("Цена дополнительного устройства не настроена.")

    gateway = await session.scalar(
        select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB")
    )
    wallet = (gateway.requisites or "").strip() if gateway else ""
    if not gateway or not gateway.is_active or not wallet.startswith("41001"):
        raise ValueError("Автоматическая оплата ЮMoney сейчас недоступна.")

    unpaid_application=await session.scalar(select(DevicePurchase).where(
        DevicePurchase.telegram_user_id==telegram_user.id,DevicePurchase.vpn_account_id==account.id,
        DevicePurchase.status.in_(["PAID","APPLY_FAILED"]),DevicePurchase.paid_at.is_not(None)
    ).order_by(DevicePurchase.id.desc()))
    if unpaid_application:
        if request_key:await remember_request(session,scope,request_key,terms,unpaid_application.public_id)
        return unpaid_application
    rw_user = await remnawave.get_user(account.remnawave_user_id)
    if not rw_user:
        raise RemnawaveError("Подписка Remnawave не найдена.")
    state = await resolve_device_limit_state(remnawave, account.remnawave_user_id, rw_user, cfg.fallback_device_limit)
    current_limit = state.limit
    if current_limit is None:
        raise ValueError("Для этой подписки уже отключено ограничение количества устройств.")
    if current_limit >= cfg.max_device_limit:
        raise ValueError(f"Достигнут максимальный лимит: {cfg.max_device_limit} устройств.")

    # Reuse an unfinished purchase for a short and predictable UX instead of
    # producing several payable URLs for the same +1 slot.
    existing = await session.scalar(
        select(DevicePurchase)
        .where(
            DevicePurchase.telegram_user_id == telegram_user.id,
            DevicePurchase.vpn_account_id == account.id,
            DevicePurchase.status == "WAITING_PAYMENT",
            DevicePurchase.old_limit == current_limit,
        )
        .order_by(DevicePurchase.id.desc())
    )
    if existing:
        if request_key:await remember_request(session,scope,request_key,terms,existing.public_id)
        return existing

    purchase = DevicePurchase(
        public_id=secrets.token_urlsafe(12),
        telegram_user_id=telegram_user.id,
        vpn_account_id=account.id,
        remnawave_user_id=account.remnawave_user_id,
        amount_rub=int(cfg.extra_device_price_rub),
        old_limit=current_limit,
        new_limit=current_limit + 1,
        status="WAITING_PAYMENT",
    )
    session.add(purchase)
    await session.commit()
    await session.refresh(purchase)
    if request_key:await remember_request(session,scope,request_key,terms,purchase.public_id)
    return purchase


@serialized_application(DevicePurchase,"purchase")
async def apply_device_purchase(
    session: AsyncSession,
    *,
    purchase: DevicePurchase,
    remnawave: RemnawaveClient,
) -> dict[str, Any]:
    if purchase.applied_at is not None or purchase.status == "APPLIED":
        if purchase.status != "APPLIED":purchase.status="APPLIED";await session.commit()
        current = await remnawave.get_user(purchase.remnawave_user_id)
        if current:
            return current

    if purchase.status not in {"PAID","APPLY_FAILED"} or not purchase.paid_at or not purchase.provider_operation_id:
        raise ValueError("Оплата устройства не подтверждена")
    current = await remnawave.get_user(purchase.remnawave_user_id)
    if not current:
        raise RemnawaveError("Remnawave user not found")

    cfg = await ensure_device_settings(session)
    state = await resolve_device_limit_state(
        remnawave, purchase.remnawave_user_id, current, cfg.fallback_device_limit
    )
    if state.unlimited:
        raise RemnawaveError(
            "HWID Device Limit was disabled after the purchase was created; automatic +1 slot is blocked for manual review."
        )
    effective = state.limit
    # Idempotency: if a prior HTTP/DB failure happened after the Remnawave PATCH,
    # do not increase the limit a second time.
    if effective is not None and effective >= purchase.new_limit:
        updated = current
    else:
        updated = await remnawave.update_user(
            purchase.remnawave_user_id,
            device_limit=purchase.new_limit,
        )
        if not updated:
            updated = await remnawave.get_user(purchase.remnawave_user_id)
    if not updated:
        raise RemnawaveError("Remnawave did not return the updated user")

    purchase.status = "APPLIED"
    purchase.applied_at = datetime.now(UTC)
    purchase.error_message = None
    await session.commit()
    return updated


@serialized_device_creation
async def create_native_device_purchase(
    session: AsyncSession,
    *,
    customer: WebCustomer,
    subscription_token: str,
    request_key: str,
    remnawave: RemnawaveClient,
) -> CustomerDevicePurchase:
    """Create a one-slot purchase after proving ownership of a native link."""
    try:
        request_id = str(UUID(request_key))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Обновите страницу и повторите попытку.") from None
    cfg = await ensure_device_settings(session)
    if not cfg.extra_device_enabled:
        raise ValueError("Покупка дополнительных устройств отключена.")
    if cfg.extra_device_price_rub <= 0:
        raise ValueError("Цена дополнительного устройства не настроена.")
    if cfg.max_device_limit <= 0:
        raise ValueError("Лимит устройств не настроен.")
    gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB"))
    wallet = (gateway.requisites or "").strip() if gateway else ""
    if not gateway or not gateway.is_active or not wallet.startswith("41001"):
        raise ValueError("Автоматическая оплата ЮMoney сейчас недоступна.")

    context = await remnawave.resolve_customer_subscription(subscription_token)
    if context.get("bot_id") is not None:
        raise ValueError("Для этой подписки используйте покупку в её списке.")
    client_id = str(UUID(str(context.get("client_id") or "")))
    scope=f"device-native:{customer.id}"
    terms=fingerprint([client_id])
    alias=await request_order(session,scope,request_id,terms)
    if alias:
        return await session.scalar(select(CustomerDevicePurchase).where(CustomerDevicePurchase.public_id==alias,CustomerDevicePurchase.web_customer_id==customer.id))
    request_hash = hashlib.sha256(
        f"native-device:v1:{customer.id}:{client_id}:{request_id}".encode()
    ).hexdigest()
    prior = await session.scalar(select(CustomerDevicePurchase).where(
        CustomerDevicePurchase.web_customer_id == customer.id,
        CustomerDevicePurchase.request_hash == request_hash,
    ))
    if prior:
        await remember_request(session,scope,request_id,terms,prior.public_id)
        return prior
    unresolved=await session.scalar(select(CustomerDevicePurchase).where(
        CustomerDevicePurchase.web_customer_id==customer.id,CustomerDevicePurchase.target_kind=="native",
        CustomerDevicePurchase.client_id==client_id,CustomerDevicePurchase.status.in_(["PAID","APPLY_FAILED"]),
        CustomerDevicePurchase.paid_at.is_not(None)
    ).order_by(CustomerDevicePurchase.id.desc()))
    if unresolved:
        await remember_request(session,scope,request_id,terms,unresolved.public_id)
        return unresolved
    check_operation = f"native-device-check:{customer.id}:{request_id}"
    live = await remnawave.customer_native_devices(subscription_token, "list", None, check_operation)
    try:
        old_limit = int(live.get("limit"))
    except (TypeError, ValueError, AttributeError):
        raise ValueError("Не удалось проверить лимит устройств этой подписки.") from None
    if old_limit <= 0:
        raise ValueError("Для этой подписки уже отключено ограничение устройств.")
    if old_limit >= cfg.max_device_limit:
        raise ValueError(f"Достигнут максимальный лимит: {cfg.max_device_limit} устройств.")

    existing = await session.scalar(
        select(CustomerDevicePurchase)
        .where(
            CustomerDevicePurchase.web_customer_id == customer.id,
            CustomerDevicePurchase.target_kind == "native",
            CustomerDevicePurchase.client_id == client_id,
            CustomerDevicePurchase.old_limit == old_limit,
            CustomerDevicePurchase.amount_rub == int(cfg.extra_device_price_rub),
            CustomerDevicePurchase.status == "WAITING_PAYMENT",
        )
        .order_by(CustomerDevicePurchase.id.desc())
    )
    if existing:
        await remember_request(session,scope,request_id,terms,existing.public_id)
        return existing

    purchase = CustomerDevicePurchase(
        public_id=secrets.token_urlsafe(12),
        web_customer_id=customer.id,
        request_hash=request_hash,
        target_kind="native",
        client_id=client_id,
        remnawave_user_id=None,
        amount_rub=int(cfg.extra_device_price_rub),
        old_limit=old_limit,
        new_limit=old_limit + 1,
        status="WAITING_PAYMENT",
    )
    session.add(purchase)
    await session.commit()
    await session.refresh(purchase)
    await remember_request(session,scope,request_id,terms,purchase.public_id)
    return purchase


@serialized_device_creation
async def create_web_account_device_purchase(
    session: AsyncSession,
    *,
    customer: WebCustomer,
    account_id: int,
    remnawave: RemnawaveClient,
    request_key: str,
) -> CustomerDevicePurchase:
    """Create a one-slot purchase for an account owned by the web customer."""
    try:
        request_id = str(UUID(request_key))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Обновите страницу и повторите попытку.") from None

    cfg = await ensure_device_settings(session)
    if not cfg.extra_device_enabled:
        raise ValueError("Покупка дополнительных устройств отключена.")
    if cfg.extra_device_price_rub <= 0:
        raise ValueError("Цена дополнительного устройства не настроена.")
    if cfg.max_device_limit <= 0:
        raise ValueError("Лимит устройств не настроен.")
    gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB"))
    wallet = (gateway.requisites or "").strip() if gateway else ""
    if not gateway or not gateway.is_active or not wallet.startswith("41001"):
        raise ValueError("Автоматическая оплата ЮMoney сейчас недоступна.")

    account = await session.scalar(select(WebVpnAccount).where(
        WebVpnAccount.id == account_id,
        WebVpnAccount.web_customer_id == customer.id,
    ))
    if account is None:
        raise ValueError("Подписка не найдена.")
    remnawave_user_id = int(account.remnawave_user_id)
    scope=f"device-web:{customer.id}"
    terms=fingerprint([account.id,remnawave_user_id])
    alias=await request_order(session,scope,request_id,terms)
    if alias:
        return await session.scalar(select(CustomerDevicePurchase).where(CustomerDevicePurchase.public_id==alias,CustomerDevicePurchase.web_customer_id==customer.id))
    request_hash = hashlib.sha256(
        f"web-device:v1:{customer.id}:{account.id}:{remnawave_user_id}:{request_id}".encode()
    ).hexdigest()
    prior = await session.scalar(select(CustomerDevicePurchase).where(
        CustomerDevicePurchase.web_customer_id == customer.id,
        CustomerDevicePurchase.request_hash == request_hash,
    ))
    if prior:
        await remember_request(session,scope,request_id,terms,prior.public_id)
        return prior

    unresolved=await session.scalar(select(CustomerDevicePurchase).where(
        CustomerDevicePurchase.web_customer_id==customer.id,CustomerDevicePurchase.target_kind=="web",
        CustomerDevicePurchase.remnawave_user_id==remnawave_user_id,CustomerDevicePurchase.status.in_(["PAID","APPLY_FAILED"]),
        CustomerDevicePurchase.paid_at.is_not(None)
    ).order_by(CustomerDevicePurchase.id.desc()))
    if unresolved:
        await remember_request(session,scope,request_id,terms,unresolved.public_id)
        return unresolved
    current = await remnawave.get_user(remnawave_user_id)
    if not current:
        raise RemnawaveError("Подписка не найдена.")
    state = await resolve_device_limit_state(
        remnawave, remnawave_user_id, current, cfg.fallback_device_limit
    )
    if state.unlimited or state.limit is None:
        raise ValueError("Для этой подписки уже отключено ограничение количества устройств.")
    if state.limit >= cfg.max_device_limit:
        raise ValueError(f"Достигнут максимальный лимит: {cfg.max_device_limit} устройств.")

    existing = await session.scalar(select(CustomerDevicePurchase).where(
        CustomerDevicePurchase.web_customer_id == customer.id,
        CustomerDevicePurchase.target_kind == "web",
        CustomerDevicePurchase.remnawave_user_id == remnawave_user_id,
        CustomerDevicePurchase.old_limit == state.limit,
        CustomerDevicePurchase.amount_rub == int(cfg.extra_device_price_rub),
        CustomerDevicePurchase.status == "WAITING_PAYMENT",
    ).order_by(CustomerDevicePurchase.id.desc()))
    if existing:
        await remember_request(session,scope,request_id,terms,existing.public_id)
        return existing

    purchase = CustomerDevicePurchase(
        public_id=secrets.token_urlsafe(12),
        web_customer_id=customer.id,
        request_hash=request_hash,
        target_kind="web",
        client_id=None,
        remnawave_user_id=remnawave_user_id,
        amount_rub=int(cfg.extra_device_price_rub),
        old_limit=state.limit,
        new_limit=state.limit + 1,
        status="WAITING_PAYMENT",
    )
    session.add(purchase)
    await session.commit()
    await session.refresh(purchase)
    await remember_request(session,scope,request_id,terms,purchase.public_id)
    return purchase


@serialized_application(CustomerDevicePurchase,"purchase")
async def apply_native_device_purchase(
    session: AsyncSession,
    *,
    purchase: CustomerDevicePurchase,
    remnawave: RemnawaveClient,
) -> dict[str, Any]:
    """Apply a paid device slot with a stable provider idempotency key."""
    if purchase.applied_at is not None or purchase.status == "APPLIED":
        if purchase.status != "APPLIED":purchase.status="APPLIED";await session.commit()
        if purchase.target_kind == "native":
            return {"limit": purchase.new_limit}
        current = await remnawave.get_user(int(purchase.remnawave_user_id or 0))
        return current or {"hwidDeviceLimit": purchase.new_limit}

    if purchase.status not in {"PAID","APPLY_FAILED"} or not purchase.paid_at or not purchase.provider_operation_id:
        raise ValueError("Оплата устройства не подтверждена")

    if purchase.target_kind == "native":
        result = await remnawave.increase_customer_native_device_limit(
            purchase.client_id,
            purchase.old_limit,
            purchase.new_limit,
            f"native-device:{purchase.public_id}",
        )
        if not isinstance(result, dict) or int(result.get("limit", 0)) != purchase.new_limit:
            raise RemnawaveError("Control Plane returned an unexpected device limit")
    elif purchase.target_kind == "web" and purchase.remnawave_user_id:
        cfg = await ensure_device_settings(session)
        current = await remnawave.get_user(purchase.remnawave_user_id)
        if not current:
            raise RemnawaveError("Subscription was not found after payment")
        state = await resolve_device_limit_state(
            remnawave, purchase.remnawave_user_id, current, cfg.fallback_device_limit
        )
        if state.unlimited or state.limit is None:
            raise RemnawaveError("Device limit changed to unlimited after payment; manual review is required")
        if state.limit < purchase.new_limit:
            if state.limit != purchase.old_limit:
                raise RemnawaveError("Device limit changed after checkout; manual review is required")
            operation_id = str(uuid5(NAMESPACE_URL, f"pauk:customer-device:{purchase.public_id}"))
            operation = web_vpn_operation(
                remnawave, f"customer-portal:{purchase.web_customer_id}", operation_id
            )
            result = await operation.update_user(
                purchase.remnawave_user_id, device_limit=purchase.new_limit
            )
            if not result:
                result = await remnawave.get_user(purchase.remnawave_user_id)
            if not result:
                raise RemnawaveError("VPN provider did not confirm the updated device limit")
        else:
            result = current
        confirmed = await remnawave.get_user(purchase.remnawave_user_id)
        confirmed_state = await resolve_device_limit_state(
            remnawave, purchase.remnawave_user_id, confirmed or {}, cfg.fallback_device_limit
        )
        if confirmed_state.limit is None or confirmed_state.limit < purchase.new_limit:
            raise RemnawaveError("VPN provider did not confirm the purchased device slot")
        result = confirmed or result
    else:
        raise RemnawaveError("Unknown additional-device purchase target")

    purchase.status = "APPLIED"
    purchase.applied_at = datetime.now(UTC)
    purchase.error_message = None
    await session.commit()
    return result
