"""Authenticated self service; uses the same commerce services as Telegram."""
from __future__ import annotations
from app.services.payment_preflight import check_order_target, checked_payment_state, require_payable_order
from app.models.subscription_deletion import SubscriptionDeletion
from app.services.subscription_deletion import delete_owned_subscription, visible_accounts, require_active_subscription
from app.services.payment_cancellation import can_cancel_payment,cancel_payment

from dataclasses import asdict
from collections import OrderedDict, deque
import hashlib
import time
from urllib.parse import urlsplit
from typing import Literal

from aiogram.types import LabeledPrice
from fastapi import APIRouter, Header, HTTPException
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from app.core.config import get_settings
from app.models.affiliate import AffiliateSettings, AffiliateWithdrawal, ResellerProfile
from app.models.commerce import Order, PaymentGateway, Plan
from app.models.customer_portal import CustomerDevicePurchase, CustomerNativeOrder
from app.models.web_checkout import WebCheckout
from app.models.devices import DevicePurchase
from app.models.vpn_account import VpnAccount
from app.models.web_portal import WebOrder
from app.services.affiliate import (affiliate_balance, create_or_update_reseller_profile,
                                    request_full_withdrawal)
from app.services.payment_safety import device_payment_state
from app.services.customer_portal import (customer_order, customer_session, customer_trial,
    owned_account, owned_order, require_sales, submit_receipt)
from app.services.devices import (apply_device_purchase, apply_native_device_purchase,
                                  create_device_purchase, create_native_device_purchase,
                                  ensure_device_settings)
from app.services.engagement import (activate_promo, claim_pending_referral_rewards,
                                     get_or_create_referral_code, referral_stats)
from app.services.remnawave import RemnawaveError
from app.services.vpn_provider import web_vpn_operation


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DeleteSubscription(Input):
    confirm_delete: Literal[True]


class CancelPayment(Input):
    confirm_cancel: Literal[True]
    kind: Literal["subscription","web","device"]


class Checkout(Input):
    plan_id: int = Field(gt=0)
    account_id: int | None = Field(default=None, gt=0)
    gateway: Literal["YOOMONEY_RUB", "TELEGRAM_STARS", "MANUAL_RUB"]
    request_key: str = Field(min_length=36, max_length=36)
    subscription_token: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{16,128}$")


class ExtraDeviceKey(Input):
    request_key: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")


class SubscriptionProof(Input):
    subscription_token: str = Field(pattern=r"^[A-Za-z0-9_-]{16,128}$")

class NativeDevices(SubscriptionProof):
    action: Literal["list", "remove", "remove-all", "rotate"]
    device_id: str | None = Field(default=None, pattern=r"^[0-9a-f-]{36}$")
    request_key: str = Field(pattern=r"^[0-9a-f-]{36}$")

class NativeExtraDevice(SubscriptionProof):
    request_key: str = Field(pattern=r"^[0-9a-f-]{36}$")


class Receipt(Input):
    content: str = Field(min_length=24, max_length=2796204)


class Promo(Input):
    code: str = Field(min_length=1, max_length=64)


class Withdrawal(Input):
    currency: Literal["RUB", "XTR"]


class Shop(Input):
    name: str = Field(min_length=2, max_length=64)


class CustomerRoute(APIRoute):
    windows: OrderedDict = OrderedDict()

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def wrapped(request):
            if not get_settings().web_portal_enabled:
                raise HTTPException(404, "Кабинет отключён")
            if request.url.path.startswith("/api/web/email/shops/"):
                # The public catalogue has no account session. Budget each visitor
                # independently using the authenticated customer portal bridge.
                from app.services.request_identity import rate_limit_identity
                visitor = rate_limit_identity(request, "catalogue", bridge_secret=get_settings().customer_portal_bridge_secret)
                key = hashlib.sha256(visitor.encode()).digest()
            else:
                key = hashlib.sha256(request.headers.get("authorization", "").encode()).digest()
            now = time.monotonic()
            window = self.windows.setdefault(key, deque())
            self.windows.move_to_end(key)
            while window and window[0] < now - 60:
                window.popleft()
            if len(window) >= 90:
                raise HTTPException(429, "Слишком много запросов. Подождите минуту")
            window.append(now)
            while len(self.windows) > 4096:
                self.windows.popitem(last=False)
            try:
                return await handler(request)
            except RemnawaveError:
                raise HTTPException(502, "Сервис подписок временно недоступен. Повторите позже") from None
            except ValueError:
                raise HTTPException(409, "Операция недоступна. Проверьте условия и повторите попытку") from None
        return wrapped


def order_json(order, plan=None, *, kind="subscription"):
    return {"id": order.public_id, "kind": kind, "plan": plan.name if plan else None,
            "account_id": getattr(order, "target_vpn_account_id", None),
            "amount": order.amount, "currency": order.currency, "status": order.status,
            "payment_method": getattr(order, "payment_method", "YOOMONEY_RUB"),
            "created_at": order.created_at, "paid_at": order.paid_at, "applied_at": order.applied_at}


async def described_order_json(session, order, plan=None, *, kind="subscription"):
    if isinstance(order,Order):
        from app.services.reseller_pricing import order_terms,frozen_plan
        merchant=await order_terms(session,order_id=order.id)
        if merchant:plan=frozen_plan(merchant)
    result = order_json(order, plan, kind=kind)
    result["can_cancel"]=await can_cancel_payment(session,order)
    if isinstance(order, Order):
        native = await session.get(CustomerNativeOrder, order.id)
        result["purpose"] = "renew" if native or order.target_vpn_account_id is not None else "new"
    elif isinstance(order, WebOrder):
        terms = await session.get(WebCheckout, order.id)
        if terms:
            result["purpose"] = "new" if terms.target_kind == "new" else "renew"
    return result


async def account_json(account, provider, session=None):
    try:
        remote = await provider.get_user(account.remnawave_user_id)
    except RemnawaveError:
        remote = None
    remote = remote or {}
    deletion = await session.get(SubscriptionDeletion, account.remnawave_user_id) if session else None
    from app.services.reseller_pricing import customer_plans, offer_json
    from app.models.web_portal import WebVpnAccount
    buyer_id=getattr(account,"telegram_user_id",None)
    if buyer_id is None and isinstance(account,WebVpnAccount):
        from app.services.web_auth import identity_for_customer
        identity=await identity_for_customer(session,account.web_customer_id)
        buyer_id=identity.telegram_user_id if identity else None
    offers=[];shop=None
    if session and buyer_id:
        owned=await session.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id==account.remnawave_user_id,VpnAccount.telegram_user_id==buyer_id))
        if owned:
            plans=list(await session.scalars(select(Plan).where(Plan.is_active.is_(True)).order_by(Plan.sort_order,Plan.id)))
            try:offers,shop=await customer_plans(session,buyer_id,plans,owned.id)
            except HTTPException:offers=[]
    return {"renewal_plans":[offer_json(p) for p in offers] if buyer_id else None,"shop_name":shop.store_name if shop else None,
            "id": account.id, "name": remote.get("username") or account.remnawave_username or "Подписка",
            "status": "DELETING" if deletion else remote.get("status", "UNKNOWN"),
            "can_delete": True, "delete_pending": bool(deletion), "expire_at": remote.get("expireAt"),
            "subscription_url": remote.get("subscriptionUrl"), "device_limit": remote.get("hwidDeviceLimit"),
            "traffic_limit_bytes": remote.get("trafficLimitBytes"),
            "used_traffic_bytes": (remote.get("userTraffic") or {}).get("usedTrafficBytes", remote.get("usedTrafficBytes")),
            "unavailable": not bool(remote), "can_renew": bool(remote.get("expireAt")) and not deletion,
            "can_add_device": bool(remote.get("hwidDeviceLimit")) and not deletion and bool(remote)}


def register_customer_routes(app, bot, provider):
    settings = get_settings()
    router = APIRouter(prefix="/api/web/customer", route_class=CustomerRoute)

    def payment_form(gateway, amount, label):
        wallet = (gateway.requisites or "").strip()
        if not wallet.isdigit() or not wallet.startswith("41001"):
            raise HTTPException(409, "Оплата ЮMoney временно недоступна")
        destination = urlsplit(settings.customer_portal_public_url or settings.web_portal_public_url)
        if destination.scheme != "https" or not destination.netloc or destination.username or destination.password:
            raise HTTPException(503, "Кабинет оплаты не настроен")
        return {"action": "https://yoomoney.ru/quickpay/confirm", "fields": {
            "receiver": wallet, "quickpay-form": "button", "paymentType": "AC",
            "sum": str(amount), "label": label,
            "successURL": f"{destination.scheme}://{destination.netloc}{destination.path or '/'}",
        }}

    async def subscription_context(session, user, token):
        resolver = getattr(provider, "resolve_customer_subscription", None)
        if resolver is None:
            raise HTTPException(409, "Персональная ссылка недоступна для этого кабинета")
        result = await resolver(token)
        if result.get("bot_id") is not None:
            account = await session.scalar(select(VpnAccount).where(
                VpnAccount.telegram_user_id == user.id, VpnAccount.remnawave_user_id == result["bot_id"]))
            if account is None:
                raise HTTPException(404, "Подписка не найдена в вашем аккаунте")
            return result, account.id
        return result, None

    @router.post("/context")
    async def context(payload: SubscriptionProof, authorization: str | None = Header(default=None)):
        async with customer_session(authorization) as (session, _, user):
            result, account_id = await subscription_context(session, user, payload.subscription_token)
            info = result["info"]
            return {"kind": "bot" if account_id else "native", "account_id": account_id,
                    "info": info, "can_renew": bool(info.get("expires_at") and info.get("status") in {"active", "expired"})}

    async def checkout_json(session, order):
        plan = await session.get(Plan, order.plan_id)
        from app.services.reseller_pricing import order_terms,frozen_plan
        merchant=await order_terms(session,order_id=order.id)
        if merchant:plan=frozen_plan(merchant)
        result = await described_order_json(session, order, plan)
        if order.status not in {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT"}:
            return result
        result = await checked_payment_state(session, order, provider, result)
        if result.get("payment_unavailable"):
            return result
        gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == order.payment_method))
        if not gateway or not gateway.is_active:
            result["payment_unavailable"] = True
            result["payment_unavailable_message"] = "Этот способ оплаты отключён. Выберите доступный способ оплаты или обратитесь в поддержку с номером заказа."
            return result
        if order.payment_method == "YOOMONEY_RUB":
            result["payment_url"] = f"{settings.public_base_url.rstrip('/')}/pay/yoomoney/{order.public_id}"
            result["payment_form"] = payment_form(gateway, order.amount, "vpn_" + order.public_id)
        elif order.payment_method == "MANUAL_RUB":
            result.update(instructions=gateway.instructions, requisites=gateway.requisites)
        elif order.payment_method == "TELEGRAM_STARS" and plan:
            result["payment_url"] = await bot.create_invoice_link(
                title=plan.name[:32], description=f"VPN на {plan.duration_days} дней", provider_token="",
                payload=f"order:{order.public_id}", currency="XTR",
                prices=[LabeledPrice(label=plan.name, amount=order.amount)],
            )
        return result

    @router.get("/overview")
    async def overview(authorization: str | None = Header(default=None)):
        async with customer_session(authorization) as (session, customer, user):
            accounts = (await session.scalars(select(VpnAccount).where(VpnAccount.telegram_user_id == user.id).order_by(VpnAccount.id))).all()
            plans = (await session.scalars(select(Plan).where(Plan.is_active.is_(True)).order_by(Plan.sort_order, Plan.id))).all()
            gateways = (await session.scalars(select(PaymentGateway).where(PaymentGateway.is_active.is_(True)).order_by(PaymentGateway.sort_order))).all()
            from app.services.reseller_pricing import customer_plans
            plans,shop=await customer_plans(session,user.id,plans)
            cfg = await ensure_device_settings(session)
            affiliate = await session.get(AffiliateSettings, 1)
            from app.services.system_control import sales_block_reason
            blocked = await sales_block_reason(session)
            return {"profile": {"name": user.first_name or user.username or "Клиент", "telegram": user.username,"shop_name":shop.store_name if shop else None},
                    "subscriptions": [await account_json(account, provider, session) for account in await visible_accounts(session, accounts)],
                    "plans": [{"id": p.id, "name": p.name, "description": p.description, "days": p.duration_days,
                               "rub": p.price_rub, "stars": p.price_stars, "devices": p.device_limit,
                               "traffic_gb": p.traffic_limit_gb} for p in plans],
                    "gateways": [{"code": g.code, "name": g.display_name} for g in gateways
                                 if g.code in {"YOOMONEY_RUB", "MANUAL_RUB", "TELEGRAM_STARS"}
                                 and (g.code == "TELEGRAM_STARS" or (g.requisites or "").strip())],
                    "features": {"sales": not bool(blocked), "sales_message": blocked,
                        "trial": settings.trial_enabled and not customer.trial_used and not user.trial_used and not accounts,
                        "trial_days": settings.trial_days, "devices": cfg.user_device_management_enabled,
                        "revoke": cfg.user_revoke_enabled, "extra_device": cfg.extra_device_enabled,
                        "extra_device_rub": cfg.extra_device_price_rub, "affiliate": bool(affiliate and affiliate.enabled)}}

    @router.post("/native/devices")
    async def native_devices(payload: NativeDevices, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=payload.action != "list") as (session, _, user):
            cfg = await ensure_device_settings(session)
            if (payload.action == "rotate" and not cfg.user_revoke_enabled) or (payload.action != "rotate" and not cfg.user_device_management_enabled):
                raise HTTPException(409, "Управление отключено")
            # The CP verifies the proof inside its locked transaction, including
            # replay of a rotation after the old link has become invalid.
            result = await provider.customer_native_devices(payload.subscription_token, payload.action, payload.device_id, f"web:{user.id}:{payload.request_key}")
            return {"devices": [{"hwid": d["id"], "deviceModel": d.get("model"), "platform": d.get("platform"), "osVersion": d.get("os_version")} for d in result["devices"]],
                    "limit": result["limit"], "subscription_token": result.get("subscription_token")}

    @router.post("/native/extra-device")
    async def native_extra_device(payload: NativeExtraDevice, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, customer, _):
            await require_sales(session)
            purchase = await create_native_device_purchase(
                session, customer=customer, subscription_token=payload.subscription_token,
                request_key=payload.request_key, remnawave=provider,
            )
            await check_order_target(session, purchase, provider)
            gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB"))
            return device_payment_state(purchase,{"id": purchase.public_id, "kind": "device", "plan": "Дополнительное устройство",
                    "amount": purchase.amount_rub, "currency": "RUB", "status": purchase.status,
                    "created_at": purchase.created_at, "payment_form": payment_form(
                        gateway, purchase.amount_rub, "customer_device_" + purchase.public_id,
                    )})

    @router.post("/orders")
    async def checkout(payload: Checkout, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            native_target = None
            account_id = payload.account_id
            if payload.subscription_token is not None:
                if account_id is not None:
                    raise HTTPException(400, "Выберите одну подписку для продления")
                result, account_id = await subscription_context(session, user, payload.subscription_token)
                if account_id is None:
                    info = result["info"]
                    if not info.get("expires_at") or info.get("status") not in {"active", "expired"}:
                        raise HTTPException(409, "Для этой подписки продление сейчас не требуется или недоступно")
                    native_target = result
            order = await customer_order(session, user=user, plan_id=payload.plan_id, account_id=account_id,
                                         gateway_code=payload.gateway, request_key=payload.request_key, provider=provider, native_target=native_target)
            return {"order": await checkout_json(session, order)}

    @router.get("/orders")
    async def history(authorization: str | None = Header(default=None)):
        async with customer_session(authorization) as (session, customer, user):
            orders = (await session.scalars(select(Order).where(Order.telegram_user_id == user.id).order_by(Order.id.desc()).limit(100))).all()
            web_orders = (await session.scalars(select(WebOrder).where(WebOrder.web_customer_id == customer.id).order_by(WebOrder.id.desc()).limit(100))).all()
            plans = {p.id:p for p in (await session.scalars(select(Plan))).all()}
            result = [await described_order_json(session, o, plans.get(o.plan_id)) for o in orders]
            result += [await described_order_json(session, o, plans.get(o.plan_id), kind="web") for o in web_orders]
            devices = (await session.scalars(select(DevicePurchase).where(DevicePurchase.telegram_user_id == user.id).order_by(DevicePurchase.id.desc()).limit(100))).all()
            result += [{"id": d.public_id, "kind": "device", "plan": "Дополнительное устройство", "amount": d.amount_rub,
                        "currency": "RUB", "status": d.status, "created_at": d.created_at, "paid_at": d.paid_at,
                        "applied_at": d.applied_at, "payment_method": "YOOMONEY_RUB","can_cancel":await can_cancel_payment(session,d)} for d in devices]
            native_devices = (await session.scalars(select(CustomerDevicePurchase).where(
                CustomerDevicePurchase.web_customer_id == customer.id,
            ).order_by(CustomerDevicePurchase.id.desc()).limit(100))).all()
            result += [{"id": d.public_id, "kind": "device", "plan": "Дополнительное устройство", "amount": d.amount_rub,
                        "currency": "RUB", "status": d.status, "created_at": d.created_at, "paid_at": d.paid_at,
                        "applied_at": d.applied_at, "payment_method": "YOOMONEY_RUB","can_cancel":await can_cancel_payment(session,d)} for d in native_devices]
            result.sort(key=lambda row: str(row["created_at"]), reverse=True)
            return {"orders": result[:100]}

    @router.post("/payments/{public_id}/check")
    async def check_payment(public_id: str, authorization: str | None = Header(default=None)):
        async with customer_session(authorization) as (session, customer, user):
            order = await session.scalar(select(Order).where(Order.public_id == public_id, Order.telegram_user_id == user.id))
            if order is None:
                order = await session.scalar(select(DevicePurchase).where(DevicePurchase.public_id == public_id, DevicePurchase.telegram_user_id == user.id))
            if order is None:
                order = await session.scalar(select(CustomerDevicePurchase).where(CustomerDevicePurchase.public_id == public_id, CustomerDevicePurchase.web_customer_id == customer.id))
            if order is None:
                raise HTTPException(404, "Заказ не найден")
            await require_payable_order(session, order, provider)
            return {"payable": True}

    @router.post("/payments/{public_id}/cancel")
    async def cancel_order(public_id: str,payload: CancelPayment,authorization: str | None=Header(default=None)):
        async with customer_session(authorization,write=True) as (session,customer,user):
            candidates=[]
            models=[Order] if payload.kind=="subscription" else [WebOrder] if payload.kind=="web" else [DevicePurchase,CustomerDevicePurchase]
            for model in models:
                owner=model.telegram_user_id==user.id if model in (Order,DevicePurchase) else model.web_customer_id==customer.id
                row=await session.scalar(select(model).where(model.public_id==public_id,owner))
                if row:candidates.append(row)
            if not candidates:raise HTTPException(404,"Заказ не найден")
            if len(candidates)!=1:raise HTTPException(409,"Уточните заказ в поддержке")
            order=candidates[0]
            await cancel_payment(order,telegram_user_id=user.id,web_customer_id=customer.id)
            await session.refresh(order)
            if payload.kind=="device":
                return {"order":device_payment_state(order,{"id":order.public_id,"amount":order.amount_rub,"currency":"RUB","created_at":order.created_at})}
            plan=await session.get(Plan,order.plan_id)
            return {"order":await described_order_json(session,order,plan,kind=payload.kind)}

    @router.post("/orders/{public_id}/checkout")
    async def resume_checkout(public_id: str, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            order = await owned_order(session, user, public_id)
            return {"order": await checkout_json(session, order)}

    @router.post("/orders/{public_id}/receipt")
    async def receipt(public_id: str, payload: Receipt, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            order = await owned_order(session, user, public_id)
            await submit_receipt(session, user=user, order=order, encoded=payload.content)
            return {"order": order_json(order), "message": "Чек отправлен на проверку. После подтверждения подписка активируется автоматически"}

    @router.post("/trial")
    async def trial(authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, customer, user):
            account = await customer_trial(session, customer=customer, user=user, provider=provider, settings=settings)
            return {"subscription": await account_json(account, provider)}

    @router.delete("/accounts/{account_id}")
    async def delete_subscription(account_id: int, payload: DeleteSubscription,
                                  authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, customer, user):
            account = await session.scalar(select(VpnAccount).where(
                VpnAccount.id == account_id, VpnAccount.telegram_user_id == user.id))
            if account is None:
                raise HTTPException(404, "Подписка не найдена")
            return await delete_owned_subscription(customer_id=customer.id,
                remote_id=account.remnawave_user_id, provider=provider)

    @router.get("/accounts/{account_id}/devices")
    async def devices(account_id: int, authorization: str | None = Header(default=None)):
        async with customer_session(authorization) as (session, _, user):
            account = await owned_account(session, user, account_id)
            if not (await ensure_device_settings(session)).user_device_management_enabled:
                raise HTTPException(409, "Управление устройствами отключено")
            return {"devices": await provider.get_hwid_devices(account.remnawave_user_id)}

    @router.delete("/accounts/{account_id}/devices/{hwid}")
    async def remove_device(account_id: int, hwid: str, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            account = await owned_account(session, user, account_id)
            if not (await ensure_device_settings(session)).user_device_management_enabled:
                raise HTTPException(409, "Управление устройствами отключено")
            if not 1 <= len(hwid) <= 255:
                raise HTTPException(400, "Устройство не найдено")
            return {"devices": await provider.delete_hwid_device(account.remnawave_user_id, hwid)}

    @router.delete("/accounts/{account_id}/devices")
    async def remove_all_devices(account_id: int, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            account = await owned_account(session, user, account_id)
            if not (await ensure_device_settings(session)).user_device_management_enabled:
                raise HTTPException(409, "Управление устройствами отключено")
            return {"devices": await provider.delete_all_hwid_devices(account.remnawave_user_id)}

    @router.post("/accounts/{account_id}/revoke")
    async def revoke(account_id: int, authorization: str | None = Header(default=None),
                     idempotency_key: str | None = Header(default=None, alias="Idempotency-Key", max_length=36)):
        async with customer_session(authorization, write=True) as (session, _, user):
            account = await owned_account(session, user, account_id)
            if not (await ensure_device_settings(session)).user_revoke_enabled:
                raise HTTPException(409, "Перевыпуск ссылки отключён")
            operation = web_vpn_operation(provider, f"customer-tg:{user.id}", idempotency_key)
            await operation.delete_all_hwid_devices(account.remnawave_user_id)
            await operation.revoke_subscription(account.remnawave_user_id)
            return {"subscription": await account_json(account, provider)}

    @router.post("/accounts/{account_id}/extra-device")
    async def extra_device(account_id: int, payload: ExtraDeviceKey | None = None, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            await require_sales(session)
            account = await owned_account(session, user, account_id)
            purchase = await create_device_purchase(session, telegram_user=user, account=account, remnawave=provider, request_key=payload.request_key if payload else None)
            await check_order_target(session, purchase, provider)
            gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB"))
            return device_payment_state(purchase,{"id": purchase.public_id, "amount": purchase.amount_rub, "currency": "RUB",
                    "payment_form": payment_form(gateway, purchase.amount_rub, "device_" + purchase.public_id),
                    "payment_url": f"{settings.public_base_url.rstrip('/')}/pay/yoomoney/device/{purchase.public_id}"})

    @router.post("/device-purchases/{public_id}/retry")
    async def retry_device_purchase(public_id: str, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, customer, user):
            purchase = await session.scalar(select(CustomerDevicePurchase).where(
                CustomerDevicePurchase.public_id == public_id,
                CustomerDevicePurchase.web_customer_id == customer.id,
            ))
            if purchase is not None:
                if purchase.status == "APPLIED":
                    return {"status": purchase.status}
                if purchase.status not in {"PAID", "APPLY_FAILED"} or not purchase.paid_at or not purchase.provider_operation_id:
                    raise HTTPException(409, "Сначала подтвердите оплату заказа")
                await apply_native_device_purchase(session, purchase=purchase, remnawave=provider)
                return {"status": purchase.status}

            bot_purchase = await session.scalar(select(DevicePurchase).where(
                DevicePurchase.public_id == public_id,
                DevicePurchase.telegram_user_id == user.id,
            ))
            if bot_purchase is None:
                raise HTTPException(404, "Заказ не найден")
            if bot_purchase.status == "APPLIED":
                return {"status": bot_purchase.status}
            if bot_purchase.status not in {"PAID", "APPLY_FAILED"} or not bot_purchase.paid_at or not bot_purchase.provider_operation_id:
                raise HTTPException(409, "Сначала подтвердите оплату заказа")
            await apply_device_purchase(session, purchase=bot_purchase, remnawave=provider)
            return {"status": bot_purchase.status}

    @router.post("/promo")
    async def promo(payload: Promo, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            await require_sales(session)
            _, _, message = await activate_promo(session, user=user, raw_code=payload.code, remnawave=provider)
            return {"message": message}

    async def require_affiliate(session):
        cfg = await session.get(AffiliateSettings, 1)
        if not cfg or not cfg.enabled:
            raise HTTPException(409, "Партнёрская программа отключена")
        return cfg

    @router.get("/referral")
    async def referral(authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            cfg = await require_affiliate(session)
            code = await get_or_create_referral_code(session, user)
            invited, rewarded, pending = await referral_stats(session, user)
            me = await bot.get_me()
            shop = await session.scalar(select(ResellerProfile).where(ResellerProfile.owner_user_id == user.id))
            withdrawals = (await session.scalars(select(AffiliateWithdrawal).where(AffiliateWithdrawal.referrer_user_id == user.id).order_by(AffiliateWithdrawal.id.desc()).limit(30))).all()
            return {"link": "" if shop and shop.status == "ARCHIVED" else f"https://t.me/{me.username}?start=ref_{code.code}", "invited": invited,
                    "rewarded": rewarded, "pending_days": pending, "fee_bps": cfg.platform_fee_bps,
                    "share_bps": cfg.partner_share_bps, "hold_days": cfg.hold_days,
                    "balances": [asdict(await affiliate_balance(session, referrer_user_id=user.id, currency=c)) for c in ("RUB", "XTR")],
                    "shop": {"name": shop.store_name, "status": shop.status} if shop else None,
                    "withdrawals": [{"id": w.id, "amount_minor": w.amount_minor, "scale": w.minor_scale, "currency": w.currency, "status": w.status, "at": w.requested_at} for w in withdrawals]}

    @router.post("/referral/claim")
    async def claim(authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            await require_affiliate(session)
            issued = await claim_pending_referral_rewards(session, referrer=user, remnawave=provider)
            return {"message": f"Начислено бонусов: {issued}"}

    @router.post("/referral/withdraw")
    async def withdraw(payload: Withdrawal, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            await require_affiliate(session)
            row = await request_full_withdrawal(session, referrer_user_id=user.id, currency=payload.currency)
            return {"id": row.id, "status": row.status, "message": "Заявка на выплату отправлена на проверку"}

    @router.post("/referral/shop")
    async def shop(payload: Shop, authorization: str | None = Header(default=None)):
        async with customer_session(authorization, write=True) as (session, _, user):
            await require_affiliate(session)
            try:
                row = await create_or_update_reseller_profile(session, owner=user, store_name=payload.name)
            except ValueError as exc:
                raise HTTPException(409, str(exc)) from exc
            return {"name": row.store_name, "status": row.status}

    app.include_router(router)
