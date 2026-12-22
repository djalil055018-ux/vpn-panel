"""Email customers buy from the website; Telegram remains optional."""
from app.services.payment_preflight import check_order_target, check_subscription_target, checked_payment_state, require_payable_order
from app.models.subscription_deletion import SubscriptionDeletion
from app.services.subscription_deletion import delete_owned_subscription, visible_accounts, require_active_subscription
from app.services.payment_cancellation import can_cancel_payment,cancel_payment
import hashlib
import json
from uuid import UUID
from typing import Annotated
from urllib.parse import urlsplit
from fastapi import APIRouter, Header, HTTPException, Response
from app.db.session import SessionFactory
from app.services.web_storefront import (check_price, plan_json, scoped_orders, shop_plans, storefront, subscriptions_by_shop)
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from app.core.config import get_settings
from app.models.commerce import Plan, PaymentGateway
from app.models.customer_portal import CustomerDevicePurchase
from app.models.web_portal import WebOrder, WebVpnAccount
from app.models.web_checkout import WebCheckout
from app.services.payment_safety import device_payment_state
from app.services.customer_portal import require_sales
from app.services.web_checkout import email_session, apply_checkout
from app.services.payment_safety import request_order,remember_request
from app.services.system_control import sales_block_reason
from app.services.devices import (apply_native_device_purchase, create_native_device_purchase,
                                  create_web_account_device_purchase, ensure_device_settings)
from app.web.customer import CustomerRoute, Checkout, SubscriptionProof, NativeDevices, NativeExtraDevice, DeleteSubscription, CancelPayment, account_json, described_order_json


ShopHeader = Annotated[str | None, Header(alias="X-Pauk-Shop", pattern=r"^[A-Za-z0-9_-]{1,40}$")]


class EmailCheckout(Checkout):
    quoted_rub: int | None = Field(default=None, gt=0, strict=True)


class ExtraDeviceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_key: str = Field(pattern=r"^[0-9a-fA-F-]{36}$")


def register_email_customer_routes(app, provider):
    router = APIRouter(prefix="/api/web/email", route_class=CustomerRoute)
    settings = get_settings()

    async def gateway_for(session):
        gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB"))
        if not gateway or not gateway.is_active or not (gateway.requisites or "").strip().isdigit() or not gateway.requisites.strip().startswith("41001") or not settings.yoomoney_notification_secret:
            raise HTTPException(409, "Оплата временно недоступна")
        return gateway

    async def checkout_json(session, order, store=None):
        terms = await session.get(WebCheckout, order.id)
        plan = await session.get(Plan, order.plan_id)
        result = await described_order_json(session, order, plan, kind="web")
        if terms:
            result["plan"] = terms.plan_name
            result["target_name"] = terms.target_name
        result["account_id"] = order.target_web_vpn_account_id
        if order.status != "PENDING":
            return result
        result = await checked_payment_state(session, order, provider, result)
        if result.get("payment_unavailable"):
            return result
        try:
            gateway = await gateway_for(session)
        except HTTPException:
            return {**result, "payment_unavailable": True, "payment_unavailable_message": "Этот способ оплаты временно недоступен. Попробуйте позже или обратитесь в поддержку."}
        if store is not None:
            from app.services.store_channels import shop_url
            success = shop_url(store.slug) + "?tab=payments"
        else:
            destination = urlsplit(settings.customer_portal_public_url or settings.web_portal_public_url)
            if destination.scheme != "https" or not destination.netloc or destination.username or destination.password:
                raise HTTPException(503, "Кабинет оплаты не настроен")
            success = f"{destination.scheme}://{destination.netloc}{destination.path or '/'}"
        result["payment_form"] = {"action": "https://yoomoney.ru/quickpay/confirm", "fields": {
            "receiver": gateway.requisites.strip(), "quickpay-form": "button", "paymentType": "AC",
            "sum": str(order.amount), "label": "web_" + order.public_id,
            "successURL": success}}
        return result

    async def owned(session, customer, account_id):
        account = await session.get(WebVpnAccount, account_id)
        if not account or account.web_customer_id != customer.id:
            raise HTTPException(404, "Подписка не найдена")
        await require_active_subscription(session, account.remnawave_user_id, lock=False)
        return account

    @router.get("/shops/{slug}")
    async def shop_catalog(slug: str, response: Response):
        from app.services.seller_auth import SLUG
        from app.services.store_channels import public_store
        response.headers["Cache-Control"] = "no-store"
        if not SLUG.fullmatch(slug):
            raise HTTPException(404, "Магазин не найден")
        async with SessionFactory() as session:
            shop, branding = await public_store(session, slug)
            visible = {k: branding.get(k) for k in ("slug", "name", "description", "accent", "bot_username")}
            return {"shop": visible, "plans": [plan_json(p) for p in await shop_plans(session, shop)]}

    @router.get("/overview")
    async def overview(authorization: str | None = Header(default=None), shop_slug: ShopHeader = None):
        async with email_session(authorization) as (session, customer):
            from app.services.web_auth import identity_for_customer
            from app.services.reseller_pricing import customer_plans
            from app.models.affiliate import ResellerProfile
            from app.services.seller_lifecycle import is_active_seller, ARCHIVED
            store = await storefront(session, shop_slug)
            accounts = list(await session.scalars(select(WebVpnAccount).where(
                WebVpnAccount.web_customer_id == customer.id).order_by(WebVpnAccount.id)))
            owners = await subscriptions_by_shop(session, [a.remnawave_user_id for a in accounts])
            shop = store
            if store:
                accounts = [a for a in accounts if owners.get(a.remnawave_user_id) == store.id]
                plans = await shop_plans(session, store)
            else:
                plans = list(await session.scalars(select(Plan).where(Plan.is_active.is_(True)).order_by(Plan.sort_order, Plan.id)))
                identity = await identity_for_customer(session, customer.id)
                if identity and identity.telegram_user_id:
                    plans, shop = await customer_plans(session, identity.telegram_user_id, plans)
            subscriptions = []
            by_store = {store.id: [plan_json(p) for p in plans]} if store else {}
            for account in await visible_accounts(session, accounts):
                row = await account_json(account, provider, session)
                profile_id = owners.get(account.remnawave_user_id)
                if profile_id is not None:
                    seller = store or await session.get(ResellerProfile, profile_id)
                    if is_active_seller(seller):
                        if profile_id not in by_store:
                            by_store[profile_id] = [plan_json(p) for p in await shop_plans(session, seller)]
                        row.update(shop_name=seller.store_name, renewal_plans=by_store[profile_id])
                    elif seller and seller.status == ARCHIVED:
                        row.update(shop_name=None, renewal_plans=[plan_json(p) for p in await shop_plans(session, None)])
                    else:
                        row.update(can_renew=False, renewal_plans=[])
                subscriptions.append(row)
            gateways = []
            try:
                gateway = await gateway_for(session)
                gateways = [{"code": gateway.code, "name": gateway.display_name}]
            except HTTPException:
                pass
            blocked = await sales_block_reason(session)
            cfg = await ensure_device_settings(session)
            return {"profile": {"name": customer.display_name or "Клиент", "mode": "email", "shop_name": shop.store_name if shop else None},
                "subscriptions": subscriptions,
                "plans": [plan_json(p) for p in plans if p.price_rub > 0],
                "gateways": gateways, "features": {"sales": not bool(blocked) and bool(gateways), "sales_message": blocked,
                    "trial": False, "trial_days": 0, "devices": cfg.user_device_management_enabled,
                    "revoke": cfg.user_revoke_enabled, "extra_device": not store and cfg.extra_device_enabled,
                    "extra_device_rub": cfg.extra_device_price_rub, "affiliate": False}}

    @router.post("/context")
    async def context(payload: SubscriptionProof, authorization: str | None = Header(default=None)):
        async with email_session(authorization):
            result = await provider.resolve_customer_subscription(payload.subscription_token)
            info = result["info"]
            # Possession proves this subscription only, never the bot customer's identity.
            return {"kind": "native", "info": info, "can_renew": bool(info.get("expires_at") and info.get("status") in {"active", "expired"})}

    @router.post("/orders")
    async def create_order(payload: EmailCheckout, authorization: str | None = Header(default=None), shop_slug: ShopHeader = None):
        if payload.gateway != "YOOMONEY_RUB" or (payload.subscription_token and payload.account_id):
            raise HTTPException(422, "Выберите способ оплаты и одну подписку")
        try:
            request_key = str(UUID(payload.request_key))
        except ValueError:
            raise HTTPException(422, "Обновите страницу") from None
        fields = payload.model_dump(exclude={"request_key", "quoted_rub"})
        if shop_slug is not None:
            fields["quoted_rub"] = payload.quoted_rub
        fingerprint = hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
        async with email_session(authorization, write=True) as (session, customer):
            from app.services.reseller_pricing import email_checkout_shop, prices_for_shop, capture_terms
            store = await storefront(session, shop_slug, for_order=True)
            shop,buyer=await email_checkout_shop(session,customer,payload,provider,store=store)
            if shop:
                fingerprint=hashlib.sha256((fingerprint+":shop:"+str(shop.id)).encode()).hexdigest()
            scope=f"email:{customer.id}"
            alias=await request_order(session,scope,request_key,fingerprint)
            if alias:
                order=await session.scalar(select(WebOrder).where(WebOrder.public_id==alias,WebOrder.web_customer_id==customer.id))
                if not order:raise HTTPException(404,"Заказ не найден")
                return {"order":await checkout_json(session,order,store)}
            public_id = "mail_" + hashlib.sha256(f"{customer.public_id}:{request_key}".encode()).hexdigest()[:32]
            order = await session.scalar(select(WebOrder).where(WebOrder.public_id == public_id))
            if order:
                terms = await session.get(WebCheckout, order.id)
                if order.web_customer_id != customer.id or not terms or terms.request_hash != fingerprint:
                    raise HTTPException(409, "Параметры заказа изменились")
                return {"order": await checkout_json(session, order, store)}
            await require_sales(session)
            await gateway_for(session)
            plan = await session.get(Plan, payload.plan_id)
            if plan: plan=(await prices_for_shop(session,shop,[plan]))[0]
            if not plan or not plan.is_active or plan.price_rub <= 0 or not 1 <= plan.duration_days <= 3650:
                raise HTTPException(409, "Тариф недоступен")
            if store:
                check_price(plan, payload.quoted_rub)
            kind, client_id, bot_id, name = "new", None, None, None
            if payload.subscription_token:
                result = await provider.resolve_customer_subscription(payload.subscription_token)
                info = result["info"]
                if not info.get("expires_at") or info.get("status") not in {"active", "expired"}:
                    raise HTTPException(409, "Эта подписка сейчас не требует продления")
                client_id, bot_id, name = result["client_id"], result.get("bot_id"), info["name"]
                if bot_id is not None:
                    await require_active_subscription(session, bot_id)
                kind = "personal" if bot_id is not None else "native"
            elif payload.account_id:
                account = await owned(session, customer, payload.account_id)
                await require_active_subscription(session, account.remnawave_user_id)
                remote = await provider.get_user(account.remnawave_user_id)
                if not remote or remote.get("status") not in {"ACTIVE", "EXPIRED"} or not remote.get("expireAt"):
                    raise HTTPException(409, "Подписка недоступна для продления")
                kind, bot_id, name = "owned", account.remnawave_user_id, remote.get("username")
            elif not plan.squad_uuids:
                raise HTTPException(409, "Тариф пока не настроен")
            if kind == "native":
                await check_subscription_target(session, provider, client_id=client_id)
            candidate=await session.scalar(select(WebOrder).join(WebCheckout,WebCheckout.order_id==WebOrder.id).where(
                WebOrder.web_customer_id==customer.id,WebCheckout.request_hash==fingerprint,
                WebOrder.status.in_(["PENDING","PAID","APPLY_FAILED"])
            ).order_by(WebOrder.id.desc()))
            if candidate:
                await remember_request(session,scope,request_key,fingerprint,candidate.public_id)
                return {"order":await checkout_json(session,candidate,store)}
            order = WebOrder(public_id=public_id, web_customer_id=customer.id, plan_id=plan.id,
                target_web_vpn_account_id=payload.account_id, amount=plan.price_rub, currency="RUB", status="PENDING")
            session.add(order)
            await session.flush()
            session.add(WebCheckout(order_id=order.id, request_hash=fingerprint, plan_name=plan.name,
                duration_days=plan.duration_days, traffic_gb=plan.traffic_limit_gb, device_limit=plan.device_limit,
                squads=plan.squad_uuids or [], target_kind=kind, target_client_id=client_id, target_bot_id=bot_id, target_name=name))
            await capture_terms(session,profile=shop,plan=plan,buyer_user_id=buyer.id if buyer else None,web_order_id=order.id)
            await session.commit()
            return {"order": await checkout_json(session, order, store)}

    @router.get("/orders")
    async def orders(authorization: str | None = Header(default=None), shop_slug: ShopHeader = None):
        async with email_session(authorization) as (session, customer):
            store = await storefront(session, shop_slug)
            query = scoped_orders(select(WebOrder).where(WebOrder.web_customer_id == customer.id), store)
            rows = list(await session.scalars(query.order_by(WebOrder.id.desc()).limit(100)))
            result = [await checkout_json(session, order, store) for order in rows]
            if store:
                return {"orders": result}
            devices = (await session.scalars(select(CustomerDevicePurchase).where(
                CustomerDevicePurchase.web_customer_id == customer.id,
            ).order_by(CustomerDevicePurchase.id.desc()).limit(100))).all()
            result += [{"id": d.public_id, "kind": "device", "plan": "Дополнительное устройство",
                        "amount": d.amount_rub, "currency": "RUB", "status": d.status,
                        "created_at": d.created_at, "paid_at": d.paid_at, "applied_at": d.applied_at,
                        "payment_method": "YOOMONEY_RUB","can_cancel":await can_cancel_payment(session,d)} for d in devices]
            result.sort(key=lambda row: str(row.get("created_at") or ""), reverse=True)
            return {"orders": result[:100]}

    @router.post("/orders/{public_id}/checkout")
    async def checkout(public_id: str, authorization: str | None = Header(default=None), shop_slug: ShopHeader = None):
        async with email_session(authorization) as (session, customer):
            store = await storefront(session, shop_slug)
            order = await session.scalar(scoped_orders(select(WebOrder).where(
                WebOrder.public_id == public_id, WebOrder.web_customer_id == customer.id), store))
            if not order:
                raise HTTPException(404, "Заказ не найден")
            if order.status in {"PAID", "APPLY_FAILED"} and await session.get(WebCheckout, order.id):
                await apply_checkout(order.id, provider)
                await session.refresh(order)
            return {"order": await checkout_json(session, order, store)}

    @router.post("/payments/{public_id}/check")
    async def check_payment(public_id: str, authorization: str | None = Header(default=None), shop_slug: ShopHeader = None):
        async with email_session(authorization) as (session, customer):
            store = await storefront(session, shop_slug)
            order = await session.scalar(scoped_orders(select(WebOrder).where(
                WebOrder.public_id == public_id, WebOrder.web_customer_id == customer.id), store))
            if order is None and not store:
                order = await session.scalar(select(CustomerDevicePurchase).where(CustomerDevicePurchase.public_id == public_id, CustomerDevicePurchase.web_customer_id == customer.id))
            if order is None:
                raise HTTPException(404, "Заказ не найден")
            await require_payable_order(session, order, provider)
            return {"payable": True}

    @router.post("/payments/{public_id}/cancel")
    async def cancel_order(public_id: str,payload: CancelPayment,authorization: str | None=Header(default=None),shop_slug: ShopHeader=None):
        async with email_session(authorization,write=True) as (session,customer):
            if payload.kind not in {"web","device"}:raise HTTPException(404,"Заказ не найден")
            store = await storefront(session, shop_slug)
            if store and payload.kind != "web":
                raise HTTPException(404, "Заказ не найден")
            model=WebOrder if payload.kind=="web" else CustomerDevicePurchase
            order=await session.scalar(scoped_orders(select(model).where(model.public_id==public_id,model.web_customer_id==customer.id),store))
            if order is None:raise HTTPException(404,"Заказ не найден")
            await cancel_payment(order,web_customer_id=customer.id)
            await session.refresh(order)
            if payload.kind=="device":
                return {"order":device_payment_state(order,{"id":order.public_id,"amount":order.amount_rub,"currency":"RUB","created_at":order.created_at})}
            return {"order":await checkout_json(session,order,store)}

    @router.post("/native/devices")
    async def native_devices(payload: NativeDevices, authorization: str | None = Header(default=None)):
        async with email_session(authorization, write=True) as (session, customer):
            cfg = await ensure_device_settings(session)
            if not (cfg.user_revoke_enabled if payload.action == "rotate" else cfg.user_device_management_enabled):
                raise HTTPException(403, "Управление устройствами отключено")
            return await provider.customer_native_devices(payload.subscription_token, payload.action, payload.device_id,
                f"email:{customer.id}:{payload.request_key}")

    @router.post("/native/extra-device")
    async def native_extra_device(payload: NativeExtraDevice, authorization: str | None = Header(default=None)):
        async with email_session(authorization, write=True) as (session, customer):
            await require_sales(session)
            purchase = await create_native_device_purchase(
                session, customer=customer, subscription_token=payload.subscription_token,
                request_key=payload.request_key, remnawave=provider,
            )
            await check_order_target(session, purchase, provider)
            gateway = await gateway_for(session)
            destination = urlsplit(settings.customer_portal_public_url or settings.web_portal_public_url)
            if destination.scheme != "https" or not destination.netloc or destination.username or destination.password:
                raise HTTPException(503, "Кабинет оплаты не настроен")
            return device_payment_state(purchase,{"id": purchase.public_id, "kind": "device", "plan": "Дополнительное устройство",
                "amount": purchase.amount_rub, "currency": "RUB", "status": purchase.status,
                "created_at": purchase.created_at, "payment_form": {"action": "https://yoomoney.ru/quickpay/confirm", "fields": {
                    "receiver": gateway.requisites.strip(), "quickpay-form": "button", "paymentType": "AC",
                    "sum": str(purchase.amount_rub), "label": "customer_device_" + purchase.public_id,
                    "successURL": f"{destination.scheme}://{destination.netloc}{destination.path or '/'}"}}})

    @router.delete("/accounts/{account_id}")
    async def delete_subscription(account_id: int, payload: DeleteSubscription,
                                  authorization: str | None = Header(default=None)):
        async with email_session(authorization, write=True) as (session, customer):
            account = await session.scalar(select(WebVpnAccount).where(
                WebVpnAccount.id == account_id, WebVpnAccount.web_customer_id == customer.id))
            if account is None:
                raise HTTPException(404, "Подписка не найдена")
            return await delete_owned_subscription(customer_id=customer.id,
                remote_id=account.remnawave_user_id, provider=provider)

    @router.post("/accounts/{account_id}/extra-device")
    async def extra_device(account_id: int, payload: ExtraDeviceRequest,
                           authorization: str | None = Header(default=None)):
        async with email_session(authorization, write=True) as (session, customer):
            await require_sales(session)
            await owned(session, customer, account_id)
            purchase = await create_web_account_device_purchase(
                session, customer=customer, account_id=account_id,
                request_key=payload.request_key, remnawave=provider,
            )
            await check_order_target(session, purchase, provider)
            gateway = await gateway_for(session)
            destination = urlsplit(settings.customer_portal_public_url or settings.web_portal_public_url)
            if destination.scheme != "https" or not destination.netloc or destination.username or destination.password:
                raise HTTPException(503, "Кабинет оплаты не настроен")
            return device_payment_state(purchase,{"id": purchase.public_id, "kind": "device", "plan": "Дополнительное устройство",
                "amount": purchase.amount_rub, "currency": "RUB", "status": purchase.status,
                "created_at": purchase.created_at, "payment_form": {"action": "https://yoomoney.ru/quickpay/confirm", "fields": {
                    "receiver": gateway.requisites.strip(), "quickpay-form": "button", "paymentType": "AC",
                    "sum": str(purchase.amount_rub), "label": "customer_device_" + purchase.public_id,
                    "successURL": f"{destination.scheme}://{destination.netloc}{destination.path or '/'}"}}})

    @router.post("/device-purchases/{public_id}/retry")
    async def retry_device_purchase(public_id: str, authorization: str | None = Header(default=None)):
        async with email_session(authorization, write=True) as (session, customer):
            purchase = await session.scalar(select(CustomerDevicePurchase).where(
                CustomerDevicePurchase.public_id == public_id,
                CustomerDevicePurchase.web_customer_id == customer.id,
            ))
            if purchase is None:
                raise HTTPException(404, "Заказ не найден")
            if purchase.status == "APPLIED":
                return {"status": purchase.status}
            if purchase.status not in {"PAID", "APPLY_FAILED"} or not purchase.paid_at or not purchase.provider_operation_id:
                raise HTTPException(409, "Сначала подтвердите оплату заказа")
            await apply_native_device_purchase(session, purchase=purchase, remnawave=provider)
            return {"status": purchase.status}

    app.include_router(router)
