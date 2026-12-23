"""Cross-worker payment application locks and durable browser request aliases."""
from app.services.subscription_deletion import require_active_subscription
import hashlib,json
from functools import wraps
from fastapi import HTTPException
from app.models.checkout_request import CheckoutRequest
from app.services.payment_locks import locked_session
from app.services.payment_cancellation import unpaid_cancel_candidate

def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",", ":")).encode()).hexdigest()

def device_payment_state(purchase,data):
    data.update(kind="device",plan="Дополнительное устройство",status=purchase.status,can_cancel=unpaid_cancel_candidate(purchase))
    if purchase.status not in {"PENDING","PAYMENT_PENDING","WAITING_PAYMENT"}:
        for key in ("payment_form","payment_url","requisites"):data.pop(key,None)
    return data

async def request_order(session,scope,key,terms):
    identity=hashlib.sha256(f"{scope}:{key}".encode()).hexdigest()
    row=await session.get(CheckoutRequest,identity)
    if row and row.fingerprint!=terms:
        raise HTTPException(409,"Этот запрос уже использован для другого заказа")
    return row.public_order_id if row else None

async def remember_request(session,scope,key,terms,public_id):
    identity=hashlib.sha256(f"{scope}:{key}".encode()).hexdigest()
    row=await session.get(CheckoutRequest,identity)
    if not row:
        session.add(CheckoutRequest(id=identity,fingerprint=terms,public_order_id=public_id))
        await session.commit()

def serialized_application(model,argument):
    """Reload under a connection lock that survives service commits."""
    def decorate(function):
        @wraps(function)
        async def wrapped(session,**kwargs):
            original=kwargs[argument]
            if argument=="purchase":
                target=("native:"+original.client_id) if getattr(original,"target_kind",None)=="native" else "bot:"+str(original.remnawave_user_id)
                key="payment-target:device:"+target
            else:key=f"payment-apply:{model.__tablename__}:{original.id}"
            async with locked_session(key) as current_session:
                current=await current_session.get(model,original.id)
                if current is None:raise ValueError("Заказ не найден")
                if argument=="purchase" and target.startswith("bot:") and current.status!="APPLIED":
                    await require_active_subscription(current_session, current.remnawave_user_id)
                try:
                    return await function(current_session,**{**kwargs,argument:current})
                finally:
                    await session.refresh(original)
        return wrapped
    return decorate

def serialized_device_creation(function):
    @wraps(function)
    async def wrapped(session,**kwargs):
        if "subscription_token" in kwargs:
            context=await kwargs["remnawave"].resolve_customer_subscription(kwargs["subscription_token"])
            if context.get("bot_id") is not None:raise ValueError("Для этой подписки используйте покупку в её списке.")
            target="native:"+str(context["client_id"])
        elif "account" in kwargs:target="bot:"+str(kwargs["account"].remnawave_user_id)
        else:
            from app.models.web_portal import WebVpnAccount
            account=await session.get(WebVpnAccount,kwargs["account_id"])
            if not account or account.web_customer_id!=kwargs["customer"].id:raise ValueError("Подписка не найдена.")
            target="bot:"+str(account.remnawave_user_id)
        async with locked_session("payment-target:device:"+target) as current_session:
            if target.startswith("bot:"):
                await require_active_subscription(current_session, int(target[4:]))
            return await function(current_session,**kwargs)
    return wrapped
