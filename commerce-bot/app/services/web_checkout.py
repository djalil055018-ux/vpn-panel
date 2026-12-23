"""Website orders use provider-confirmed payments and frozen purchase terms."""
from app.services.subscription_deletion import require_active_subscription
import hashlib
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from sqlalchemy import select, text
from fastapi import HTTPException
from app.db.session import engine, SessionFactory
from app.models.web_portal import WebOrder, WebVpnAccount, WebCustomer
from app.models.web_checkout import WebCheckout
from app.services.web_auth import identity_for_customer
from app.web.auth import authorized_customer
from app.services.web_access import web_access_suspended


@asynccontextmanager
async def locked_session(key):
    async with engine.connect() as connection:
        lock = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big", signed=True)
        acquired = False
        try:
            async with SessionFactory(bind=connection) as session:
                acquired = bool(await session.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": lock}))
                if not acquired:
                    raise HTTPException(409, "Операция уже выполняется. Повторите позже")
                yield session
        finally:
            await connection.rollback()
            if acquired:
                await connection.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": lock})
                await connection.commit()


@asynccontextmanager
async def email_session(authorization, write=False):
    async with SessionFactory() as session:
        customer = await authorized_customer(session, authorization)
        identity = await identity_for_customer(session, customer.id)
        if not identity or not identity.email_normalized:
            raise HTTPException(403, "Войдите по email, чтобы сохранить покупку в кабинете")
        customer_id = customer.id
        if not write:
            yield session, customer
            return
    async with locked_session(f"web-customer:{customer_id}") as session:
        customer = await authorized_customer(session, authorization)
        yield session, customer


async def apply_checkout(order_id, provider):
    # Connection lock survives commits and serializes webhook/browser retries.
    async with locked_session(f"web-checkout:{order_id}") as session:
        order = await session.get(WebOrder, order_id)
        terms = await session.get(WebCheckout, order_id)
        if not order or not terms:
            raise ValueError("Заказ не найден")
        if order.status == "APPLIED":
            from app.services.reseller_pricing import credit_after_fulfilment
            await credit_after_fulfilment(session,web_order=order)
            return {"id": order.applied_remnawave_user_id}
        if order.status not in {"PAID", "APPLY_FAILED"} or not order.paid_at or not order.provider_operation_id:
            raise ValueError("Оплата не подтверждена")
        customer = await session.get(WebCustomer, order.web_customer_id)
        if not customer or await web_access_suspended(session, customer):
            raise ValueError("Аккаунт недоступен")
        try:
            operation = "web-order:" + order.public_id
            account = None
            if terms.target_kind == "native":
                result = await provider.renew_customer_native(terms.target_client_id, terms.duration_days, operation)
            elif terms.target_kind in {"personal", "owned"}:
                await require_active_subscription(session, terms.target_bot_id)
                result = await provider.with_operation(operation).extend_user(terms.target_bot_id, terms.duration_days)
                if not result:
                    raise ValueError("Подписка недоступна")
            else:
                result = await provider.create_web_paid_user(
                    customer_ref=customer.public_id, days=terms.duration_days,
                    traffic_gb=terms.traffic_gb, device_limit=terms.device_limit,
                    squad_uuids=terms.squads, order_ref=order.public_id)
                account = await session.scalar(select(WebVpnAccount).where(WebVpnAccount.remnawave_user_id == int(result["id"])))
                if account and account.web_customer_id != customer.id:
                    raise ValueError("Конфликт владельца подписки")
                if not account:
                    account = WebVpnAccount(web_customer_id=customer.id, remnawave_user_id=int(result["id"]),
                        remnawave_uuid=result.get("uuid"), remnawave_short_uuid=result.get("shortUuid"),
                        remnawave_username=result.get("username"), source="web_purchase")
                    session.add(account)
                    await session.flush()
                order.target_web_vpn_account_id = account.id
            order.status = "APPLIED"
            order.applied_remnawave_user_id = result.get("id") or terms.target_bot_id
            order.applied_at = datetime.now(UTC)
            order.error_message = None
            await session.commit()
        except Exception:
            order.status = "APPLY_FAILED"
            order.error_message = "Оплата получена. Активация будет повторена при проверке заказа."
            await session.commit()
            raise
        from app.services.reseller_pricing import credit_after_fulfilment
        await credit_after_fulfilment(session,web_order=order)
        return result
