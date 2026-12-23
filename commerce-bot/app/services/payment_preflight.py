"""Check a saved payment target before exposing another payable form."""
from fastapi import HTTPException
from app.models.commerce import Order
from app.models.commerce import PaymentGateway
from app.models.devices import DevicePurchase
from app.models.customer_portal import CustomerDevicePurchase, CustomerNativeOrder
from app.models.vpn_account import VpnAccount
from app.models.web_portal import WebOrder, WebVpnAccount
from app.models.web_checkout import WebCheckout
from app.services.subscription_deletion import require_active_subscription
from app.services.remnawave import RemnawaveError
from sqlalchemy import select


MESSAGES = {
    "subscription_unavailable": "Подписка недоступна. Обновите кабинет или обратитесь в поддержку. Оплачивать этот заказ пока не нужно.",
    "subscription_deleted": "Подписка удалена или удаляется. Оплачивать этот заказ не нужно.",
    "subscription_changed": "Параметры подписки изменились. Обновите кабинет перед оплатой.",
    "subscription_renewal_unnecessary": "Эта подписка не ограничена по сроку. Продлевать её не нужно.",
    "payment_target_check_unavailable": "Не удалось проверить подписку. Повторите попытку позже; повторно оплачивать заказ не нужно.",
    "payment_method_unavailable": "Этот способ оплаты отключён. Выберите доступный способ оплаты или обратитесь в поддержку с номером заказа.",
    "payment_not_pending": "Этот заказ больше не ожидает оплаты. Обновите его статус; повторно платить не нужно.",
}


def unavailable(code="subscription_unavailable", status=409):
    raise HTTPException(status, detail={"code": code})


def payment_block_message(error):
    code = error.detail.get("code") if isinstance(error.detail, dict) else None
    return MESSAGES.get(code, MESSAGES["payment_target_check_unavailable"])


async def check_subscription_target(session, provider, *, remote_id=None, client_id=None, purpose="renew", old_limit=None):
    try:
        if remote_id is not None:
            await require_active_subscription(session, remote_id, lock=False)
            info = await provider.get_user(remote_id)
            if not info:
                unavailable()
            if purpose == "renew" and not info.get("expireAt"):
                unavailable("subscription_renewal_unnecessary")
            if purpose == "device":
                value = info.get("hwidDeviceLimit")
                if value is None or int(value) <= 0 or old_limit is not None and int(value) != old_limit:
                    unavailable("subscription_changed")
            return
        if client_id is not None:
            read = getattr(provider, "get_customer_subscription_state", None)
            if read is None:
                unavailable("payment_target_check_unavailable", 503)
            info = await read(client_id)
            if not info or not info.get("can_add_device" if purpose == "device" else "can_renew"):
                unavailable()
            if purpose == "device" and old_limit is not None and info.get("device_limit") != old_limit:
                unavailable("subscription_changed")
            return
        unavailable()
    except RemnawaveError:
        unavailable("payment_target_check_unavailable", 503)


async def check_order_target(session, order, provider):
    if order.status not in {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT"}:
        return
    if isinstance(order, Order):
        native = await session.get(CustomerNativeOrder, order.id)
        if native:
            return await check_subscription_target(session, provider, client_id=native.client_id)
        if order.target_vpn_account_id is not None:
            account = await session.get(VpnAccount, order.target_vpn_account_id)
            if not account or account.telegram_user_id != order.telegram_user_id:
                unavailable()
            return await check_subscription_target(session, provider, remote_id=account.remnawave_user_id)
    elif isinstance(order, WebOrder):
        terms = await session.get(WebCheckout, order.id)
        if terms and terms.target_kind == "native":
            return await check_subscription_target(session, provider, client_id=terms.target_client_id)
        if terms and terms.target_kind in {"owned", "personal"}:
            return await check_subscription_target(session, provider, remote_id=terms.target_bot_id)
        if not terms and order.target_web_vpn_account_id is not None:
            account = await session.get(WebVpnAccount, order.target_web_vpn_account_id)
            if not account or account.web_customer_id != order.web_customer_id:
                unavailable()
            return await check_subscription_target(session, provider, remote_id=account.remnawave_user_id)
    elif isinstance(order, CustomerDevicePurchase) and order.target_kind == "native":
        return await check_subscription_target(session, provider, client_id=order.client_id, purpose="device", old_limit=order.old_limit)
    elif isinstance(order, (DevicePurchase, CustomerDevicePurchase)):
        return await check_subscription_target(session, provider, remote_id=order.remnawave_user_id, purpose="device", old_limit=order.old_limit)


async def checked_payment_state(session, order, provider, result):
    if order.status not in {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT"}:
        return result
    try:
        await check_order_target(session, order, provider)
    except HTTPException as error:
        result.update(payment_unavailable=True, payment_unavailable_message=payment_block_message(error))
    return result


async def require_payable_order(session, order, provider):
    if order.status not in {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT"}:
        unavailable("payment_not_pending")
    code = getattr(order, "payment_method", "YOOMONEY_RUB")
    gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == code))
    if not gateway or not gateway.is_active:
        unavailable("payment_method_unavailable")
    await check_order_target(session, order, provider)
