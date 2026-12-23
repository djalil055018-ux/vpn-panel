"""Cancel owned, unfunded orders without losing invoices or late payments."""
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from app.models.commerce import Order,ManualPaymentProof
from app.models.web_portal import WebOrder
from app.models.devices import DevicePurchase
from app.models.customer_portal import CustomerDevicePurchase
from app.models.engagement import PromoOrderUsage,PromoActivation
from app.services.payment_locks import locked_session

UNPAID_CANCEL_STATES={"PENDING","PAYMENT_PENDING","WAITING_PAYMENT","WAITING_PROOF","PAYMENT_REJECTED"}

def unpaid_cancel_candidate(order):
    return order.status in UNPAID_CANCEL_STATES and not any(getattr(order,name,None) for name in (
        "paid_at","applied_at","provider_operation_id","provider_payment_charge_id","telegram_payment_charge_id",
    ))

async def can_cancel_payment(session,order):
    if not unpaid_cancel_candidate(order):return False
    if isinstance(order,Order):
        proof=await session.scalar(select(ManualPaymentProof.id).where(
            ManualPaymentProof.order_id==order.id,ManualPaymentProof.status.in_(["PENDING","APPROVED"])).limit(1))
        if proof is not None:return False
        usage=await session.scalar(select(PromoOrderUsage).where(PromoOrderUsage.order_id==order.id))
        if usage:
            activation=await session.get(PromoActivation,usage.activation_id)
            if usage.applied_at or activation and (activation.applied_at or activation.status=="APPLIED"):return False
    return True

def payment_label(order):
    if isinstance(order,Order):prefix="vpn_"
    elif isinstance(order,WebOrder):prefix="web_"
    elif isinstance(order,DevicePurchase):prefix="device_"
    elif isinstance(order,CustomerDevicePurchase):prefix="customer_device_"
    else:raise ValueError("Unsupported payment order")
    return prefix+order.public_id

async def cancel_payment(order,*,telegram_user_id=None,web_customer_id=None,actor="customer"):
    if actor not in {"customer","administrator"}:raise ValueError("Unsupported cancellation actor")
    model=type(order)
    # YooMoney acceptance holds exactly this connection lock through commits.
    # Stars and manual receipt acceptance lock the same order row before reads.
    async with locked_session("yoomoney:"+payment_label(order)) as session:
        try:
            current=await session.scalar(select(model).where(model.id==order.id).with_for_update(nowait=True))
        except DBAPIError as error:
            if getattr(error.orig,"sqlstate",None)=="55P03":
                raise HTTPException(409,detail={"code":"payment_busy"}) from None
            raise
        owner=(current and ((isinstance(current,(Order,DevicePurchase)) and telegram_user_id is not None and current.telegram_user_id==telegram_user_id)
            or (isinstance(current,(WebOrder,CustomerDevicePurchase)) and web_customer_id is not None and current.web_customer_id==web_customer_id)))
        if not owner:raise HTTPException(404,"Заказ не найден")
        if current.status=="CANCELED":return
        if not await can_cancel_payment(session,current):
            raise HTTPException(409,detail={"code":"payment_cancel_not_allowed"})
        if isinstance(current,Order):
            usage=await session.scalar(select(PromoOrderUsage).where(PromoOrderUsage.order_id==current.id))
            if usage:
                # This is an unused reservation, never a paid redemption. The
                # canceled invoice retains its frozen price and request alias.
                await session.delete(usage)
        current.status="CANCELED"
        current.error_message="Canceled by "+actor+" before payment"
        await session.commit()
