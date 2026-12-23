"""Retry provider-confirmed purchases after an outage or a lost HTTP reply."""
import asyncio,logging
from sqlalchemy import select
from fastapi import HTTPException
from app.db.session import SessionFactory
from app.models.commerce import Order
from app.models.web_portal import WebOrder
from app.models.devices import DevicePurchase
from app.models.customer_portal import CustomerDevicePurchase

log=logging.getLogger(__name__)
async def recover_paid_purchases(provider,batch_size=20):
    from app.services.commerce import apply_paid_order
    from app.services.web_portal import apply_web_order
    from app.services.devices import apply_device_purchase,apply_native_device_purchase
    from app.services.engagement import finalize_engagement_after_order
    applied=0
    for model,function,argument in ((Order,apply_paid_order,"order"),(WebOrder,apply_web_order,"order"),(DevicePurchase,apply_device_purchase,"purchase"),(CustomerDevicePurchase,apply_native_device_purchase,"purchase")):
        async with SessionFactory() as session:
            rows=(await session.scalars(select(model.id).where(model.status.in_(["PAID","APPLY_FAILED"]),model.paid_at.is_not(None)).order_by(model.updated_at,model.id).limit(batch_size))).all()
        for row_id in rows:
            async with SessionFactory() as session:
                row=await session.get(model,row_id)
                try:
                    await function(session,**{argument:row,"remnawave":provider})
                    if model is Order:
                        await finalize_engagement_after_order(session,order=row,remnawave=provider)
                    applied+=1
                except HTTPException as exc:
                    if exc.status_code!=409:log.warning("Paid purchase deferred: %s/%d",model.__tablename__,row_id)
                except Exception as exc:
                    await session.rollback();await session.refresh(row)
                    if row.status in {"PAID","APPLY_FAILED"}:
                        row.status="APPLY_FAILED";row.error_message="Оплата получена. Автоматически повторим активацию."
                        from datetime import datetime,UTC
                        row.updated_at=datetime.now(UTC)
                        await session.commit()
                    log.warning("Paid purchase deferred: %s/%d (%s)",model.__tablename__,row_id,type(exc).__name__)
    return applied

async def payment_recovery_loop(provider,interval_seconds=60):
    while True:
        try:await recover_paid_purchases(provider)
        except asyncio.CancelledError:raise
        except Exception:log.warning("Payment recovery pass deferred")
        await asyncio.sleep(max(30,interval_seconds))
