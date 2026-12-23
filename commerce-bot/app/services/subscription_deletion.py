"""Owned subscription deletion, durable retries, and preserved payment history."""
import hashlib
from datetime import UTC, datetime
from fastapi import HTTPException
from sqlalchemy import select, text, or_, and_
from app.models.subscription_deletion import SubscriptionDeletion
from app.models.vpn_account import VpnAccount
from app.models.web_portal import WebVpnAccount, WebOrder
from app.models.web_checkout import WebCheckout
from app.models.commerce import Order
from app.models.devices import DevicePurchase
from app.models.customer_portal import CustomerDevicePurchase
from app.services.payment_locks import locked_session
from app.services.remnawave import RemnawaveError


def lifecycle_key(remote_id):
    return f"customer-subscription:bot:{int(remote_id)}"


async def require_active_subscription(session, remote_id, *, lock=True):
    # Uses the same PostgreSQL advisory key as deletion. A checkout cannot pass
    # the active check and commit a new target order while deletion is running.
    lock_id = int.from_bytes(hashlib.sha256(lifecycle_key(remote_id).encode()).digest()[:8], "big", signed=True)
    if lock:
        acquired = await session.scalar(text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": lock_id})
        if not acquired:
            raise HTTPException(409, detail={"code": "subscription_busy"})
    if await session.get(SubscriptionDeletion, int(remote_id)):
        raise HTTPException(409, detail={"code": "subscription_deleted"})


async def visible_accounts(session, accounts):
    deleted = set((await session.scalars(select(SubscriptionDeletion.remnawave_user_id).where(
        SubscriptionDeletion.status == "DELETED",
        SubscriptionDeletion.remnawave_user_id.in_([a.remnawave_user_id for a in accounts]),
    ))).all()) if accounts else set()
    return [a for a in accounts if a.remnawave_user_id not in deleted]


async def has_unfinished_payment(session, remote_id):
    states = ["PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT", "WAITING_PROOF", "PAYMENT_REVIEW", "PAID", "APPLY_FAILED", "PAYMENT_MISMATCH", "PAID_AFTER_CANCEL"]
    bot_ids = select(VpnAccount.id).where(VpnAccount.remnawave_user_id == remote_id)
    web_ids = select(WebVpnAccount.id).where(WebVpnAccount.remnawave_user_id == remote_id)
    web_terms = select(WebCheckout.order_id).where(WebCheckout.target_bot_id == remote_id)
    bot_owners = select(VpnAccount.telegram_user_id).where(VpnAccount.remnawave_user_id == remote_id)
    web_owners = select(WebVpnAccount.web_customer_id).where(WebVpnAccount.remnawave_user_id == remote_id)
    funded = ["PAID", "APPLY_FAILED", "PAID_AFTER_CANCEL"]
    queries = [
        select(Order.id).where(or_(Order.target_vpn_account_id.in_(bot_ids), Order.applied_remnawave_user_id == remote_id,
            and_(Order.target_vpn_account_id.is_(None), Order.telegram_user_id.in_(bot_owners), Order.status.in_(funded))), Order.status.in_(states)),
        select(WebOrder.id).where(or_(WebOrder.target_web_vpn_account_id.in_(web_ids), WebOrder.id.in_(web_terms), WebOrder.applied_remnawave_user_id == remote_id,
            and_(WebOrder.target_web_vpn_account_id.is_(None), WebOrder.web_customer_id.in_(web_owners), WebOrder.status.in_(funded))), WebOrder.status.in_(states)),
        select(DevicePurchase.id).where(DevicePurchase.remnawave_user_id == remote_id, DevicePurchase.status.in_(states)),
        select(CustomerDevicePurchase.id).where(CustomerDevicePurchase.remnawave_user_id == remote_id, CustomerDevicePurchase.status.in_(states)),
    ]
    for query in queries:
        if await session.scalar(query.limit(1)) is not None:
            return True
    return False


async def delete_owned_subscription(*, customer_id, remote_id, provider):
    remote_id = int(remote_id)
    # Device provisioning already holds this lock across its intermediate
    # commits. Keep the same acquisition order for deletion.
    async with locked_session(f"payment-target:device:bot:{remote_id}"):
        async with locked_session(lifecycle_key(remote_id)) as session:
            deletion = await session.get(SubscriptionDeletion, remote_id)
            if deletion and deletion.status == "DELETED":
                return {"deleted": True}
            if await has_unfinished_payment(session, remote_id):
                raise HTTPException(409, detail={"code": "subscription_payment_pending"})
            if deletion is None:
                deletion = SubscriptionDeletion(remnawave_user_id=remote_id, web_customer_id=customer_id, status="DELETING")
                session.add(deletion)
                await session.commit()
            try:
                current = await provider.get_user(remote_id)
                if current is not None:
                    try:
                        await provider.with_operation(f"customer-delete:{remote_id}").delete_user(remote_id)
                    except RemnawaveError:
                        # The DELETE response may be lost after it committed.
                        if await provider.get_user(remote_id) is not None:
                            raise
                    if await provider.get_user(remote_id) is not None:
                        raise RemnawaveError("Subscription deletion is not confirmed")
            except RemnawaveError:
                raise HTTPException(502, detail={"code": "subscription_delete_pending"}) from None
            deletion.status = "DELETED"
            deletion.deleted_at = datetime.now(UTC)
            await session.commit()
            # Deliberately retain local account rows: SET NULL on an invoice's
            # target would otherwise turn an old renewal into a new purchase.
            return {"deleted": True}
