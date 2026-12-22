from datetime import UTC, datetime

from sqlalchemy import case, func, literal, select, union_all
from sqlalchemy.orm import aliased

from app.models.affiliate import AffiliateCommission, AffiliateManualPayout, AffiliateWithdrawal, ResellerProfile
from app.models.commerce import Order, Plan, TelegramOrderTerms
from app.models.customer_portal import CustomerNativeOrder
from app.models.engagement import ReferralRelation
from app.models.user import TelegramUser
from app.models.web_checkout import WebCheckout
from app.models.web_portal import WebCustomer, WebOrder
from app.services.affiliate import currency_minor_scale


def _person(user, shop=None):
    return {"id": user.id, "telegram_id": str(user.telegram_id), "username": user.username,
            "name": " ".join(part for part in (user.first_name, user.last_name) if part),
            "shop": shop}


async def _page(session, base, page, size):
    total = await session.scalar(select(func.count()).select_from(base.order_by(None).subquery()))
    rows = (await session.execute(base.offset(page * size).limit(size))).all()
    return rows, total or 0


async def balances(session, page, size, partner):
    now = datetime.now(UTC)
    c, w = AffiliateCommission, AffiliateWithdrawal
    credits = select(
        c.referrer_user_id.label("partner_id"), c.currency.label("currency"),
        c.commission_minor.label("earned"),
        case((c.available_at > now, c.commission_minor), else_=0).label("held"),
        literal(0).label("paid"), literal(0).label("reserved"),
    ).where(c.status == "CREDITED")
    withdrawals = select(
        w.referrer_user_id, w.currency, literal(0), literal(0),
        case((w.status == "PAID", w.amount_minor), else_=0),
        case((w.status.in_(("REQUESTED", "APPROVED")), w.amount_minor), else_=0),
    ).where(w.status.in_(("PAID", "REQUESTED", "APPROVED")))
    from app.models.reseller_cabinet import ResellerCommission
    sc=ResellerCommission
    store_credits=select(sc.seller_user_id,sc.currency,sc.seller_minor,case((sc.available_at>now,sc.seller_minor),else_=0),literal(0),literal(0)).where(sc.status=="CREDITED")
    items = union_all(credits, withdrawals, store_credits).subquery()
    totals = select(
        items.c.partner_id, items.c.currency, func.sum(items.c.earned).label("earned"),
        func.sum(items.c.held).label("held"), func.sum(items.c.reserved).label("reserved"),
        func.sum(items.c.paid).label("paid"),
    ).group_by(items.c.partner_id, items.c.currency)
    if partner is not None:
        totals = totals.where(items.c.partner_id == partner)
    totals = totals.subquery()
    query = select(TelegramUser, ResellerProfile.store_name, totals.c.currency,
                   totals.c.earned, totals.c.held, totals.c.reserved, totals.c.paid
    ).select_from(totals).join(TelegramUser, TelegramUser.id == totals.c.partner_id
    ).outerjoin(ResellerProfile, ResellerProfile.owner_user_id == TelegramUser.id
    ).order_by((totals.c.earned - totals.c.paid).desc(), totals.c.partner_id, totals.c.currency)
    rows, total = await _page(session, query, page, size)
    return [
        {"partner": _person(user, shop), "currency": currency, "scale": currency_minor_scale(currency),
         "earned": earned, "held": held, "reserved": reserved, "paid": paid,
         "due": max(0, earned - held - paid), "available": max(0, earned - held - paid - reserved),
         "outstanding": max(0, earned - paid)}
        for user, shop, currency, earned, held, reserved, paid in rows
    ], total


async def payments(session, page, size, partner):
    from app.models.reseller_cabinet import ResellerCommission, ResellerOrderTerms
    sc,st=ResellerCommission,ResellerOrderTerms
    c, r, o, p = AffiliateCommission, ReferralRelation, Order, Plan
    t, n = TelegramOrderTerms, CustomerNativeOrder
    bot_orders = select(
        literal("telegram").label("channel"), o.id.label("row_id"), o.public_id.label("order_id"),
        o.telegram_user_id.label("buyer_id"), func.coalesce(st.seller_user_id,c.referrer_user_id,r.referrer_user_id).label("partner_id"),
        o.status.label("status"), o.payment_method.label("method"), o.currency.label("currency"),
        o.amount.label("amount"), o.paid_at.label("paid_at"),
        func.coalesce(t.plan_name, p.name).label("plan"),
        func.coalesce(n.duration_days, t.duration_days, p.duration_days).label("days"),
        (n.order_id.is_not(None) | t.order_id.is_not(None)).label("exact_days"),
        func.coalesce(sc.seller_minor,c.commission_minor).label("commission"), func.coalesce(sc.status,c.status).label("commission_status"),
        func.coalesce(sc.available_at,c.available_at).label("available_at"),
        (o.target_vpn_account_id.is_not(None) | n.order_id.is_not(None)).label("renewal"),
    ).select_from(o).join(p, p.id == o.plan_id).outerjoin(c, c.order_id == o.id
    ).outerjoin(r, (r.referred_user_id == o.telegram_user_id) & (r.created_at <= o.created_at)
    ).outerjoin(t, t.order_id == o.id).outerjoin(n, n.order_id == o.id
    ).outerjoin(st,st.order_id==o.id).outerjoin(sc,sc.terms_id==st.id
    ).where(o.paid_at.is_not(None), (st.id.is_not(None) | c.id.is_not(None) | r.id.is_not(None)))
    w, wt, customer = WebOrder, WebCheckout, WebCustomer
    website_orders = select(
        literal("website"), w.id, w.public_id, func.coalesce(st.buyer_user_id,customer.telegram_user_id), func.coalesce(st.seller_user_id,r.referrer_user_id),
        w.status, literal("YOOMONEY_RUB"), w.currency, w.amount, w.paid_at,
        func.coalesce(wt.plan_name, p.name), func.coalesce(wt.duration_days, p.duration_days),
        wt.order_id.is_not(None), sc.seller_minor, sc.status, sc.available_at,
        (w.target_web_vpn_account_id.is_not(None) | wt.target_kind.in_(("native", "personal", "owned"))),
    ).select_from(w).join(p, p.id == w.plan_id
    ).join(customer, customer.id == w.web_customer_id
    ).outerjoin(r, (r.referred_user_id == customer.telegram_user_id) & (r.created_at <= w.created_at)
    ).outerjoin(wt, wt.order_id == w.id).outerjoin(st,st.web_order_id==w.id).outerjoin(sc,sc.terms_id==st.id
    ).where(w.paid_at.is_not(None),(st.id.is_not(None) | r.id.is_not(None)))
    combined = union_all(bot_orders, website_orders).subquery()
    inviter, buyer = aliased(TelegramUser), aliased(TelegramUser)
    query = select(combined, inviter, buyer, ResellerProfile.store_name).select_from(combined
    ).join(inviter, inviter.id == combined.c.partner_id
    ).join(buyer, buyer.id == combined.c.buyer_id
    ).outerjoin(ResellerProfile, ResellerProfile.owner_user_id == inviter.id
    ).order_by(combined.c.paid_at.desc(), combined.c.channel, combined.c.row_id.desc())
    if partner is not None:
        query = query.where(combined.c.partner_id == partner)
    rows, total = await _page(session, query, page, size)
    result = []
    for row in rows:
        values = {key: row._mapping[key] for key in combined.c.keys() if key not in ("row_id", "partner_id", "buyer_id")}
        values["partner"] = _person(row[-3], row[-1])
        values["buyer"] = _person(row[-2])
        values["scale"] = currency_minor_scale(values["currency"])
        result.append(values)
    return result, total


async def payouts(session, page, size, partner):
    w = AffiliateWithdrawal
    query = select(w, TelegramUser, ResellerProfile.store_name, AffiliateManualPayout.withdrawal_id
    ).select_from(w).join(TelegramUser, TelegramUser.id == w.referrer_user_id
    ).outerjoin(ResellerProfile, ResellerProfile.owner_user_id == TelegramUser.id
    ).outerjoin(AffiliateManualPayout, AffiliateManualPayout.withdrawal_id == w.id
    ).order_by(w.requested_at.desc(), w.id.desc())
    if partner is not None:
        query = query.where(w.referrer_user_id == partner)
    rows, total = await _page(session, query, page, size)
    return [
        {"id": w.id, "partner": _person(user, shop), "amount": w.amount_minor,
         "currency": w.currency, "scale": w.minor_scale, "status": w.status,
         "requested_at": w.requested_at, "paid_at": w.paid_at, "manual": manual_id is not None}
        for w, user, shop, manual_id in rows
    ], total
