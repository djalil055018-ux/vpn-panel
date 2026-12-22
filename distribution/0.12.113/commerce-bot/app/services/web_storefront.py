"""Store-scoped email sales. Ownership follows paid orders, not a browser's last shop."""
from fastapi import HTTPException
from sqlalchemy import select

from app.models.affiliate import ResellerProfile
from app.models.commerce import Plan
from app.models.reseller_cabinet import ResellerAccountBinding, ResellerOrderTerms, SELLER_ACTIVE_STATUSES
from app.models.web_checkout import WebCheckout
from app.models.web_portal import WebOrder
from app.services.reseller_pricing import offer_json, prices_for_shop


async def shop_plans(session, profile):
    plans = await session.scalars(
        select(Plan).where(Plan.is_active.is_(True), Plan.duration_days.between(1, 3650))
        .order_by(Plan.sort_order, Plan.id)
    )
    offers = await prices_for_shop(session, profile, list(plans))
    return [plan for plan in offers if plan.price_rub > 0 and plan.squad_uuids]


def plan_json(plan):
    return {**offer_json(plan), "stars": 0}


def original_sales():
    """Only creation of a new subscription establishes a web-shop attribution."""
    return (
        select(WebOrder.web_customer_id.label("customer"), WebOrder.applied_remnawave_user_id.label("remote"),
               ResellerOrderTerms.profile_id.label("profile"), WebOrder.paid_at.label("paid_at"))
        .join(WebCheckout, WebCheckout.order_id == WebOrder.id)
        .join(ResellerOrderTerms, ResellerOrderTerms.web_order_id == WebOrder.id)
        .where(WebCheckout.target_kind == "new", WebOrder.status == "APPLIED",
               WebOrder.applied_remnawave_user_id.is_not(None), WebOrder.paid_at.is_not(None))
    )


async def subscriptions_by_shop(session, remote_ids):
    """Existing Telegram bindings also apply to linked customers using email."""
    if not remote_ids:
        return {}
    sales = original_sales().where(WebOrder.applied_remnawave_user_id.in_(remote_ids)).order_by(WebOrder.id)
    result = {}
    for row in await session.execute(sales):
        result.setdefault(row.remote, row.profile)
    links = select(ResellerAccountBinding).where(ResellerAccountBinding.remote_id.in_(remote_ids))
    for link in await session.scalars(links):
        result[link.remote_id] = link.profile_id
    return result


async def email_renewal_shop(session, remote_id):
    profile_id = (await subscriptions_by_shop(session, [remote_id])).get(remote_id)
    if profile_id is None:
        return None
    profile = await session.get(ResellerProfile, profile_id)
    if profile and profile.status == "ARCHIVED":
        return None
    if not profile or profile.status not in SELLER_ACTIVE_STATUSES:
        raise HTTPException(409, "Магазин подписки приостановлен. Обратитесь в поддержку")
    return profile


async def storefront(session, slug, *, for_order=False):
    if slug is None:
        return None
    from app.services.seller_auth import SLUG
    from app.services.store_channels import public_store
    if not SLUG.fullmatch(slug):
        raise HTTPException(404, "Магазин не найден")
    if for_order:
        # Keep a consistent shop, active status and tariff selection until the order is committed.
        await session.scalar(select(ResellerProfile.id).where(ResellerProfile.slug == slug).with_for_update(read=True))
    profile, _ = await public_store(session, slug)
    return profile


def require_store_target(shop, account_shop):
    if shop is not None and (account_shop is None or account_shop.id != shop.id):
        raise HTTPException(409, "Выберите подписку этого магазина")


def check_price(plan, quoted_rub):
    if plan.price_rub != quoted_rub:
        raise HTTPException(409, {"code": "shop_price_changed"})


def scoped_orders(query, profile):
    if profile is not None:
        query = query.join(ResellerOrderTerms, ResellerOrderTerms.web_order_id == WebOrder.id).where(
            ResellerOrderTerms.profile_id == profile.id)
    return query


def buyer_details(customer):
    """No login identifiers or subscription links in partner reports."""
    address = customer.email or ""
    local, sep, domain = address.partition("@")
    masked = f"{local[:1]}•••@{domain[:1]}•••" if sep and local and domain else None
    name = (customer.display_name or "").strip()
    if not name or "@" in name:
        name = f"Клиент сайта №{customer.id}"
    return {"name": name, "email": masked, "telegram_id": None, "username": None}
