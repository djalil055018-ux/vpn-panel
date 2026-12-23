from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from fastapi import HTTPException
from sqlalchemy import func, select

from app.models.affiliate import AffiliateSettings, BrandedSubscriptionLink, ResellerProfile
from app.models.commerce import Order, Plan
from app.models.engagement import ReferralRelation
from app.models.reseller_cabinet import (ResellerAccountBinding, ResellerCommission, ResellerOrderTerms, ResellerPlanPrice,
    ResellerPriceAudit, ResellerShoppingContext, SELLER_ACTIVE_STATUSES)
from app.models.store import StoreIssuance
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.models.web_portal import WebOrder
from app.services.seller_lifecycle import ARCHIVED, is_active_seller, locked_profile


class PlanOffer:
    def __init__(self,plan,rub,stars):self.plan=plan;self.price_rub=rub;self.price_stars=stars
    def __getattr__(self,name):return getattr(self.plan,name)


def now():return datetime.now(UTC)


async def shop_for_purchase(session,user_id,account_id=None):
    if account_id is not None:
        account=await session.scalar(select(VpnAccount).where(VpnAccount.id==account_id,VpnAccount.telegram_user_id==user_id))
        if account is None:raise HTTPException(404,'Подписка не найдена')
        binding=await session.get(ResellerAccountBinding,account.remnawave_user_id)
        if binding and binding.buyer_user_id!=user_id:raise HTTPException(409,'Владелец подписки изменился')
        profile_id=binding.profile_id if binding else await session.scalar(select(BrandedSubscriptionLink.reseller_profile_id).where(
            BrandedSubscriptionLink.vpn_account_id==account.id))
        if profile_id is None:
            # A web purchase can later be linked to Telegram. Preserve its original
            # shop (including the archived state) before checking referral links.
            from app.services.web_storefront import subscriptions_by_shop
            remote_id = account.remnawave_user_id
            profile_id = (await subscriptions_by_shop(session, [remote_id])).get(remote_id)
        if profile_id is None:
            profile_id=await session.scalar(select(ResellerOrderTerms.profile_id).join(Order,Order.id==ResellerOrderTerms.order_id)
                .where(Order.applied_remnawave_user_id==account.remnawave_user_id,
                    ResellerOrderTerms.buyer_user_id==user_id).order_by(ResellerOrderTerms.id).limit(1))
        if profile_id is None:
            profile_id=await session.scalar(select(StoreIssuance.reseller_profile_id).where(
                StoreIssuance.vpn_account_id==account.id,StoreIssuance.status=='APPLIED').order_by(StoreIssuance.id).limit(1))
        if profile_id is not None:
            profile=await session.get(ResellerProfile,profile_id)
            # Renew the paid subscription with the platform, preserving its original binding.
            if profile and profile.status == ARCHIVED:return None
            if not profile or profile.status not in SELLER_ACTIVE_STATUSES:raise HTTPException(409,'Магазин подписки приостановлен. Обратитесь в поддержку')
            return profile
    context=await session.get(ResellerShoppingContext,user_id) if account_id is None else None
    if context and context.expires_at.replace(tzinfo=context.expires_at.tzinfo or UTC)>now():
        profile=await session.get(ResellerProfile,context.profile_id)
        if profile and profile.status == ARCHIVED:return None
        if not profile or profile.status not in SELLER_ACTIVE_STATUSES:raise HTTPException(409,'Магазин сейчас недоступен')
        return profile
    if account_id is None:
        from sqlalchemy import or_
        # Returning customers keep the shop of their last paid purchase after
        # the temporary selection expires. A fresh store link can select another.
        previous=await session.scalar(select(ResellerProfile).join(ResellerOrderTerms,ResellerOrderTerms.profile_id==ResellerProfile.id)
            .outerjoin(Order,Order.id==ResellerOrderTerms.order_id).outerjoin(WebOrder,WebOrder.id==ResellerOrderTerms.web_order_id)
            .where(ResellerOrderTerms.buyer_user_id==user_id,ResellerProfile.status.in_(SELLER_ACTIVE_STATUSES),
                or_(Order.status=='APPLIED',WebOrder.status=='APPLIED')).order_by(func.coalesce(Order.paid_at,WebOrder.paid_at).desc(),ResellerOrderTerms.id.desc()).limit(1))
        if previous:return previous
    return await session.scalar(select(ResellerProfile).join(ReferralRelation,
        ReferralRelation.referrer_user_id==ResellerProfile.owner_user_id).where(
            ReferralRelation.referred_user_id==user_id,ResellerProfile.status.in_(SELLER_ACTIVE_STATUSES)))


async def checkout_shop(session,user_id,account_id=None,native_target=None):
    if native_target is not None:
        account=await session.scalar(select(VpnAccount).where(VpnAccount.telegram_user_id==user_id,
            VpnAccount.remnawave_user_id==native_target.get('bot_id')))
        if account is None:
            binding=await session.get(ResellerAccountBinding,native_target.get('bot_id')) if native_target.get('bot_id') else None
            if binding:raise HTTPException(409,'Продлите подписку магазина из аккаунта её владельца')
        return await shop_for_purchase(session,user_id,account.id) if account else None
    return await shop_for_purchase(session,user_id,account_id)


async def email_checkout_shop(session,customer,payload,provider,*,store=None):
    from app.services.web_storefront import email_renewal_shop, require_store_target
    if store and payload.subscription_token:
        raise HTTPException(409,'Выберите подписку в кабинете магазина')
    from app.services.web_auth import identity_for_customer
    from app.models.web_portal import WebVpnAccount
    identity=await identity_for_customer(session,customer.id)
    buyer=await session.get(TelegramUser,identity.telegram_user_id) if identity and identity.telegram_user_id else None
    if payload.account_id:
        account=await session.get(WebVpnAccount,payload.account_id)
        if not account or account.web_customer_id!=customer.id:raise HTTPException(404,'Подписка не найдена')
        native={'bot_id':account.remnawave_user_id}
    elif payload.subscription_token:
        native=await provider.resolve_customer_subscription(payload.subscription_token)
    else:
        if store is not None:return store,buyer
        return (await checkout_shop(session,buyer.id) if buyer else None),buyer
    remote_id=native.get('bot_id')
    if remote_id:
        binding=await session.get(ResellerAccountBinding,remote_id)
        if binding and (not buyer or binding.buyer_user_id!=buyer.id):
            raise HTTPException(409,'Подтвердите владельца подписки магазина')
        original=await email_renewal_shop(session,remote_id)
        require_store_target(store,original)
        if original:return original,buyer
    elif store is not None:
        raise HTTPException(404,'Подписка не найдена')
    return (await checkout_shop(session,buyer.id,native_target=native) if buyer else None),buyer


def frozen_plan(terms):
    return SimpleNamespace(**terms.plan_snapshot)


def offer_json(plan):
    return {'id':plan.id,'name':plan.name,'description':plan.description,'days':plan.duration_days,
        'rub':plan.price_rub,'stars':plan.price_stars,'devices':plan.device_limit,'traffic_gb':plan.traffic_limit_gb}


async def prices_for_shop(session,profile,plans):
    rows=list(await session.scalars(select(ResellerPlanPrice).where(ResellerPlanPrice.profile_id==profile.id))) if profile else []
    overrides={row.plan_id:row for row in rows}
    return [PlanOffer(plan,overrides[plan.id].price_rub,overrides[plan.id].price_stars) if plan.id in overrides else PlanOffer(plan,plan.price_rub,plan.price_stars) for plan in plans]


def payable_shop_stars(stars: int) -> int:
    """Return a display-only amount. Seller invoices must split in whole Stars."""
    return stars if stars > 0 and stars % 2 == 0 else 0


async def customer_plans(session,user_id,plans,account_id=None):
    profile=await shop_for_purchase(session,user_id,account_id)
    offers=await prices_for_shop(session,profile,plans)
    if profile is None:
        return offers, None
    # Keep stored prices, invoice snapshots and the seller's editor untouched.
    visible=[]
    for offer in offers:
        stars=payable_shop_stars(offer.price_stars)
        if offer.price_rub > 0 or stars > 0:
            visible.append(PlanOffer(offer.plan,offer.price_rub,stars))
    return visible,profile


async def catalog_for_shop(session,profile):
    plans=list(await session.scalars(select(Plan).where(Plan.is_active.is_(True)).order_by(Plan.sort_order,Plan.id)))
    prices=list(await session.scalars(select(ResellerPlanPrice).where(ResellerPlanPrice.profile_id==profile.id)))
    overrides={row.plan_id:row for row in prices}
    result=[]
    for plan in plans:
        override=overrides.get(plan.id)
        rub=override.price_rub if override else plan.price_rub
        stars=override.price_stars if override else plan.price_stars
        result.append({'id':plan.id,'name':plan.name,'description':plan.description,'days':plan.duration_days,
            'devices':plan.device_limit,'traffic_gb':plan.traffic_limit_gb,'rub':rub,'stars':stars,
            'version':override.version if override else 0,'custom':override is not None,
            'rub_owner_minor':rub*50,'rub_seller_minor':rub*50,
            'stars_owner':stars//2 if stars%2==0 else None,'stars_seller':stars//2 if stars%2==0 else None})
    return result


async def update_shop_price(session,profile,plan_id,rub,stars,version,*,owner_account_id=None):
    if owner_account_id is not None:
        from uuid import UUID
        owner_account_id=str(UUID(str(owner_account_id)))
    profile=await locked_profile(session,profile.id,write=True)
    if profile and profile.status == ARCHIVED:raise HTTPException(409,'Магазин в архиве')
    if not profile or (owner_account_id is None and profile.status not in SELLER_ACTIVE_STATUSES):raise HTTPException(403,'Магазин неактивен')
    if rub<0 or stars<0 or stars%2:
        raise HTTPException(422,'Цена Stars должна быть чётной для точного разделения пополам')
    plan=await session.get(Plan,plan_id)
    if not plan or not plan.is_active:raise HTTPException(404,'Тариф не найден')
    row=await session.get(ResellerPlanPrice,(profile.id,plan_id))
    if (row.version if row else 0)!=version:raise HTTPException(409,'Цена уже изменилась. Обновите кабинет')
    before={'rub':row.price_rub if row else plan.price_rub,'stars':row.price_stars if row else plan.price_stars,'version':version}
    if row is None:
        row=ResellerPlanPrice(profile_id=profile.id,plan_id=plan_id,price_rub=rub,price_stars=stars,version=1);session.add(row)
    else:row.price_rub=rub;row.price_stars=stars;row.version+=1
    after={'rub':rub,'stars':stars,'version':row.version}
    if owner_account_id is not None:
        from app.models.reseller_cabinet import ResellerOwnerPriceAudit
        session.add(ResellerOwnerPriceAudit(profile_id=profile.id,owner_account_id=owner_account_id,
            plan_id=plan_id,before_data=before,after_data=after))
    else:
        session.add(ResellerPriceAudit(profile_id=profile.id,actor_user_id=profile.owner_user_id,plan_id=plan_id,
            before_data=before,after_data=after))
    await session.commit()


def plan_snapshot(plan):
    return {'id':plan.id,'name':plan.name,'description':plan.description,'duration_days':plan.duration_days,
        'device_limit':plan.device_limit,'traffic_limit_gb':plan.traffic_limit_gb,'squad_uuids':plan.squad_uuids or [],
        'price_rub':plan.price_rub,'price_stars':plan.price_stars}


async def capture_terms(session,*,profile,plan,buyer_user_id,order_id=None,web_order_id=None):
    if profile is None:return None
    # Serialize the creation of new orders with archiving. Earlier orders keep
    # their frozen plan, even when confirmation arrives after archiving.
    profile=await locked_profile(session,profile.id)
    if not is_active_seller(profile):raise HTTPException(409,'Магазин недоступен. Обновите список тарифов.')
    settings=await session.get(AffiliateSettings,1)
    terms=ResellerOrderTerms(order_id=order_id,web_order_id=web_order_id,profile_id=profile.id,
        seller_user_id=profile.owner_user_id,buyer_user_id=buyer_user_id,plan_snapshot=plan_snapshot(plan),
        hold_days=max(0,int(settings.hold_days)) if settings else 7,owner_share_bps=5000,seller_share_bps=5000)
    session.add(terms);await session.flush();return terms


async def order_terms(session,order_id=None,web_order_id=None):
    if order_id is not None:return await session.scalar(select(ResellerOrderTerms).where(ResellerOrderTerms.order_id==order_id))
    return await session.scalar(select(ResellerOrderTerms).where(ResellerOrderTerms.web_order_id==web_order_id))


async def credit_sale(session,*,order=None,web_order=None):
    source=order if order is not None else web_order
    if source is None or source.status!='APPLIED' or not source.paid_at:return None
    if await order_terms(session,order_id=source.id if order is not None else None,
                         web_order_id=source.id if web_order is not None else None) is None:return None
    model=Order if order is not None else WebOrder
    source=await session.scalar(select(model).where(model.id==source.id).with_for_update().execution_options(populate_existing=True))
    if not source or source.status!='APPLIED' or not source.paid_at:
        await session.commit();return None
    query=select(ResellerOrderTerms).where(ResellerOrderTerms.order_id==source.id) if order is not None else select(ResellerOrderTerms).where(ResellerOrderTerms.web_order_id==source.id)
    terms=await session.scalar(query.with_for_update())
    if terms is None:return None
    existing=await session.scalar(select(ResellerCommission).where(ResellerCommission.terms_id==terms.id))
    if existing:
        await session.commit();return existing
    if source.currency not in {'RUB','XTR'}:raise HTTPException(409,'Валюта начисления недоступна')
    scale=100 if source.currency=='RUB' else 1
    gross=int(source.amount)*scale
    if gross<=0 or gross%2:raise HTTPException(409,'Оплата магазина не допускает точное разделение 50/50')
    row=ResellerCommission(terms_id=terms.id,profile_id=terms.profile_id,seller_user_id=terms.seller_user_id,
        currency=source.currency,minor_scale=scale,gross_minor=gross,owner_minor=gross//2,seller_minor=gross//2,
        status='CREDITED',paid_at=source.paid_at,available_at=source.paid_at+timedelta(days=terms.hold_days))
    session.add(row)
    if web_order is not None and terms.buyer_user_id:
        from app.models.web_portal import WebCustomer, WebVpnAccount
        from app.services.web_auth import identity_for_customer
        customer=await session.get(WebCustomer,source.web_customer_id)
        identity=await identity_for_customer(session,customer.id) if customer else None
        buyer=await session.get(TelegramUser,terms.buyer_user_id)
        if not identity or identity.telegram_user_id!=terms.buyer_user_id or buyer is None:
            raise HTTPException(409,'Владелец покупки изменился; требуется проверка')
        web_account=await session.scalar(select(WebVpnAccount).where(WebVpnAccount.web_customer_id==customer.id,
            WebVpnAccount.remnawave_user_id==source.applied_remnawave_user_id))
        account=await session.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id==source.applied_remnawave_user_id))
        if account and account.telegram_user_id!=buyer.id:raise HTTPException(409,'Конфликт владельца подписки')
        if account is None and web_account:
            session.add(VpnAccount(telegram_user_id=buyer.id,remnawave_user_id=web_account.remnawave_user_id,
                remnawave_uuid=web_account.remnawave_uuid,remnawave_short_uuid=web_account.remnawave_short_uuid,
                remnawave_username=web_account.remnawave_username,source=web_account.source))
            await session.flush()
    if source.applied_remnawave_user_id and terms.buyer_user_id:
        account=await session.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id==source.applied_remnawave_user_id,
            VpnAccount.telegram_user_id==terms.buyer_user_id))
        if account:
            if order is not None:
                from app.models.web_portal import WebIdentity,WebVpnAccount
                identity=await session.scalar(select(WebIdentity).where(WebIdentity.telegram_user_id==terms.buyer_user_id))
                if identity:
                    web_account=await session.scalar(select(WebVpnAccount).where(WebVpnAccount.remnawave_user_id==account.remnawave_user_id))
                    if web_account and web_account.web_customer_id!=identity.web_customer_id:raise HTTPException(409,'Конфликт владельца подписки')
                    if web_account is None:
                        session.add(WebVpnAccount(web_customer_id=identity.web_customer_id,remnawave_user_id=account.remnawave_user_id,
                            remnawave_uuid=account.remnawave_uuid,remnawave_short_uuid=account.remnawave_short_uuid,
                            remnawave_username=account.remnawave_username,source=account.source))
            binding=await session.get(ResellerAccountBinding,account.remnawave_user_id)
            if binding and (binding.profile_id,binding.buyer_user_id)!=(terms.profile_id,terms.buyer_user_id):
                raise HTTPException(409,'Магазин подписки изменился; требуется проверка')
            if binding is None:session.add(ResellerAccountBinding(remote_id=account.remnawave_user_id,
                profile_id=terms.profile_id,buyer_user_id=terms.buyer_user_id))
            link=await session.scalar(select(BrandedSubscriptionLink).where(BrandedSubscriptionLink.vpn_account_id==account.id))
            # Ownership is attached once; another store cannot take this subscription.
            if link is None:
                import secrets
                session.add(BrandedSubscriptionLink(token=secrets.token_urlsafe(32),vpn_account_id=account.id,
                    reseller_profile_id=terms.profile_id,upstream_url='',is_active=True))
    await session.commit();return row


async def credit_after_fulfilment(session,**source):
    # Provisioning is already committed. Recover accounting separately instead
    # of asking a paid customer to activate an already active subscription again.
    try:return await credit_sale(session,**source)
    except Exception:
        import logging
        await session.rollback()
        logging.getLogger(__name__).exception('Seller accounting deferred to reconciliation')
        return None


async def reconcile_commissions():
    """Repair post-fulfilment interruptions; no payments or Telegram side effects."""
    from app.db.session import SessionFactory
    from sqlalchemy import or_
    async with SessionFactory() as session:
        rows=(await session.execute(select(ResellerOrderTerms.id,ResellerOrderTerms.order_id,ResellerOrderTerms.web_order_id)
            .outerjoin(ResellerCommission,ResellerCommission.terms_id==ResellerOrderTerms.id)
            .outerjoin(Order,Order.id==ResellerOrderTerms.order_id)
            .outerjoin(WebOrder,WebOrder.id==ResellerOrderTerms.web_order_id)
            .where(or_(
                (ResellerCommission.id.is_(None)) & (or_(Order.status=='APPLIED',WebOrder.status=='APPLIED')),
                (ResellerCommission.status=='CREDITED') & (or_(Order.status=='REFUNDED',WebOrder.status=='REFUNDED'))))
            .order_by(ResellerOrderTerms.id).limit(100))).all()
    for terms_id,order_id,web_order_id in rows:
        async with SessionFactory() as session:
            if order_id is not None:order=await session.get(Order,order_id);web_order=None
            else:order=None;web_order=await session.get(WebOrder,web_order_id)
            source=order if order is not None else web_order
            if source and source.status=='REFUNDED':
                row=await session.scalar(select(ResellerCommission).where(ResellerCommission.terms_id==terms_id).with_for_update())
                if row and row.status=='CREDITED':row.status='REVERSED';row.reversed_at=now();await session.commit()
            else:await credit_after_fulfilment(session,order=order,web_order=web_order)


async def reseller_accounting_loop():
    import asyncio,logging
    while True:
        try:await reconcile_commissions()
        except Exception:logging.getLogger(__name__).exception('Seller accounting reconciliation failed')
        await asyncio.sleep(30)


async def seller_sales_page(session,profile,page):
    from app.services.affiliate import affiliate_balance
    base=select(ResellerCommission,ResellerOrderTerms).join(ResellerOrderTerms,ResellerOrderTerms.id==ResellerCommission.terms_id).where(ResellerCommission.profile_id==profile.id)
    total=await session.scalar(select(func.count()).select_from(base.subquery()))
    from app.models.web_portal import WebCustomer
    from app.services.web_storefront import buyer_details
    base=base.add_columns(WebCustomer).outerjoin(WebOrder,WebOrder.id==ResellerOrderTerms.web_order_id).outerjoin(
        WebCustomer,WebCustomer.id==WebOrder.web_customer_id)
    rows=(await session.execute(base.order_by(ResellerCommission.id.desc()).offset(page*25).limit(25))).all()
    result=[]
    for commission,terms,customer in rows:
        buyer=await session.get(TelegramUser,terms.buyer_user_id) if terms.buyer_user_id else None
        result.append({'id':commission.id,'currency':commission.currency,'scale':commission.minor_scale,
            'gross':commission.gross_minor,'owner':commission.owner_minor,'seller':commission.seller_minor,
            'status':commission.status,'paid_at':commission.paid_at,'available_at':commission.available_at,
            'buyer':{'name':buyer.first_name or buyer.username or str(buyer.telegram_id),'username':buyer.username,'telegram_id':str(buyer.telegram_id)} if buyer else buyer_details(customer) if customer else None,
            'plan':terms.plan_snapshot.get('name'),'days':terms.plan_snapshot.get('duration_days')})
    balances=[]
    for currency in ('RUB','XTR'):
        balance=await affiliate_balance(session,referrer_user_id=profile.owner_user_id,currency=currency)
        balances.append({'currency':currency,'scale':balance.minor_scale,'earned':balance.earned_minor,
            'held':balance.hold_minor,'paid':balance.paid_minor,'reserved':balance.reserved_minor,'available':balance.available_minor})
    from sqlalchemy import or_
    pending=await session.scalar(select(func.count()).select_from(ResellerOrderTerms)
        .outerjoin(ResellerCommission,ResellerCommission.terms_id==ResellerOrderTerms.id)
        .outerjoin(Order,Order.id==ResellerOrderTerms.order_id).outerjoin(WebOrder,WebOrder.id==ResellerOrderTerms.web_order_id)
        .where(ResellerOrderTerms.profile_id==profile.id,ResellerCommission.id.is_(None),or_(Order.status=='APPLIED',WebOrder.status=='APPLIED')))
    return {'sales':result,'total':total or 0,'size':25,'page':page,'balances':balances,'pending_accounting':pending or 0}
