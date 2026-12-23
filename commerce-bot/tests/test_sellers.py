"""Synthetic database and fake providers only; never connect to production DB."""
import asyncio
from datetime import UTC,datetime,timedelta
from types import SimpleNamespace
from uuid import uuid4
import os,secrets
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI,HTTPException
from sqlalchemy import select,func
import app.models
from app.db.base import Base
from app.db.session import engine,SessionFactory
from app.models.affiliate import AffiliateSettings,ResellerProfile,AffiliateCommission,AffiliateWithdrawal
from app.models.commerce import Plan,Order,PaymentGateway
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.models.engagement import ReferralRelation
from app.models.reseller_cabinet import *
from app.models.web_portal import WebCustomer,WebIdentity,WebOrder
from app.models.web_checkout import WebCheckout
from app.services import reseller_pricing as pricing,seller_auth as auth,affiliate_report
from app.services.commerce import create_order,apply_paid_order
from app.services.customer_portal import customer_order
from app.services.affiliate import affiliate_balance,credit_affiliate_commission,customer_subscription_url,record_manual_payout
from app.services.store_directory import client_page,client_details
from app.services.web_checkout import apply_checkout
from app.web.seller import register_seller_routes

class Bot:
    async def get_me(self):return SimpleNamespace(username='fixture_bot')
    async def send_message(self,*a,**k):raise AssertionError('No Telegram sends in tests')

class Provider:
    durable_operations=True
    def __init__(self):self.users={};self.operations={};self.next_id=5000;self.created=[]
    def with_operation(self,key):return self
    def purchase_username(self,telegram_id,ref):return f'fixture-{telegram_id}-{ref}'
    async def get_user_by_username(self,name):return next((u for u in self.users.values() if u['username']==name),None)
    async def get_user(self,id):return self.users.get(id)
    async def create_paid_user(self,*,telegram_id,days,traffic_gb,device_limit,squad_uuids,order_ref):
        self.next_id+=1;id=self.next_id
        user={'id':id,'username':self.purchase_username(telegram_id,order_ref),'status':'ACTIVE','expireAt':(datetime.now(UTC)+timedelta(days=days)).isoformat(),'hwidDeviceLimit':device_limit,'trafficLimitBytes':traffic_gb*1024**3}
        self.users[id]=user;self.created.append((days,traffic_gb,device_limit,squad_uuids));return user
    async def create_web_paid_user(self,*,customer_ref,days,traffic_gb,device_limit,squad_uuids,order_ref):return await self.create_paid_user(telegram_id=999,days=days,traffic_gb=traffic_gb,device_limit=device_limit,squad_uuids=squad_uuids,order_ref=order_ref)
    async def extend_user(self,id,days):self.users[id]['expireAt']=(datetime.fromisoformat(self.users[id]['expireAt'])+timedelta(days=days)).isoformat();return self.users[id]
    async def update_user(self,id,**kw):self.users[id].update(kw);return self.users[id]

async def rejected(awaitable,code):
    try:await awaitable
    except HTTPException as error:assert error.status_code==code,(error.status_code,error.detail)
    else:raise AssertionError('Request unexpectedly allowed')

async def main():
    from app.core.config import get_settings, Settings
    database=urlsplit(os.environ['DATABASE_URL'])
    assert database.hostname=='fixture-db' and database.path=='/paukcommerce'
    assert os.geteuid()==10001
    assert get_settings().bot_name=='Фикстура $Brand # "магазин"'
    assert auth.cabinet_url()=='https://panel.fixture.invalid/seller'
    assert get_settings().web_portal_public_url=='https://bot.fixture.invalid'
    explicit=Settings(_env_file=None,BOT_TOKEN=os.environ['BOT_TOKEN'],DATABASE_URL=os.environ['DATABASE_URL'],PUBLIC_BASE_URL='https://bot.fixture.invalid',WEB_PORTAL_PUBLIC_URL='https://checkout.fixture.invalid')
    assert explicit.web_portal_public_url=='https://checkout.fixture.invalid'
    async with engine.begin() as c:await c.run_sync(Base.metadata.create_all)
    # A new seller gets only their configured group. Existing tariffs are never
    # rewritten by startup, including prices and later manual group changes.
    from app.services.commerce import seed_default_plans
    from sqlalchemy import delete
    configured_group=str(uuid4())
    get_settings().default_squad_uuids_raw=configured_group
    async with SessionFactory() as s:
        await seed_default_plans(s)
        seeded=(await s.scalars(select(Plan).order_by(Plan.id))).all()
        assert seeded and all(not p.is_active and p.squad_uuids==[configured_group] for p in seeded)
        seeded[0].price_rub=1234;seeded[0].squad_uuids=[str(uuid4())]
        changed_group=list(seeded[0].squad_uuids);await s.commit()
        await seed_default_plans(s);await s.refresh(seeded[0])
        assert seeded[0].price_rub==1234 and seeded[0].squad_uuids==changed_group
        assert await s.scalar(select(func.count()).select_from(Plan))==len(seeded)
        await s.execute(delete(Plan).where(Plan.id.in_([p.id for p in seeded])));await s.commit()
    get_settings().default_squad_uuids_raw=''
    provider=Provider()
    async with SessionFactory() as s:
        users=[TelegramUser(telegram_id=9_100_000_000+i,first_name=f'Fixture {i}') for i in range(5)]
        s.add_all(users);await s.flush();a,b,buyer,other,pending=users
        shops=[ResellerProfile(owner_user_id=a.id,store_name='Store A',slug='shop-a',status='ACTIVE'),ResellerProfile(owner_user_id=b.id,store_name='Store B',slug='shop-b',status='APPROVED'),ResellerProfile(owner_user_id=pending.id,store_name='Pending',slug='shop-p',status='PENDING')]
        s.add_all(shops)
        plan=Plan(name='Fixture 30',description='Fixture',duration_days=30,device_limit=2,traffic_limit_gb=50,price_rub=200,price_stars=100,squad_uuids=[str(uuid4())],is_active=True)
        s.add(plan);s.add(AffiliateSettings(id=1,enabled=True,platform_fee_bps=300,partner_share_bps=5000,hold_days=0,min_withdrawal_rub_minor=1,min_withdrawal_xtr_minor=1))
        s.add(PaymentGateway(code='YOOMONEY_RUB',display_name='Fixture',currency='RUB',is_active=True,requisites='41001000000000'))
        s.add(PaymentGateway(code='TELEGRAM_STARS',display_name='Fixture',currency='XTR',is_active=True))
        s.add(ReferralRelation(referrer_user_id=a.id,referred_user_id=buyer.id,source='fixture'))
        await s.commit();sa,sb,sp=shops;pid=plan.id;aid,bid,buyerid,otherid=[u.id for u in users[:4]]
        await pricing.update_shop_price(s,sa,pid,301,202,0)
        await pricing.update_shop_price(s,sb,pid,500,400,0)
        await rejected(pricing.update_shop_price(s,sa,pid,302,201,1),422)
        await rejected(pricing.update_shop_price(s,sa,pid,302,202,0),409)
        # Browser-bound login: wrong merchant, wrong browser, expiry, replay.
        claim=secrets.token_urlsafe(32);challenge=await auth.create_challenge(s,claim,'a'*64,sa.slug)
        assert await auth.claim_challenge(s,challenge.public_id,claim) is None
        await rejected(auth.confirm_challenge(s,challenge.public_id,b.telegram_id,confirmed=True),403)
        await rejected(auth.confirm_challenge(s,challenge.public_id,pending.telegram_id,confirmed=True),403)
        await auth.confirm_challenge(s,challenge.public_id,a.telegram_id,confirmed=True)
        await rejected(auth.claim_challenge(s,challenge.public_id,'b'*43),401)
        token,profile=await auth.claim_challenge(s,challenge.public_id,claim)
        await rejected(auth.claim_challenge(s,challenge.public_id,claim),409)
        assert (await auth.authorized_seller(s,'Bearer '+token))[1].id==sa.id
        await rejected(auth.authorized_seller(s,'Bearer '+token,slug=sb.slug),404)
        expired=await auth.create_challenge(s,secrets.token_urlsafe(32),'a'*64,sa.slug);expired.expires_at=datetime.now(UTC)-timedelta(seconds=1);await s.commit()
        await rejected(auth.confirm_challenge(s,expired.public_id,a.telegram_id,confirmed=True),404)
        # The same buyer shops in B without rewriting historical first inviter A.
        s.add(ResellerShoppingContext(user_id=buyerid,profile_id=sb.id,expires_at=datetime.now(UTC)+timedelta(hours=24)));await s.commit()
        order=await create_order(s,user=buyer,plan=plan,target_vpn_account_id=None,payment_method='YOOMONEY_RUB')
        assert order.amount==500 and await credit_affiliate_commission(s,order=order) is None
        assert await pricing.credit_sale(s,order=order) is None
        terms=await pricing.order_terms(s,order_id=order.id);assert terms.profile_id==sb.id and terms.plan_snapshot['device_limit']==2
        # Changing prices and plans after an invoice leaves this invoice frozen.
        await pricing.update_shop_price(s,sb,pid,900,600,1)
        plan.device_limit=99;plan.duration_days=365;plan.traffic_limit_gb=999;await s.commit()
        order.status='PAID';order.paid_at=datetime.now(UTC);await s.commit()
        result=await apply_paid_order(s,order=order,remnawave=provider)
        await s.refresh(order)
        assert result['hwidDeviceLimit']==2 and provider.created[-1][:3]==(30,50,2)
        await pricing.credit_sale(s,order=order);await credit_affiliate_commission(s,order=order)
        ledger=await s.scalar(select(ResellerCommission).where(ResellerCommission.terms_id==terms.id))
        assert (ledger.gross_minor,ledger.owner_minor,ledger.seller_minor)==(50000,25000,25000)
        assert not await s.scalar(select(AffiliateCommission.id).where(AffiliateCommission.order_id==order.id))
        account=await s.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id==result['id']))
        assert (await pricing.shop_for_purchase(s,buyerid,account.id)).id==sb.id
        context=await s.get(ResellerShoppingContext,buyerid);context.profile_id=sa.id;await s.commit()
        renewal=await create_order(s,user=buyer,plan=plan,target_vpn_account_id=account.id,payment_method='YOOMONEY_RUB')
        assert renewal.amount==900 and (await pricing.order_terms(s,order_id=renewal.id)).profile_id==sb.id
        link=await customer_subscription_url(s,telegram_user_id=buyerid,account=account,upstream_url='https://panel.fixture/sub/'+'x'*40)
        assert '/s/' in link and 'Store%20B' in link
        _,ca=await client_details(s,sa,customer_ids_on_page=[buyerid]);accounts_a,_=await client_details(s,sa,customer_ids_on_page=[buyerid]);accounts_b,_=await client_details(s,sb,customer_ids_on_page=[buyerid])
        assert account.id not in [v.id for v in accounts_a.get(buyerid,[])] and account.id in [v.id for v in accounts_b[buyerid]]
        # Prices and pending order deduplication are separated per merchant.
        first=await customer_order(s,user=buyer,plan_id=pid,account_id=None,gateway_code='YOOMONEY_RUB',request_key=str(uuid4()),provider=provider)
        assert first.amount==301
        context.profile_id=sb.id;await s.commit()
        second=await customer_order(s,user=buyer,plan_id=pid,account_id=None,gateway_code='YOOMONEY_RUB',request_key=str(uuid4()),provider=provider)
        assert second.id!=first.id and second.amount==900
        # Concurrent bookkeeping retries create one ledger entry.
        async def again():
            async with SessionFactory() as q:return await pricing.credit_sale(q,order=await q.get(Order,order.id))
        await asyncio.gather(again(),again())
        assert await s.scalar(select(func.count()).select_from(ResellerCommission))==1
        # Web checkout for a linked Telegram client is attributed and visible too.
        web=WebCustomer(public_id=str(uuid4()),access_token_hash=secrets.token_hex(32),telegram_user_id=buyerid)
        s.add(web);await s.flush();s.add(WebIdentity(web_customer_id=web.id,telegram_user_id=buyerid,email_normalized='fixture@example.invalid'));await s.commit()
        web_order=WebOrder(public_id='fixture_web_'+secrets.token_hex(6),web_customer_id=web.id,plan_id=pid,amount=301,currency='RUB',status='PAID',paid_at=datetime.now(UTC),provider_operation_id='fixture-paid')
        s.add(web_order);await s.flush();s.add(WebCheckout(order_id=web_order.id,request_hash='f'*64,plan_name='Fixture web',duration_days=30,traffic_gb=10,device_limit=2,squads=[str(uuid4())],target_kind='new'))
        await pricing.capture_terms(s,profile=sa,plan=plan,buyer_user_id=buyerid,web_order_id=web_order.id);await s.commit()
        await apply_checkout(web_order.id,provider)
        await s.refresh(web_order)
        web_terms=await pricing.order_terms(s,web_order_id=web_order.id)
        web_credit=await s.scalar(select(ResellerCommission).where(ResellerCommission.terms_id==web_terms.id))
        assert (web_credit.owner_minor,web_credit.seller_minor)==(15050,15050)
        web_account=await s.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id==web_order.applied_remnawave_user_id))
        assert web_account and (await pricing.shop_for_purchase(s,buyerid,web_account.id)).id==sa.id
        balance=await affiliate_balance(s,referrer_user_id=bid,currency='RUB');assert balance.available_minor==25000
        # Existing manual payouts consume exactly the combined seller balance.
        payout_key=str(uuid4());owner_uuid=str(uuid4())
        payout=await record_manual_payout(s,partner_id=bid,currency='RUB',amount_minor=10000,request_id=payout_key,owner_account_id=owner_uuid)
        assert await record_manual_payout(s,partner_id=bid,currency='RUB',amount_minor=10000,request_id=payout_key,owner_account_id=owner_uuid)==payout
        balance=await affiliate_balance(s,referrer_user_id=bid,currency='RUB');assert (balance.paid_minor,balance.available_minor)==(10000,15000)
        rows,_=await affiliate_report.balances(s,0,20,bid);assert rows[0]['available']==15000
        rows,_=await affiliate_report.payments(s,0,20,bid);assert len(rows)==1 and rows[0]['commission']==25000
        # Legacy ordinary referral formula and records remain unchanged.
        plain=Order(public_id='fixture-legacy',telegram_user_id=buyerid,plan_id=pid,payment_method='YOOMONEY_RUB',currency='RUB',amount=100,status='APPLIED',paid_at=datetime.now(UTC))
        s.add(plain);await s.commit();old=await credit_affiliate_commission(s,order=plain);assert old.commission_minor==4850
        # A 50% Stars promo on 202 rounds down from 101 to 100; no fractional liability.
        from app.models.engagement import PromoCode,PromoActivation,PromoOrderUsage
        context=await s.get(ResellerShoppingContext,buyerid);context.profile_id=sa.id
        promo=PromoCode(code='FIXTURE-HALF',reward_type='DISCOUNT',reward_value=50,is_active=True)
        s.add(promo);await s.flush();s.add(PromoActivation(promo_code_id=promo.id,telegram_user_id=buyerid,status='AVAILABLE'));await s.commit()
        stars=await create_order(s,user=buyer,plan=plan,target_vpn_account_id=None,payment_method='TELEGRAM_STARS')
        assert stars.amount==100
        stars.status='PAID';stars.paid_at=datetime.now(UTC);await s.commit()
        # A transient bookkeeping error cannot mark fulfilled VPN access as failed.
        real_credit=pricing.credit_sale
        async def outage(*args,**kw):raise RuntimeError('synthetic accounting outage')
        pricing.credit_sale=outage
        stars_id=stars.id
        await apply_paid_order(s,order=stars,remnawave=provider)
        pricing.credit_sale=real_credit
        await s.refresh(stars);assert stars.status=='APPLIED'
        await s.commit()
        await pricing.reconcile_commissions()
        stars_terms=await pricing.order_terms(s,order_id=stars_id)
        stars_credit=await s.scalar(select(ResellerCommission).where(ResellerCommission.terms_id==stars_terms.id))
        assert (stars_credit.gross_minor,stars_credit.owner_minor,stars_credit.seller_minor)==(100,50,50)
        assert stars_credit.available_at<=datetime.now(UTC)
        await rejected(pricing.checkout_shop(s,otherid,native_target={'bot_id':result['id']}),409)
        # Authenticated buyer API quotes follow the chosen subscription's shop.
        from app.models.web_portal import WebCustomerSession
        from app.services.web_auth import hash_access_token
        customer_token=secrets.token_urlsafe(32)
        s.add(WebCustomerSession(web_customer_id=web.id,token_hash=hash_access_token(customer_token),expires_at=datetime.now(UTC)+timedelta(hours=1)))
        await s.commit()
        from app.services.web_auth import sync_web_telegram_accounts
        await sync_web_telegram_accounts(s,customer=web,telegram_user=buyer)
    from app.core.config import get_settings
    get_settings().yoomoney_notification_secret='fixture-only'
    customer_app=FastAPI()
    from app.web.customer import register_customer_routes
    from app.web.email_customer import register_email_customer_routes
    register_customer_routes(customer_app,Bot(),provider);register_email_customer_routes(customer_app,provider)
    ch={'X-Pauk-Bridge':os.environ['CUSTOMER_PORTAL_BRIDGE_SECRET'],'Authorization':'Bearer '+customer_token}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=customer_app),base_url='https://fixture') as c:
        for prefix in ['customer','email']:
            response=await c.get('/api/web/'+prefix+'/overview',headers=ch)
            assert response.status_code==200,response.text
            value=response.json();assert value['plans'][0]['rub']==301
            b_account=next(v for v in value['subscriptions'] if v['name']==result['username'])
            assert b_account['renewal_plans'][0]['rub']==900 and b_account['shop_name']=='Store B'
        response=await c.post('/api/web/email/orders',headers=ch,json={'plan_id':pid,'account_id':None,'gateway':'YOOMONEY_RUB','request_key':str(uuid4())})
        assert response.status_code==200,response.text
        assert response.json()['order']['amount']==301
    app=FastAPI();register_seller_routes(app,Bot(),provider)
    key={'X-Pauk-Store-Directory-Key':os.environ['PAUK_STORE_DIRECTORY_KEY']}
    headers={**key,'Authorization':'Bearer '+token}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://fixture') as c:
        assert (await c.get('/api/internal/pauk/seller/clients')).status_code==404
        assert (await c.get('/api/internal/pauk/seller/clients',headers=key)).status_code==401
        assert (await c.get('/api/internal/pauk/seller/session?slug=shop-b',headers=headers)).status_code==404
        clients=(await c.get('/api/internal/pauk/seller/clients?store='+str(sb.id),headers=headers)).json()
        assert all(v['account_id']!=str(result['id']) for row in clients['clients'] for v in row['subscriptions'])
        assert (await c.patch('/api/internal/pauk/seller/plans/'+str(pid),headers=headers,json={'price_rub':1,'price_stars':2,'version':1,'profile_id':sb.id})).status_code==422
        assert (await c.post('/api/internal/pauk/seller-admin/'+str(sa.id)+'/status',headers=key,json={'status':'SUSPENDED','owner_account_id':str(uuid4())})).status_code==200
        assert (await c.get('/api/internal/pauk/seller/clients',headers=headers)).status_code==401
    async with SessionFactory() as s:
        owned=await s.get(VpnAccount,web_account.id)
        raw='https://panel.fixture/sub/'+'p'*40
        assert await customer_subscription_url(s,telegram_user_id=buyerid,account=owned,upstream_url=raw)==raw
    # Owner access never creates or borrows a merchant session.
    actor=str(uuid4())
    async with SessionFactory() as s:
        before_sessions=await s.scalar(select(func.count()).select_from(SellerSession))
        before_vendor_audit=await s.scalar(select(func.count()).select_from(ResellerPriceAudit))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://fixture') as c:
        path='/api/internal/pauk/seller-admin/'+str(sa.id)+'/plans/'+str(pid)
        body={'price_rub':777,'price_stars':444,'version':1,'owner_account_id':actor}
        assert (await c.patch(path,json=body)).status_code==404
        assert (await c.get('/api/internal/pauk/seller-admin/by-slug/shop-a',headers=key)).json()['shop']['id']==sa.id
        assert (await c.get('/api/internal/pauk/seller-admin/by-slug/absent',headers=key)).status_code==404
        assert (await c.patch(path,headers=key,json=body)).status_code==200
        assert (await c.patch(path,headers=key,json=body)).status_code==409
        # The seller endpoint forbids forging an owner actor.
        assert (await c.patch('/api/internal/pauk/seller/plans/'+str(pid),headers=headers,json=body)).status_code==422
    async with SessionFactory() as s:
        audit=await s.scalar(select(ResellerOwnerPriceAudit))
        assert audit.owner_account_id==actor and audit.profile_id==sa.id and audit.after_data['rub']==777
        assert await s.scalar(select(func.count()).select_from(ResellerOwnerPriceAudit))==1
        assert await s.scalar(select(func.count()).select_from(ResellerPriceAudit))==before_vendor_audit
        assert await s.scalar(select(func.count()).select_from(SellerSession))==before_sessions
        assert (await s.get(ResellerPlanPrice,(sb.id,pid))).price_rub==900
    # Refunds reverse future entitlement; repair can run repeatedly.
    async with SessionFactory() as s:
        order=await s.get(Order,order.id);order.status='REFUNDED';await s.commit()
    await pricing.reconcile_commissions();await pricing.reconcile_commissions()
    async with SessionFactory() as s:
        ledger=await s.get(ResellerCommission,ledger.id);assert ledger.status=='REVERSED'
        assert (await affiliate_balance(s,referrer_user_id=bid,currency='RUB')).available_minor==0
        profile=await s.get(ResellerProfile,sa.id);profile.status='ACTIVE';await s.commit()
    # The shop entry is persistent for a new customer, without rewriting an inviter.
    get_settings().remnawave_base_url='https://provider.fixture.invalid'
    get_settings().remnawave_api_token='fixture-only'
    from app.bot.handlers import common
    async def welcome(message):return None
    common.start=welcome
    from app.bot.handlers.seller_login import store_entry
    from aiogram.types import User
    class Message:
        text='/start store_shop-b'
        chat=SimpleNamespace(type='private')
        from_user=User(id=9_200_000_000,first_name='New fixture',is_bot=False)
        async def answer(self,*args,**kwargs):return None
    message=Message();await store_entry(message)
    message.text='/start store_shop-a';await store_entry(message)
    async with SessionFactory() as s:
        new_user=await s.scalar(select(TelegramUser).where(TelegramUser.telegram_id==message.from_user.id))
        relation=await s.scalar(select(ReferralRelation).where(ReferralRelation.referred_user_id==new_user.id))
        assert relation.referrer_user_id==bid
        assert (await s.get(ResellerShoppingContext,new_user.id)).profile_id==sa.id
    # Actual ASGI routes: changing unsigned forwarding headers cannot bypass the
    # shared peer's request budget. A configured proxy can identify distinct IPs.
    from app.web.yoomoney import create_web_app
    web=create_web_app(Bot(),provider)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=web),base_url='https://bot.fixture.invalid') as c:
        for i in range(20):
            response=await c.post('/api/web/session',headers={'x-forwarded-for':f'203.0.113.{i+1}','cf-connecting-ip':f'203.0.113.{i+1}','x-pauk-client':str(i).zfill(64)})
            assert response.status_code==200,response.status_code
        assert (await c.post('/api/web/session',headers={'x-forwarded-for':'198.51.100.199'})).status_code==429
        for i in range(3):
            response=await c.post('/api/web/session',headers={'x-pauk-proxy-secret':os.environ['WEB_PROXY_SECRET'],'x-pauk-client-ip':f'198.51.100.{i+1}'})
            assert response.status_code==200,response.status_code
    await engine.dispose()
    print('PASS owner access/audit/isolation and seller auth browser binding, wrong merchant, replay, expiry, status revocation, two shops/shared buyer, private client lists, frozen invoices/limits, gross 50/50, concurrent ledger, website attribution, renewals, pending dedup, combined balance/payout idempotency, legacy commissions, refund repair; no real payments/messages')

asyncio.run(main())
