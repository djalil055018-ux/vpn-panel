import asyncio
from typing import Literal
from uuid import UUID
from fastapi import FastAPI, Header, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from app.db.session import SessionFactory
from app.models.reseller_cabinet import SellerSession, ResellerManagementAudit
from app.models.affiliate import ResellerProfile
from app.models.user import TelegramUser
from app.services.seller_auth import authorized_seller, cabinet_url, claim_challenge, create_challenge, now
from app.services.store_directory import account_summary, client_details, client_page, customer_ids
from app.web.store_directory import require_directory_key


class LoginRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    slug: str | None=Field(default=None,max_length=40)


class PollRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    id: str=Field(min_length=24,max_length=24,pattern=r'^[A-Za-z0-9_-]+$')


class PriceRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    price_rub: int=Field(ge=0,le=2_147_483_647,strict=True)
    price_stars: int=Field(ge=0,le=2_147_483_647,strict=True)
    version: int=Field(ge=0,le=2_147_483_647,strict=True)


class ShopRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    telegram_id: int=Field(gt=0,le=9_007_199_254_740_991,strict=True)
    name: str=Field(min_length=2,max_length=80)
    owner_account_id: UUID


class OwnerPriceRequest(PriceRequest):
    owner_account_id: UUID


class ShopStatusRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    status: Literal['ACTIVE','SUSPENDED']
    owner_account_id: UUID


def shop_json(profile):
    return {'id':profile.id,'name':profile.store_name,'slug':profile.slug,'status':profile.status,
            'cabinet_url':cabinet_url(profile.slug),'owner_share_bps':5000,'seller_share_bps':5000}


def register_seller_routes(app: FastAPI,bot,provider):
    from app.web.store_channels import register_channels
    from app.models.reseller_cabinet import SELLER_ACTIVE_STATUSES
    from app.models.store_channels import StoreChannel
    register_channels(app)
    from app.services.reseller_pricing import catalog_for_shop, update_shop_price, seller_sales_page
    bot_username=None

    async def public_shop(session,profile):
        nonlocal bot_username
        if profile.status not in SELLER_ACTIVE_STATUSES:
            return shop_json(profile)
        published=await session_for_shop(session,profile.id)
        if published:
            return {**shop_json(profile),'purchase_url':published}
        if bot_username is None:
            try:bot_username=(await asyncio.wait_for(bot.get_me(),timeout=5)).username
            except Exception:return shop_json(profile)
        return {**shop_json(profile),'purchase_url':f'https://t.me/{bot_username}?start=store_{profile.slug}'}

    async def session_for_shop(session,profile_id):
        from app.services.store_channels import USERNAME
        row=await session.get(StoreChannel,profile_id)
        if row and row.bot_status=='ACTIVE' and USERNAME.fullmatch(row.bot_username or ''):
            return 'https://t.me/'+row.bot_username
        return None

    @app.get('/api/internal/pauk/seller-admin/by-slug/{slug}',include_in_schema=False)
    async def admin_slug(slug: str,response: Response,x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        from app.services.seller_auth import SLUG
        if not SLUG.fullmatch(slug):raise HTTPException(404,'Магазин не найден')
        async with SessionFactory() as session:
            profile=await session.scalar(select(ResellerProfile).where(ResellerProfile.slug==slug))
            if not profile:raise HTTPException(404,'Магазин не найден')
            return {'shop':shop_json(profile)}

    @app.patch('/api/internal/pauk/seller-admin/{profile_id}/plans/{plan_id}',include_in_schema=False)
    async def admin_price(profile_id: int,plan_id: int,body: OwnerPriceRequest,response: Response,x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            profile=await session.scalar(select(ResellerProfile).where(ResellerProfile.id==profile_id).with_for_update())
            if not profile:raise HTTPException(404,'Магазин не найден')
            if profile.status=='ARCHIVED':raise HTTPException(409,'Магазин в архиве')
            await update_shop_price(session,profile,plan_id,body.price_rub,body.price_stars,body.version,
                owner_account_id=str(body.owner_account_id))
            return {'saved':True,'plans':await catalog_for_shop(session,profile),'actor':'owner'}

    @app.post('/api/internal/pauk/seller/login/challenge',include_in_schema=False)
    async def challenge(body: LoginRequest,response: Response,x_pauk_store_directory_key: str=Header(default=''),
                        x_pauk_seller_claim: str=Header(default=''),x_pauk_client: str=Header(default='')):
        nonlocal bot_username
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        if bot_username is None:
            try:bot_username=(await asyncio.wait_for(bot.get_me(),timeout=5)).username
            except Exception:raise HTTPException(503,'Telegram временно недоступен') from None
        async with SessionFactory() as session:
            row=await create_challenge(session,x_pauk_seller_claim,x_pauk_client,body.slug)
            return {'id':row.public_id,'expires_at':row.expires_at,'bot_url':f'https://t.me/{bot_username}?start=seller_{row.public_id}'}

    @app.post('/api/internal/pauk/seller/login/poll',include_in_schema=False)
    async def poll(body: PollRequest,response: Response,x_pauk_store_directory_key: str=Header(default=''),x_pauk_seller_claim: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            result=await claim_challenge(session,body.id,x_pauk_seller_claim)
            if result is None:return {'pending':True}
            token,profile=result
            return {'pending':False,'access_token':token,'shop':await public_shop(session,profile)}

    @app.get('/api/internal/pauk/seller/session',include_in_schema=False)
    async def identity(response: Response,slug: str | None=None,authorization: str | None=Header(default=None),x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            login,profile=await authorized_seller(session,authorization,slug=slug)
            return {'shop':await public_shop(session,profile),'expires_at':login.expires_at}

    @app.post('/api/internal/pauk/seller/logout',include_in_schema=False)
    async def logout(response: Response,authorization: str | None=Header(default=None),x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            login,_=await authorized_seller(session,authorization)
            login.revoked_at=now();await session.commit()
        return {'logged_out':True}

    @app.get('/api/internal/pauk/seller/clients',include_in_schema=False)
    async def clients(response: Response,page: int=Query(default=0,ge=0,le=10000),authorization: str | None=Header(default=None),x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            _,profile=await authorized_seller(session,authorization)
            rows,total=await client_page(session,profile,page,25,include_web=True)
            accounts,dates=await client_details(session,profile,customer_ids_on_page=[row.id for row in rows])
            limit=asyncio.Semaphore(8)
            async def summary(account):
                async with limit:
                    try:return await asyncio.wait_for(account_summary(provider,account),timeout=3)
                    except Exception:return {'account_id':str(account.remnawave_user_id),'name':account.remnawave_username,'status':None,'expires_at':None,'device_limit':None,'source':account.source}
            async def serialize(row):
                return {'id':row.id,'telegram_id':str(row.telegram_id) if row.telegram_id else None,'email':getattr(row,'email',None),'username':row.username,
                    'name':' '.join(part for part in (row.first_name,row.last_name) if part),
                    'referred_at':dates.get(row.id),'subscriptions':await asyncio.gather(*(summary(account) for account in accounts.get(row.id,[])))}
            try:result=await asyncio.wait_for(asyncio.gather(*(serialize(row) for row in rows)),timeout=7)
            except TimeoutError:raise HTTPException(503,'Не удалось загрузить подписки. Повторите позже') from None
            return {'clients':result,'total':total,'size':25,'page':page}

    @app.get('/api/internal/pauk/seller/plans',include_in_schema=False)
    async def plans(response: Response,authorization: str | None=Header(default=None),x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            _,profile=await authorized_seller(session,authorization)
            return {'shop':shop_json(profile),'plans':await catalog_for_shop(session,profile)}

    @app.patch('/api/internal/pauk/seller/plans/{plan_id}',include_in_schema=False)
    async def price(plan_id: int,body: PriceRequest,response: Response,authorization: str | None=Header(default=None),x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            _,profile=await authorized_seller(session,authorization)
            await update_shop_price(session,profile,plan_id,body.price_rub,body.price_stars,body.version)
            return {'saved':True,'plans':await catalog_for_shop(session,profile)}

    @app.get('/api/internal/pauk/seller/sales',include_in_schema=False)
    async def sales(response: Response,page: int=Query(default=0,ge=0,le=10000),authorization: str | None=Header(default=None),x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            _,profile=await authorized_seller(session,authorization)
            return await seller_sales_page(session,profile,page)

    @app.get('/api/internal/pauk/seller-admin/{profile_id}',include_in_schema=False)
    async def admin_shop(profile_id: int,response: Response,page: int=Query(default=0,ge=0,le=10000),x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            profile=await session.get(ResellerProfile,profile_id)
            if not profile:raise HTTPException(404,'Магазин не найден')
            owner=await session.get(TelegramUser,profile.owner_user_id)
            return {'shop':{**(await public_shop(session,profile)),'telegram_id':str(owner.telegram_id)},
                    'plans':await catalog_for_shop(session,profile),'report':await seller_sales_page(session,profile,page)}

    @app.post('/api/internal/pauk/seller-admin',include_in_schema=False)
    async def admin_create(body: ShopRequest,response: Response,x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        from app.services.affiliate import validate_store_name
        import secrets
        try:name=validate_store_name(body.name)
        except ValueError as error:raise HTTPException(422,str(error)) from None
        async with SessionFactory() as session:
            owner=await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id==body.telegram_id).with_for_update())
            if not owner:raise HTTPException(409,'Продавец должен сначала запустить вашего бота')
            profile=await session.scalar(select(ResellerProfile).where(ResellerProfile.owner_user_id==owner.id))
            if profile:raise HTTPException(409,'У этого продавца уже есть магазин')
            profile=ResellerProfile(owner_user_id=owner.id,store_name=name,slug='shop-'+secrets.token_hex(6),status='ACTIVE')
            session.add(profile);await session.flush()
            from app.models.store import StorePolicy
            session.add(StorePolicy(reseller_profile_id=profile.id,monthly_issue_limit=0,
                can_issue=False,can_extend=False,can_change_devices=False,manual_issuance_commission_enabled=False))
            session.add(ResellerManagementAudit(profile_id=profile.id,owner_account_id=str(body.owner_account_id),before_data={},
                after_data={'name':name,'status':'ACTIVE','owner_user_id':owner.id}))
            await session.commit()
            return {'shop':shop_json(profile)}

    @app.post('/api/internal/pauk/seller-admin/{profile_id}/status',include_in_schema=False)
    async def admin_status(profile_id: int,body: ShopStatusRequest,response: Response,x_pauk_store_directory_key: str=Header(default='')):
        require_directory_key(x_pauk_store_directory_key);response.headers['Cache-Control']='private, no-store'
        async with SessionFactory() as session:
            profile=await session.scalar(select(ResellerProfile).where(ResellerProfile.id==profile_id).with_for_update())
            if not profile:raise HTTPException(404,'Магазин не найден')
            if profile.status=='ARCHIVED':raise HTTPException(409,'Магазин в архиве')
            before={'status':profile.status};profile.status=body.status;profile.reviewed_at=now()
            if body.status=='ACTIVE':
                from app.models.store import StorePolicy
                policy=await session.scalar(select(StorePolicy).where(StorePolicy.reseller_profile_id==profile.id))
                if policy is None:session.add(StorePolicy(reseller_profile_id=profile.id,monthly_issue_limit=0,
                    can_issue=False,can_extend=False,can_change_devices=False,manual_issuance_commission_enabled=False))
            session.add(ResellerManagementAudit(profile_id=profile.id,owner_account_id=str(body.owner_account_id),
                before_data=before,after_data={'status':body.status}))
            if body.status=='SUSPENDED':
                from sqlalchemy import update
                await session.execute(update(SellerSession).where(SellerSession.profile_id==profile.id,
                    SellerSession.revoked_at.is_(None)).values(revoked_at=now()))
            await session.commit()
            return {'shop':shop_json(profile)}
