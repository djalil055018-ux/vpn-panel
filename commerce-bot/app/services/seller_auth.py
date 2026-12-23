from datetime import UTC, datetime, timedelta
import hashlib
import hmac
import re
import secrets

from fastapi import HTTPException
from sqlalchemy import func, select

from app.core.config import get_settings
from app.services.public_urls import seller_origin
from app.models.affiliate import ResellerProfile
from app.models.reseller_cabinet import SellerLoginChallenge, SellerSession, SELLER_ACTIVE_STATUSES
from app.models.user import TelegramUser
from app.services.web_access import telegram_access_suspended
from app.services.seller_lifecycle import locked_profile, is_active_seller

TOKEN=re.compile(r'^[A-Za-z0-9_-]{32,128}$')
SLUG=re.compile(r'^[A-Za-z0-9_-]{1,40}$')


def digest(value):return hashlib.sha256(value.encode()).hexdigest()
def now():return datetime.now(UTC)


def cabinet_url(slug=''):
    settings=get_settings()
    return seller_origin(settings)+'/seller'+('/'+slug if slug and SLUG.fullmatch(slug) else '')


async def create_challenge(session,claim,client_key,slug=None):
    if not TOKEN.fullmatch(claim) or not re.fullmatch(r'[0-9a-f]{64}',client_key) or (slug and not SLUG.fullmatch(slug)):
        raise HTTPException(422,'Некорректный запрос входа')
    recent=await session.scalar(select(func.count()).select_from(SellerLoginChallenge).where(
        SellerLoginChallenge.client_key==client_key,SellerLoginChallenge.created_at>now()-timedelta(minutes=10)))
    if recent>=20:raise HTTPException(429,'Повторите вход через несколько минут')
    challenge=SellerLoginChallenge(public_id=secrets.token_urlsafe(18),claim_hash=digest(claim),client_key=client_key,
        expected_slug=slug or None,expires_at=now()+timedelta(minutes=5))
    session.add(challenge);await session.commit()
    return challenge


async def profile_for_telegram(session,telegram_id):
    profile=await session.scalar(select(ResellerProfile).join(TelegramUser,TelegramUser.id==ResellerProfile.owner_user_id)
        .where(TelegramUser.telegram_id==telegram_id,ResellerProfile.status.in_(SELLER_ACTIVE_STATUSES)))
    if profile is not None and await telegram_access_suspended(session,profile.owner_user_id):return None
    return profile


async def confirm_challenge(session,public_id,telegram_id,*,confirmed=False):
    profile=await profile_for_telegram(session,telegram_id)
    if profile is not None:profile=await locked_profile(session,profile.id)
    if not is_active_seller(profile):raise HTTPException(403,'Кабинет доступен только одобренному продавцу')
    challenge=await session.scalar(select(SellerLoginChallenge).where(SellerLoginChallenge.public_id==public_id).with_for_update())
    if not challenge or challenge.expires_at<=now() or challenge.consumed_at:
        raise HTTPException(404,'Запрос входа устарел. Начните вход в браузере заново')
    if challenge.expected_slug and challenge.expected_slug!=profile.slug:
        raise HTTPException(403,'Это кабинет другого продавца')
    if challenge.profile_id is not None and (challenge.profile_id!=profile.id or challenge.owner_user_id!=profile.owner_user_id):
        raise HTTPException(403,'Запрос входа уже подтверждён другим аккаунтом')
    if confirmed:
        challenge.profile_id=profile.id;challenge.owner_user_id=profile.owner_user_id;challenge.confirmed_at=now()
        await session.commit()
    return profile


async def claim_challenge(session,public_id,claim):
    if not TOKEN.fullmatch(claim):raise HTTPException(401,'Начните вход заново')
    # Lock profile before challenge, in the same order used by archiving.
    profile_id=await session.scalar(select(SellerLoginChallenge.profile_id).where(SellerLoginChallenge.public_id==public_id))
    profile=await locked_profile(session,profile_id) if profile_id else None
    challenge=await session.scalar(select(SellerLoginChallenge).where(SellerLoginChallenge.public_id==public_id)
        .with_for_update().execution_options(populate_existing=True))
    if not challenge or not hmac.compare_digest(challenge.claim_hash,digest(claim)) or challenge.expires_at<=now():
        raise HTTPException(401,'Запрос входа недействителен или устарел')
    if challenge.consumed_at:raise HTTPException(409,'Запрос входа уже использован')
    if not challenge.confirmed_at or profile_id is None:return None
    if not is_active_seller(profile) or challenge.profile_id!=profile.id or profile.owner_user_id!=challenge.owner_user_id:
        raise HTTPException(403,'Доступ продавца приостановлен')
    if await telegram_access_suspended(session,profile.owner_user_id):raise HTTPException(403,'Доступ продавца приостановлен')
    token=secrets.token_urlsafe(48)
    session.add(SellerSession(token_hash=digest(token),profile_id=profile.id,owner_user_id=profile.owner_user_id,
        expires_at=now()+timedelta(hours=12)))
    challenge.consumed_at=now();await session.commit()
    return token,profile


async def authorized_seller(session,authorization,*,slug=None):
    token=authorization[7:] if authorization and authorization.startswith('Bearer ') else ''
    if not TOKEN.fullmatch(token):raise HTTPException(401,'Войдите в кабинет продавца')
    identity=await session.get(SellerSession,digest(token))
    if not identity or identity.revoked_at or identity.expires_at<=now():raise HTTPException(401,'Войдите в кабинет продавца')
    profile=await session.get(ResellerProfile,identity.profile_id)
    if not profile or profile.status not in SELLER_ACTIVE_STATUSES or profile.owner_user_id!=identity.owner_user_id:
        raise HTTPException(403,'Доступ продавца приостановлен')
    if await telegram_access_suspended(session,identity.owner_user_id):raise HTTPException(403,'Доступ продавца приостановлен')
    if slug and slug!=profile.slug:raise HTTPException(404,'Кабинет не найден')
    return identity,profile
