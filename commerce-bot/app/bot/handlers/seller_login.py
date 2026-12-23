from datetime import timedelta
from html import escape
from urllib.parse import urlsplit
from app.core.config import get_settings
from aiogram import F, Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from fastapi import HTTPException
from sqlalchemy import select

from app.db.session import SessionFactory
from app.models.affiliate import ResellerProfile
from app.models.user import TelegramUser
from app.models.engagement import ReferralRelation
from app.models.reseller_cabinet import ResellerShoppingContext, SELLER_ACTIVE_STATUSES
from app.services.seller_auth import cabinet_url, confirm_challenge, now, profile_for_telegram
from app.services.seller_lifecycle import is_active_seller, locked_profile
from app.services.users import upsert_telegram_user

router=Router()


@router.message(Command('seller'))
async def seller_cabinet(message: Message):
    if message.chat.type!='private' or not message.from_user:return
    async with SessionFactory() as session:
        profile=await profile_for_telegram(session,message.from_user.id)
        if profile is None:
            await message.answer('Кабинет доступен одобренным продавцам. Обратитесь к владельцу VPN.');return
        url=cabinet_url(profile.slug)
    await message.answer('🏪 Ваш кабинет продавца: цены, клиенты и подписки.',reply_markup=InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text='Открыть кабинет',url=url)]]))


@router.message(F.text.regexp(r'^/start(?:@[A-Za-z0-9_]+)?\s+seller_[A-Za-z0-9_-]{24}$'))
async def seller_login_start(message: Message):
    if message.chat.type!='private' or not message.from_user:return
    public_id=message.text.split(maxsplit=1)[1][len('seller_'):]
    try:
        async with SessionFactory() as session:
            profile=await confirm_challenge(session,public_id,message.from_user.id)
            name=profile.store_name
        await message.answer(f'Вход в кабинет магазина <b>{escape(name)}</b> на {escape(urlsplit(cabinet_url()).netloc)}.\n\n'
            'Подтвердите вход, если только что начали его в своём браузере.',
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[[
                InlineKeyboardButton(text='Подтвердить вход',callback_data='seller_auth:'+public_id)]]))
    except HTTPException as error:await message.answer(str(error.detail))


@router.callback_query(F.data.regexp(r'^seller_auth:[A-Za-z0-9_-]{24}$'))
async def seller_login_confirm(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type!='private' or not callback.from_user:return
    public_id=callback.data.split(':',1)[1]
    try:
        async with SessionFactory() as session:
            await confirm_challenge(session,public_id,callback.from_user.id,confirmed=True)
        await callback.message.edit_text('Вход подтверждён. Вернитесь в ту вкладку браузера, где вы начали вход.')
        await callback.answer()
    except HTTPException as error:await callback.answer(str(error.detail),show_alert=True)


@router.message(F.text.regexp(r'^/start(?:@[A-Za-z0-9_]+)?\s+store_[A-Za-z0-9_-]{1,40}$'))
async def store_entry(message: Message):
    if message.chat.type!='private' or not message.from_user:return
    slug=message.text.split(maxsplit=1)[1][len('store_'):]
    async with SessionFactory() as session:
        profile=await session.scalar(select(ResellerProfile).where(ResellerProfile.slug==slug,ResellerProfile.status.in_(SELLER_ACTIVE_STATUSES)))
        if profile is None:
            await message.answer('Этот магазин сейчас недоступен. Обратитесь к продавцу.');return
        existing=await session.scalar(select(TelegramUser.id).where(TelegramUser.telegram_id==message.from_user.id))
        user=await upsert_telegram_user(session,message.from_user)
        profile=await locked_profile(session,profile.id)
        if not is_active_seller(profile) or profile.slug!=slug:
            await message.answer('Этот магазин сейчас недоступен.');return
        if existing is None and user.id!=profile.owner_user_id:
            session.add(ReferralRelation(referrer_user_id=profile.owner_user_id,referred_user_id=user.id,source='store'))
        context=await session.get(ResellerShoppingContext,user.id)
        if context is None:
            context=ResellerShoppingContext(user_id=user.id,profile_id=profile.id,expires_at=now()+timedelta(hours=24));session.add(context)
        else:context.profile_id=profile.id;context.expires_at=now()+timedelta(hours=24)
        await session.commit();name=profile.store_name
    from app.bot.handlers.common import start
    await start(message)
    await message.answer(f'🏪 <b>{escape(name)}</b>\n\nВыберите тариф магазина. Оплата проходит через бота {escape(get_settings().bot_name)}. '
        'После оплаты подписка появится у вас в боте и личном кабинете.',
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[
            InlineKeyboardButton(text='Выбрать тариф',callback_data='buy')],
            [InlineKeyboardButton(text='Мои подписки',callback_data='my_subscriptions')]]))
