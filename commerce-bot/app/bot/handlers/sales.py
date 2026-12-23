from __future__ import annotations

from aiogram import F, Router
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup

from app.db.session import SessionFactory
from app.services.sales import set_marketing_preference
from app.services.users import upsert_telegram_user


router = Router()


@router.callback_query(F.data == "sales_optout")
async def sales_optout(callback: CallbackQuery):
    if not callback.from_user or not callback.message:
        return
    async with SessionFactory() as session:
        user = await upsert_telegram_user(session, callback.from_user)
        await set_marketing_preference(
            session,
            user.id,
            enabled=False,
            source="CAMPAIGN_OPTOUT",
        )
    await callback.answer("Рекламные сообщения отключены", show_alert=True)
    await callback.message.answer(
        "🚫 <b>Акции и рекламные рассылки отключены.</b>\n\n"
        "Сервисные уведомления о подписке, оплате и поддержке продолжат приходить. "
        "Вернуть акции можно в любой момент.",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="✅ Снова получать акции", callback_data="sales_optin")]
            ]
        ),
    )


@router.callback_query(F.data == "sales_optin")
async def sales_optin(callback: CallbackQuery):
    if not callback.from_user or not callback.message:
        return
    async with SessionFactory() as session:
        user = await upsert_telegram_user(session, callback.from_user)
        await set_marketing_preference(
            session,
            user.id,
            enabled=True,
            source="CLIENT_OPTIN",
        )
    await callback.answer("Акции снова включены", show_alert=True)
    await callback.message.edit_text(
        "✅ <b>Акции и персональные предложения снова включены.</b>\n\n"
        "Отказаться можно кнопкой в любом рекламном сообщении."
    )
