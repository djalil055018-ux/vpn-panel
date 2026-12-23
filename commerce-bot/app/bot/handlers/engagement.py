from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

from html import escape

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.affiliate import AffiliateCommission, AffiliateSettings, ResellerProfile
from app.models.user import TelegramUser
from app.services.engagement import (
    activate_promo,
    claim_pending_referral_rewards,
    get_or_create_referral_code,
    referral_stats,
)
from app.services.affiliate import (
    affiliate_balance,
    create_or_update_reseller_profile,
    ensure_affiliate_defaults,
    format_minor,
    request_full_withdrawal,
)
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.users import upsert_telegram_user

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


class PromoInput(StatesGroup):
    code = State()


class ResellerInput(StatesGroup):
    store_name = State()


@router.callback_query(F.data == "promo_enter")
async def promo_enter(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user:
        return
    await state.set_state(PromoInput.code)
    await callback.message.edit_text(
        "🎟 <b>Промокод</b>\n\n"
        "Введите промокод одним сообщением.\n\n"
        "Промокод может дать дополнительные дни VPN или скидку на следующий заказ.\n\n"
        "/cancel — отмена"
    )
    await callback.answer()


@router.message(PromoInput.code)
async def promo_code_value(message: Message, state: FSMContext):
    if not message.from_user:
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear()
        await message.answer("Активация промокода отменена.")
        return
    if not raw:
        await message.answer("Введите промокод или /cancel.")
        return

    async with SessionFactory() as session:
        user = await upsert_telegram_user(session, message.from_user)
        try:
            _, _, result_text = await activate_promo(
                session,
                user=user,
                raw_code=raw,
                remnawave=remnawave,
            )
        except ValueError as exc:
            await message.answer(f"❌ {escape(str(exc))}\n\nПопробуйте другой код или /cancel.")
            return
        except RemnawaveError as exc:
            await message.answer(
                "⚠️ Промокод найден, но Remnawave сейчас не смог применить бонус. "
                f"Попробуйте позже.\n\n<code>{escape(str(exc)[:300])}</code>"
            )
            return
    await state.clear()
    await message.answer(
        f"🎟 <b>Промокод активирован</b>\n\n{result_text}",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")]]
        ),
    )


@router.callback_query(F.data == "referral")
async def referral(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        user = await session.scalar(
            select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id)
        )
        if user is None:
            user = await upsert_telegram_user(session, callback.from_user)
        cfg = await session.get(AffiliateSettings, 1)
        if cfg is None:
            cfg = await ensure_affiliate_defaults(session)
        code = await get_or_create_referral_code(session, user)
        invited, _, legacy_pending = await referral_stats(session, user)
        earned_orders = int(
            await session.scalar(
                select(func.count()).select_from(AffiliateCommission).where(
                    AffiliateCommission.referrer_user_id == user.id,
                    AffiliateCommission.status == "CREDITED",
                )
            )
            or 0
        )
        rub = await affiliate_balance(session, referrer_user_id=user.id, currency="RUB")
        xtr = await affiliate_balance(session, referrer_user_id=user.id, currency="XTR")
        reseller = await session.scalar(
            select(ResellerProfile).where(ResellerProfile.owner_user_id == user.id)
        )
    if cfg and not cfg.enabled:
        await callback.answer("Реферальная программа сейчас отключена.", show_alert=True)
        return

    if reseller and reseller.status == "ARCHIVED":
        invitation = "Магазин в архиве. Ссылка для приглашений отключена. Прежние начисления и выплаты сохранены.\n\n"
    else:
        me = await callback.bot.get_me()
        invite_link = f"https://t.me/{me.username}?start=ref_{code.code}"
        invitation = (
            "Вы получаете <b>50% от чистой суммы</b> каждой покупки приглашённого клиента — "
            "первой и всех последующих. Перед расчётом вычитается комиссия <b>3%</b>.\n"
            "<blockquote>Например: покупка 200 ₽ → комиссия 6 ₽ → чистая сумма 194 ₽ → вам 97 ₽.</blockquote>\n"
            f"Ваш код: <code>{escape(code.code)}</code>\n"
            f"Ссылка: <code>{escape(invite_link)}</code>\n\n"
        )
    rows = [
        [InlineKeyboardButton(text="💳 Вывести рубли", callback_data="affiliate_withdraw:RUB")],
        [InlineKeyboardButton(text="⭐ Вывести Stars", callback_data="affiliate_withdraw:XTR")],
        [InlineKeyboardButton(
            text=("🏪 Мой магазин" if reseller else "🏪 Продавать под своим названием"),
            callback_data="reseller_profile",
        )],
    ]
    if legacy_pending:
        rows.append([InlineKeyboardButton(
            text=f"🎁 Забрать старые бонусные дни ({legacy_pending})",
            callback_data="referral_claim",
        )])
    rows.append([InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")])
    await callback.message.edit_text(
        "🤝 <b>Партнёрская программа</b>\n\n"
        f"{invitation}"
        f"Приглашено: <b>{invited}</b>\n"
        f"Оплаченных заказов с доходом: <b>{earned_orders}</b>\n"
        f"Доступно: <b>{format_minor(rub.available_minor, 'RUB', rub.minor_scale)}</b> · "
        f"<b>{format_minor(xtr.available_minor, 'XTR', xtr.minor_scale)}</b>\n"
        f"На безопасной задержке: <b>{format_minor(rub.hold_minor, 'RUB', rub.minor_scale)}</b> · "
        f"<b>{format_minor(xtr.hold_minor, 'XTR', xtr.minor_scale)}</b>\n\n"
        f"Начисления становятся доступны через <b>{cfg.hold_days} дн.</b>. Валюты учитываются отдельно.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("affiliate_withdraw:"))
async def affiliate_withdraw(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    currency = callback.data.split(":", 1)[1].upper()
    if currency not in {"RUB", "XTR"}:
        return
    async with SessionFactory() as session:
        user = await session.scalar(
            select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id)
        )
        if user is None:
            await callback.answer("Клиент не найден.", show_alert=True)
            return
        try:
            withdrawal = await request_full_withdrawal(
                session,
                referrer_user_id=user.id,
                currency=currency,
            )
        except ValueError as exc:
            await callback.answer(str(exc)[:190], show_alert=True)
            return
    amount = format_minor(withdrawal.amount_minor, currency, withdrawal.minor_scale)
    for admin_id in settings.admin_ids:
        try:
            await callback.bot.send_message(
                admin_id,
                "💸 <b>Новая заявка партнёра</b>\n\n"
                f"Заявка: <b>#{withdrawal.id}</b>\n"
                f"Клиент: <code>{callback.from_user.id}</code>\n"
                f"Сумма: <b>{amount}</b>\n\n"
                "Откройте раздел «Рефералы» в админ-панели.",
            )
        except Exception:
            pass
    await callback.message.edit_text(
        "✅ <b>Заявка на выплату создана</b>\n\n"
        f"Сумма: <b>{amount}</b>\n"
        "Администратор проверит начисления и свяжется с вами для ручной выплаты. "
        "Платёжные реквизиты бот не хранит.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⬅️ Партнёрская программа", callback_data="referral")]
        ]),
    )
    await callback.answer("Заявка создана")


@router.callback_query(F.data == "reseller_profile")
async def reseller_profile(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        user = await session.scalar(
            select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id)
        )
        profile = None if user is None else await session.scalar(
            select(ResellerProfile).where(ResellerProfile.owner_user_id == user.id)
        )
    status_names = {
        "PENDING": "🕓 ожидает проверки",
        "ACTIVE": "✅ одобрен",
        "SUSPENDED": "⛔ приостановлен",
        "REJECTED": "❌ отклонён",
    }
    if profile is None:
        text = (
            "🏪 <b>VPN под названием вашего магазина</b>\n\n"
            "Отдельный бот и отдельная панель не нужны. Клиенты переходят по вашей партнёрской ссылке, "
            "покупают VPN здесь, а в совместимом приложении профиль отображается под названием вашего магазина.\n\n"
            "Нажмите кнопку ниже и укажите название. Оно будет включено после проверки администратором."
        )
        button = "➕ Указать название магазина"
    else:
        text = (
            "🏪 <b>Ваш магазин</b>\n\n"
            f"Название: <b>{escape(profile.store_name)}</b>\n"
            f"Статус: <b>{status_names.get(profile.status, escape(profile.status))}</b>\n\n"
            "После одобрения клиенты, пришедшие по вашей партнёрской ссылке, получают подписку с этим названием. "
            "Смена названия требует повторной проверки."
        )
        button = "✏️ Изменить название"
    profile_rows = []
    if profile is not None and profile.status == "ARCHIVED":
        text = f"🏪 <b>{escape(profile.store_name)}</b> · в архиве\n\nПродажи и вход в кабинет закрыты. Начисления и выплаты сохранены."
    elif profile is not None and profile.status in {"ACTIVE", "APPROVED"}:
        profile_rows.append([InlineKeyboardButton(text="🏪 Открыть кабинет магазина", callback_data="store_cabinet")])
    if profile is None or profile.status != "ARCHIVED":
        profile_rows.append([InlineKeyboardButton(text=button, callback_data="reseller_name")])
    profile_rows.append([InlineKeyboardButton(text="⬅️ Партнёрская программа", callback_data="referral")])
    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(inline_keyboard=profile_rows),
    )
    await callback.answer()


@router.callback_query(F.data == "reseller_name")
async def reseller_name(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user:
        return
    await state.set_state(ResellerInput.store_name)
    await callback.message.edit_text(
        "🏪 <b>Название магазина</b>\n\n"
        "Введите название от 2 до 64 символов. Именно его клиент увидит как название VPN-профиля.\n\n"
        "/cancel — отмена"
    )
    await callback.answer()


@router.message(ResellerInput.store_name)
async def reseller_name_value(message: Message, state: FSMContext):
    if not message.from_user:
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear()
        await message.answer("Изменение названия отменено.")
        return
    async with SessionFactory() as session:
        user = await upsert_telegram_user(session, message.from_user)
        try:
            profile = await create_or_update_reseller_profile(
                session,
                owner=user,
                store_name=raw,
            )
        except ValueError as exc:
            await message.answer(f"❌ {escape(str(exc))}\n\nПопробуйте ещё раз или /cancel.")
            return
    await state.clear()
    for admin_id in settings.admin_ids:
        try:
            await message.bot.send_message(
                admin_id,
                "🏪 <b>Заявка на бренд магазина</b>\n\n"
                f"Профиль: <b>#{profile.id}</b>\n"
                f"Клиент: <code>{message.from_user.id}</code>\n"
                f"Название: <b>{escape(profile.store_name)}</b>\n\n"
                "Одобрить заявку можно в разделе «Рефералы».",
            )
        except Exception:
            pass
    await message.answer(
        "✅ <b>Название отправлено на проверку</b>\n\n"
        f"Магазин: <b>{escape(profile.store_name)}</b>\n"
        "После одобрения оно начнёт отображаться у клиентов, пришедших по вашей ссылке.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⬅️ Партнёрская программа", callback_data="referral")]
        ]),
    )


@router.callback_query(F.data == "referral_claim")
async def referral_claim(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        user = await session.scalar(
            select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id)
        )
        if user is None:
            await callback.answer("Клиент не найден.", show_alert=True)
            return
        try:
            issued = await claim_pending_referral_rewards(session, referrer=user, remnawave=remnawave)
        except RemnawaveError as exc:
            await callback.answer(f"Remnawave: {str(exc)[:120]}", show_alert=True)
            return
    if issued:
        await callback.answer(f"Начислено наград: {issued}", show_alert=True)
    else:
        await callback.answer(
            "Нет доступных наград или у вас ещё нет VPN-подписки для начисления дней.",
            show_alert=True,
        )
