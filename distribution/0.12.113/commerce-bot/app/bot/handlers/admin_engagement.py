from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

import asyncio
import secrets
from datetime import UTC, datetime
from html import escape

from aiogram import F, Router
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramRetryAfter
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import func, select
from app.services.seller_lifecycle import ARCHIVED, locked_profile

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.affiliate import (
    AffiliateCommission,
    AffiliateSettings,
    AffiliateWithdrawal,
    ResellerProfile,
)
from app.models.engagement import (
    Broadcast,
    BroadcastDelivery,
    NotificationLog,
    NotificationSettings,
    PromoActivation,
    PromoCode,
    ReferralRelation,
    ReferralSettings,
)
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.models.store import StoreIssuance
from app.services.audit import audit_admin_action
from app.services.affiliate import ensure_affiliate_defaults, format_minor, lock_affiliate_settings
from app.services.automation import ensure_automation_settings, scan_subscription_states
from app.services.notifications import run_expiration_check
from app.services.remnawave import RemnawaveClient
from app.services.sales import ensure_sales_settings

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


def _is_admin(telegram_id: int) -> bool:
    return telegram_id in settings.admin_ids


class PromoEdit(StatesGroup):
    value = State()


class BroadcastCompose(StatesGroup):
    text = State()


class NotificationEdit(StatesGroup):
    thresholds = State()
    expired_window = State()


def _promo_text(promo: PromoCode, activations: int) -> str:
    reward = (
        f"+{promo.reward_value} дней"
        if promo.reward_type == "DAYS"
        else f"скидка {promo.reward_value}%"
    )
    expires = promo.expires_at.strftime("%d.%m.%Y %H:%M") if promo.expires_at else "без срока"
    max_uses = "∞" if promo.max_activations is None else str(promo.max_activations)
    return (
        f"🎟 <b>{escape(promo.code)}</b>\n\n"
        f"Статус: {'✅ активен' if promo.is_active else '⛔ выключен'}\n"
        f"Тип: <b>{promo.reward_type}</b>\n"
        f"Награда: <b>{reward}</b>\n"
        f"Активаций: <b>{activations}</b> / {max_uses}\n"
        f"Действует до: <b>{expires}</b>"
    )


def _promo_kb(promo: PromoCode) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="✅/⛔ Вкл./выкл.", callback_data=f"admin_promo_toggle:{promo.id}")],
            [
                InlineKeyboardButton(text="✏️ Код", callback_data=f"admin_promo_edit:{promo.id}:code"),
                InlineKeyboardButton(text="🔁 Тип DAYS/DISCOUNT", callback_data=f"admin_promo_type:{promo.id}"),
            ],
            [
                InlineKeyboardButton(text="🎁 Значение", callback_data=f"admin_promo_edit:{promo.id}:reward_value"),
                InlineKeyboardButton(text="🔢 Лимит", callback_data=f"admin_promo_edit:{promo.id}:max_activations"),
            ],
            [InlineKeyboardButton(text="⏰ Срок действия", callback_data=f"admin_promo_edit:{promo.id}:expires_at")],
            [InlineKeyboardButton(text="🗑 Удалить", callback_data=f"admin_promo_delete:{promo.id}")],
            [InlineKeyboardButton(text="⬅️ Промокоды", callback_data="admin_promos")],
        ]
    )


@router.callback_query(F.data == "admin_promos")
async def admin_promos(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        promos = (await session.execute(select(PromoCode).order_by(PromoCode.id.desc()).limit(30))).scalars().all()
    rows = [
        [InlineKeyboardButton(
            text=f"{'✅' if p.is_active else '⛔'} {p.code} · {'+' + str(p.reward_value) + 'д' if p.reward_type == 'DAYS' else '-' + str(p.reward_value) + '%'}",
            callback_data=f"admin_promo:{p.id}",
        )]
        for p in promos
    ]
    rows.append([InlineKeyboardButton(text="➕ Новый промокод", callback_data="admin_promo_new")])
    rows.append([InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")])
    await callback.message.edit_text(
        "🎟 <b>Промокоды</b>\n\n"
        "DAYS добавляет дни к VPN. DISCOUNT даёт одноразовую скидку на следующий заказ Stars.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_promo_new")
async def admin_promo_new(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        promo = PromoCode(
            code=f"PROMO{secrets.token_hex(3).upper()}", reward_type="DAYS", reward_value=7,
            max_activations=100, is_active=False,
        )
        session.add(promo)
        await audit_admin_action(
            session, admin_telegram_id=callback.from_user.id,
            action="promo_create", details={"code": promo.code}, commit=False,
        )
        await session.commit()
        await session.refresh(promo)
    await callback.message.edit_text(
        "✅ Черновик промокода создан. Настройте его и включите.", reply_markup=_promo_kb(promo)
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_promo:"))
async def admin_promo_card(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    promo_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        promo = await session.get(PromoCode, promo_id)
        activations = int(await session.scalar(
            select(func.count()).select_from(PromoActivation).where(PromoActivation.promo_code_id == promo_id)
        ) or 0)
    if not promo:
        await callback.answer("Промокод не найден.", show_alert=True)
        return
    await callback.message.edit_text(_promo_text(promo, activations), reply_markup=_promo_kb(promo))
    await callback.answer()


@router.callback_query(F.data.startswith("admin_promo_toggle:"))
async def admin_promo_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    promo_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        promo = await session.get(PromoCode, promo_id)
        if not promo:
            return
        promo.is_active = not promo.is_active
        await audit_admin_action(
            session, admin_telegram_id=callback.from_user.id, action="promo_toggle",
            details={"promo_id": promo.id, "is_active": promo.is_active}, commit=False,
        )
        await session.commit()
        activations = int(await session.scalar(
            select(func.count()).select_from(PromoActivation).where(PromoActivation.promo_code_id == promo_id)
        ) or 0)
    await callback.message.edit_text(_promo_text(promo, activations), reply_markup=_promo_kb(promo))
    await callback.answer("Сохранено")


@router.callback_query(F.data.startswith("admin_promo_type:"))
async def admin_promo_type(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    promo_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        promo = await session.get(PromoCode, promo_id)
        if not promo:
            return
        promo.reward_type = "DISCOUNT" if promo.reward_type == "DAYS" else "DAYS"
        if promo.reward_type == "DISCOUNT" and promo.reward_value > 95:
            promo.reward_value = 10
        await session.commit()
        activations = int(await session.scalar(
            select(func.count()).select_from(PromoActivation).where(PromoActivation.promo_code_id == promo_id)
        ) or 0)
    await callback.message.edit_text(_promo_text(promo, activations), reply_markup=_promo_kb(promo))
    await callback.answer("Тип изменён")


@router.callback_query(F.data.startswith("admin_promo_edit:"))
async def admin_promo_edit(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    _, promo_id, field = callback.data.split(":", 2)
    if field not in {"code", "reward_value", "max_activations", "expires_at"}:
        return
    await state.set_state(PromoEdit.value)
    await state.update_data(promo_id=int(promo_id), field=field)
    hints = {
        "code": "Введите новый код без пробелов.",
        "reward_value": "Введите число. Для DAYS — дни; для DISCOUNT — 1..95 процентов.",
        "max_activations": "Введите максимум активаций или 0 для безлимита.",
        "expires_at": "Введите дату DD.MM.YYYY HH:MM или - чтобы убрать срок.",
    }
    await callback.message.edit_text(f"✏️ <b>Промокод</b>\n\n{hints[field]}\n\n/cancel — отмена")
    await callback.answer()


@router.message(PromoEdit.value)
async def promo_edit_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear()
        await message.answer("Отменено.")
        return
    data = await state.get_data()
    promo_id = int(data["promo_id"])
    field = str(data["field"])
    async with SessionFactory() as session:
        promo = await session.get(PromoCode, promo_id)
        if not promo:
            await state.clear()
            await message.answer("Промокод не найден.")
            return
        try:
            if field == "code":
                value = raw.upper()
                if not value or len(value) > 64 or any(ch.isspace() for ch in value):
                    raise ValueError
                duplicate = await session.scalar(
                    select(PromoCode.id).where(func.upper(PromoCode.code) == value, PromoCode.id != promo.id)
                )
                if duplicate is not None:
                    await message.answer("Такой код уже существует.")
                    return
                promo.code = value
            elif field == "reward_value":
                value = int(raw)
                maximum = 95 if promo.reward_type == "DISCOUNT" else 3650
                if not 1 <= value <= maximum:
                    raise ValueError
                promo.reward_value = value
            elif field == "max_activations":
                value = int(raw)
                if value < 0:
                    raise ValueError
                promo.max_activations = None if value == 0 else value
            elif field == "expires_at":
                if raw == "-":
                    promo.expires_at = None
                else:
                    dt = datetime.strptime(raw, "%d.%m.%Y %H:%M")
                    promo.expires_at = dt.replace(tzinfo=UTC)
        except ValueError:
            await message.answer("❌ Некорректное значение. Попробуйте ещё раз или /cancel.")
            return
        await session.commit()
        activations = int(await session.scalar(
            select(func.count()).select_from(PromoActivation).where(PromoActivation.promo_code_id == promo_id)
        ) or 0)
    await state.clear()
    await message.answer(_promo_text(promo, activations), reply_markup=_promo_kb(promo))


@router.callback_query(F.data.startswith("admin_promo_delete:"))
async def admin_promo_delete(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    promo_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        promo = await session.get(PromoCode, promo_id)
        if not promo:
            return
        activations = await session.scalar(
            select(PromoActivation.id).where(PromoActivation.promo_code_id == promo_id).limit(1)
        )
        if activations is not None:
            promo.is_active = False
            await session.commit()
            await callback.answer("Промокод уже использовался, поэтому он отключён, а не удалён.", show_alert=True)
        else:
            await session.delete(promo)
            await session.commit()
            await callback.answer("Промокод удалён.")
    await callback.message.edit_text(
        "Промокоды обновлены.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🎟 Открыть", callback_data="admin_promos")]]),
    )


@router.callback_query(F.data == "admin_referrals")
async def admin_referrals(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        cfg = await session.get(AffiliateSettings, 1)
        if cfg is None:
            cfg = await ensure_affiliate_defaults(session)
        relations = int(await session.scalar(select(func.count()).select_from(ReferralRelation)) or 0)
        commissions = (
            await session.execute(
                select(AffiliateCommission).where(AffiliateCommission.status == "CREDITED")
            )
        ).scalars().all()
        withdrawals = (
            await session.execute(select(AffiliateWithdrawal))
        ).scalars().all()
        pending_withdrawals = sum(
            1 for row in withdrawals if row.status in {"REQUESTED", "APPROVED"}
        )
        pending_resellers = int(
            await session.scalar(
                select(func.count()).select_from(ResellerProfile).where(
                    ResellerProfile.status == "PENDING"
                )
            )
            or 0
        )
    rub_earned = sum(row.commission_minor for row in commissions if row.currency == "RUB")
    xtr_earned = sum(row.commission_minor for row in commissions if row.currency == "XTR")
    rub_paid = sum(row.amount_minor for row in withdrawals if row.currency == "RUB" and row.status == "PAID")
    xtr_paid = sum(row.amount_minor for row in withdrawals if row.currency == "XTR" and row.status == "PAID")
    await callback.message.edit_text(
        "🤝 <b>Партнёрская система</b> · v1.3.0\n\n"
        f"Статус: {'✅ включена' if cfg and cfg.enabled else '⛔ выключена'}\n"
        f"Комиссия расходов: <b>{cfg.platform_fee_bps / 100:.0f}%</b>\n"
        f"Доля партнёра от чистой суммы: <b>{cfg.partner_share_bps / 100:.0f}%</b>\n"
        f"Безопасная задержка: <b>{cfg.hold_days} дн.</b>\n"
        "Триггер: первая и каждая следующая успешная покупка\n\n"
        f"Связей: <b>{relations}</b>\n"
        f"Начислений: <b>{len(commissions)}</b>\n"
        f"Начислено: <b>{format_minor(rub_earned, 'RUB', 100)}</b> · <b>{format_minor(xtr_earned, 'XTR', 1)}</b>\n"
        f"Выплачено: <b>{format_minor(rub_paid, 'RUB', 100)}</b> · <b>{format_minor(xtr_paid, 'XTR', 1)}</b>\n"
        f"Заявок на выплату: <b>{pending_withdrawals}</b>\n"
        f"Магазинов на проверке: <b>{pending_resellers}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="✅/⛔ Вкл./выкл.", callback_data="admin_referral_toggle")],
            [InlineKeyboardButton(text=f"💸 Выплаты · {pending_withdrawals}", callback_data="admin_affiliate_withdrawals")],
            [InlineKeyboardButton(text=f"🏪 Магазины · {pending_resellers}", callback_data="admin_resellers")],
            [InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_referral_toggle")
async def admin_referral_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await session.get(AffiliateSettings, 1)
        if not cfg:
            cfg = await ensure_affiliate_defaults(session)
            cfg.enabled = False
        else:
            cfg.enabled = not cfg.enabled
        legacy = await session.get(ReferralSettings, 1)
        if legacy is not None:
            legacy.enabled = cfg.enabled
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="affiliate_toggle",
            details={"enabled": cfg.enabled},
            commit=False,
        )
        await session.commit()
    await callback.answer("Сохранено")
    # Re-open via a compact navigation message to avoid constructing an artificial FSM context.
    await callback.message.edit_text(
        f"🤝 Реферальная система теперь {'включена' if cfg.enabled else 'выключена'}.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🤝 Открыть настройки", callback_data="admin_referrals")]]),
    )


@router.callback_query(F.data == "admin_affiliate_withdrawals")
async def admin_affiliate_withdrawals(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        rows = (
            await session.execute(
                select(AffiliateWithdrawal)
                .order_by(AffiliateWithdrawal.id.desc())
                .limit(30)
            )
        ).scalars().all()
    buttons = [
        [InlineKeyboardButton(
            text=f"#{row.id} · {row.status} · {format_minor(row.amount_minor, row.currency, row.minor_scale)}",
            callback_data=f"admin_affiliate_withdrawal:{row.id}",
        )]
        for row in rows
    ]
    buttons.append([InlineKeyboardButton(text="⬅️ Партнёрская система", callback_data="admin_referrals")])
    await callback.message.edit_text(
        "💸 <b>Заявки на выплату</b>\n\n"
        "APPROVED означает, что заявка проверена. PAID ставьте только после фактической ручной выплаты.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=buttons),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_affiliate_withdrawal:"))
async def admin_affiliate_withdrawal(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    withdrawal_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        row = await session.get(AffiliateWithdrawal, withdrawal_id)
        user = None if row is None else await session.get(TelegramUser, row.referrer_user_id)
    if row is None:
        await callback.answer("Заявка не найдена.", show_alert=True)
        return
    tg_id = user.telegram_id if user else 0
    await callback.message.edit_text(
        f"💸 <b>Заявка #{row.id}</b>\n\n"
        f"Партнёр: <code>{tg_id}</code>\n"
        f"Сумма: <b>{format_minor(row.amount_minor, row.currency, row.minor_scale)}</b>\n"
        f"Статус: <b>{row.status}</b>\n\n"
        "Бот не хранит платёжные реквизиты — согласуйте способ выплаты с партнёром.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="✅ Проверено", callback_data=f"admin_affiliate_withdrawal_status:{row.id}:APPROVED")],
            [InlineKeyboardButton(text="💸 Выплачено", callback_data=f"admin_affiliate_withdrawal_status:{row.id}:PAID")],
            [InlineKeyboardButton(text="❌ Отклонить", callback_data=f"admin_affiliate_withdrawal_status:{row.id}:REJECTED")],
            [InlineKeyboardButton(text="⬅️ Все заявки", callback_data="admin_affiliate_withdrawals")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_affiliate_withdrawal_status:"))
async def admin_affiliate_withdrawal_status(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    _, withdrawal_id, status = callback.data.rsplit(":", 2)
    if status not in {"APPROVED", "PAID", "REJECTED"}:
        return
    now = datetime.now(UTC)
    async with SessionFactory() as session:
        await lock_affiliate_settings(session)
        row = await session.get(AffiliateWithdrawal, int(withdrawal_id))
        if row is None:
            await callback.answer("Заявка не найдена.", show_alert=True)
            return
        if row.status in {"PAID", "REJECTED"}:
            await callback.answer("Эта заявка уже закрыта.", show_alert=True)
            return
        row.status = status
        row.admin_telegram_id = callback.from_user.id
        row.reviewed_at = now
        if status == "PAID":
            row.paid_at = now
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="affiliate_withdrawal_status",
            details={"withdrawal_id": row.id, "status": status},
            commit=False,
        )
        user = await session.get(TelegramUser, row.referrer_user_id)
        await session.commit()
    if user:
        try:
            await callback.bot.send_message(
                user.telegram_id,
                f"💸 Заявка #{row.id}: <b>{status}</b>\n"
                f"Сумма: <b>{format_minor(row.amount_minor, row.currency, row.minor_scale)}</b>",
            )
        except Exception:
            pass
    await callback.answer("Статус сохранён")
    await callback.message.edit_text(
        f"✅ Заявка #{row.id}: <b>{status}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⬅️ Все заявки", callback_data="admin_affiliate_withdrawals")]
        ]),
    )


@router.callback_query(F.data == "admin_resellers")
async def admin_resellers(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        profiles = (
            await session.execute(
                select(ResellerProfile).order_by(
                    (ResellerProfile.status == "PENDING").desc(),
                    ResellerProfile.id.desc(),
                ).limit(40)
            )
        ).scalars().all()
    buttons = [
        [InlineKeyboardButton(
            text=f"#{row.id} · {row.status} · {row.store_name}",
            callback_data=f"admin_reseller:{row.id}",
        )]
        for row in profiles
    ]
    buttons.append([InlineKeyboardButton(text="📋 Все выдачи магазинов", callback_data="admin_store_issuances")])
    buttons.append([InlineKeyboardButton(text="⬅️ Партнёрская система", callback_data="admin_referrals")])
    await callback.message.edit_text(
        "🏪 <b>Магазины партнёров</b>\n\n"
        "После одобрения название магазина передаётся VPN-приложению клиентов, пришедших по ссылке этого партнёра.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=buttons),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_reseller:"))
async def admin_reseller(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    profile_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        row = await session.get(ResellerProfile, profile_id)
        owner = None if row is None else await session.get(TelegramUser, row.owner_user_id)
        clients = 0 if row is None else int(
            await session.scalar(
                select(func.count()).select_from(ReferralRelation).where(
                    ReferralRelation.referrer_user_id == row.owner_user_id
                )
            )
            or 0
        )
        issuances = 0 if row is None else int(
            await session.scalar(
                select(func.count()).select_from(StoreIssuance).where(
                    StoreIssuance.reseller_profile_id == row.id,
                    StoreIssuance.status == "APPLIED",
                )
            )
            or 0
        )
    if row is None:
        await callback.answer("Профиль не найден.", show_alert=True)
        return
    await callback.message.edit_text(
        f"🏪 <b>{escape(row.store_name)}</b>\n\n"
        f"Профиль: <b>#{row.id}</b>\n"
        f"Владелец: <code>{owner.telegram_id if owner else '—'}</code>\n"
        f"Статус: <b>{row.status}</b>\n"
        f"Приглашённых клиентов: <b>{clients}</b>\n"
        f"Ручных выдач: <b>{issuances}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="👥 Клиенты", callback_data=f"admin_store_clients:{row.id}")],
            [InlineKeyboardButton(text="📋 Выдачи", callback_data=f"admin_store_issuances:{row.id}")],
            *([] if row.status == ARCHIVED else [
            [InlineKeyboardButton(text="⚙️ Права и лимиты", callback_data=f"admin_store_policy:{row.id}")],
            [InlineKeyboardButton(text="✅ Одобрить", callback_data=f"admin_reseller_status:{row.id}:ACTIVE")],
            [InlineKeyboardButton(text="⛔ Приостановить", callback_data=f"admin_reseller_status:{row.id}:SUSPENDED")],
            [InlineKeyboardButton(text="❌ Отклонить", callback_data=f"admin_reseller_status:{row.id}:REJECTED")],
            ]),
            [InlineKeyboardButton(text="⬅️ Все магазины", callback_data="admin_resellers")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_reseller_status:"))
async def admin_reseller_status(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    _, profile_id, status = callback.data.rsplit(":", 2)
    if status not in {"ACTIVE", "SUSPENDED", "REJECTED"}:
        return
    async with SessionFactory() as session:
        row = await locked_profile(session, int(profile_id), write=True)
        if row is None:
            await callback.answer("Профиль не найден.", show_alert=True)
            return
        if row.status == ARCHIVED:
            await callback.answer("Магазин в архиве.", show_alert=True)
            return
        row.status = status
        row.reviewed_by_telegram_id = callback.from_user.id
        row.reviewed_at = datetime.now(UTC)
        owner = await session.get(TelegramUser, row.owner_user_id)
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="reseller_status",
            details={"profile_id": row.id, "store_name": row.store_name, "status": status},
            commit=False,
        )
        await session.commit()
    if owner:
        try:
            await callback.bot.send_message(
                owner.telegram_id,
                f"🏪 Магазин <b>{escape(row.store_name)}</b>: статус <b>{status}</b>."
            )
        except Exception:
            pass
    await callback.answer("Статус сохранён")
    await callback.message.edit_text(
        f"🏪 <b>{escape(row.store_name)}</b>\n\nСтатус: <b>{status}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⬅️ Все магазины", callback_data="admin_resellers")]
        ]),
    )


async def _broadcast_audience(session, audience: str) -> list[TelegramUser]:
    if audience == "LINKED":
        return (
            await session.execute(
                select(TelegramUser)
                .join(VpnAccount, VpnAccount.telegram_user_id == TelegramUser.id)
                .where(TelegramUser.is_blocked.is_(False))
                .distinct()
                .order_by(TelegramUser.id)
            )
        ).scalars().all()
    if audience == "UNLINKED":
        linked_subquery = select(VpnAccount.telegram_user_id)
        return (
            await session.execute(
                select(TelegramUser)
                .where(TelegramUser.is_blocked.is_(False), TelegramUser.id.not_in(linked_subquery))
                .order_by(TelegramUser.id)
            )
        ).scalars().all()
    return (
        await session.execute(
            select(TelegramUser)
            .where(TelegramUser.is_blocked.is_(False))
            .order_by(TelegramUser.id)
        )
    ).scalars().all()


@router.callback_query(F.data == "admin_broadcasts")
async def admin_broadcasts(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        recent = (await session.execute(select(Broadcast).order_by(Broadcast.id.desc()).limit(8))).scalars().all()
    lines = [
        "📣 <b>Рассылка</b>",
        "",
        "Совместимый простой режим. Безопасный лимит Sales Center применяется автоматически.",
        "Для сегментов, персонализации, промокодов и обязательного dry-run используйте Sales & Retention Center.",
    ]
    for item in recent:
        lines.append(f"#{item.id} · {item.status} · {item.success_count}/{item.total_count}")
    rows = [
        [InlineKeyboardButton(text="💠 Sales & Retention Center", callback_data="admin_sales")],
        [InlineKeyboardButton(text="➕ Всем", callback_data="admin_broadcast_new:ALL")],
        [InlineKeyboardButton(text="🔑 Только с VPN-связью", callback_data="admin_broadcast_new:LINKED")],
        [InlineKeyboardButton(text="🕓 Только без VPN-связи", callback_data="admin_broadcast_new:UNLINKED")],
        [InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")],
    ]
    await callback.message.edit_text("\n".join(lines), reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data.startswith("admin_broadcast_new:"))
async def admin_broadcast_new(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    audience = callback.data.rsplit(":", 1)[1]
    if audience not in {"ALL", "LINKED", "UNLINKED"}:
        return
    await state.set_state(BroadcastCompose.text)
    await state.update_data(audience=audience)
    await callback.message.edit_text(
        f"📣 <b>Новая рассылка</b>\n\nАудитория: <b>{audience}</b>\n\n"
        "Отправьте текст сообщения. В v0.6 рассылка отправляется как обычный текст.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(BroadcastCompose.text)
async def admin_broadcast_text(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = message.text or ""
    if raw.strip() == "/cancel":
        await state.clear(); await message.answer("Рассылка отменена."); return
    if not raw.strip() or len(raw) > 4000:
        await message.answer("Введите текст до 4000 символов.")
        return
    data = await state.get_data()
    audience = str(data.get("audience") or "ALL")
    async with SessionFactory() as session:
        cfg = await ensure_sales_settings(session)
        audience_users = await _broadcast_audience(session, audience)
        limit = max(1, min(5000, int(cfg.max_recipients_per_campaign)))
        users = audience_users[:limit]
        row = Broadcast(
            admin_telegram_id=message.from_user.id,
            audience=audience,
            text=raw,
            status="DRAFT",
            total_count=len(users),
        )
        session.add(row)
        await session.commit(); await session.refresh(row)
    await state.clear()
    await message.answer(
        "📣 <b>Предпросмотр рассылки</b>\n\n"
        f"Аудитория: <b>{audience}</b>\n"
        f"Полная аудитория: <b>{len(audience_users)}</b>\n"
        f"В безопасном лимите: <b>{len(users)}</b>\n\n{escape(raw)}",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="✅ Отправить", callback_data=f"admin_broadcast_send:{row.id}")],
            [InlineKeyboardButton(text="❌ Отмена", callback_data="admin_broadcasts")],
        ]),
    )


@router.callback_query(F.data.startswith("admin_broadcast_send:"))
async def admin_broadcast_send(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    broadcast_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        row = await session.get(Broadcast, broadcast_id)
        if not row or row.status != "DRAFT":
            await callback.answer("Рассылка уже запускалась или не найдена.", show_alert=True)
            return
        cfg = await ensure_sales_settings(session)
        if not cfg.enabled:
            await callback.answer("Sales & Retention Center выключен.", show_alert=True)
            return
        today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        sent_today = int(
            await session.scalar(
                select(func.count())
                .select_from(Broadcast)
                .where(
                    Broadcast.status.in_({"PROCESSING", "COMPLETED"}),
                    Broadcast.created_at >= today,
                )
            )
            or 0
        )
        if sent_today >= max(1, min(20, int(cfg.max_campaigns_per_day))):
            await callback.answer("Достигнут дневной лимит кампаний.", show_alert=True)
            return
        audience_users = await _broadcast_audience(session, row.audience)
        limit = max(1, min(5000, int(cfg.max_recipients_per_campaign)))
        users = audience_users[:limit]
        batch_size = max(1, min(50, int(cfg.batch_size)))
        message_delay = max(50, min(5000, int(cfg.delay_between_messages_ms))) / 1000
        batch_pause = max(0, min(60, int(cfg.delay_between_batches_seconds)))
        row.status = "PROCESSING"
        row.total_count = len(users)
        await session.commit()
    await callback.answer("Рассылка запущена")
    await callback.message.edit_text(f"📣 Рассылка #{broadcast_id} запущена для {len(users)} получателей…")
    success = 0; failed = 0
    for index, user in enumerate(users, start=1):
        status = "SENT"; error = None
        try:
            await callback.bot.send_message(user.telegram_id, row.text, parse_mode=None)
            success += 1
        except TelegramRetryAfter as exc:
            await asyncio.sleep(min(float(exc.retry_after), 30.0))
            try:
                await callback.bot.send_message(user.telegram_id, row.text, parse_mode=None)
                success += 1
            except Exception as retry_exc:
                status = "FAILED"; error = str(retry_exc)[:500]; failed += 1
        except (TelegramForbiddenError, TelegramBadRequest) as exc:
            status = "FAILED"; error = str(exc)[:500]; failed += 1
            if isinstance(exc, TelegramForbiddenError):
                async with SessionFactory() as session:
                    db_user = await session.get(TelegramUser, user.id)
                    if db_user:
                        db_user.is_blocked = True
                        await session.commit()
        async with SessionFactory() as session:
            exists = await session.scalar(
                select(BroadcastDelivery).where(
                    BroadcastDelivery.broadcast_id == broadcast_id,
                    BroadcastDelivery.telegram_user_id == user.id,
                )
            )
            if exists is None:
                session.add(BroadcastDelivery(
                    broadcast_id=broadcast_id, telegram_user_id=user.id,
                    status=status, error_message=error,
                    sent_at=datetime.now(UTC) if status == "SENT" else None,
                ))
                await session.commit()
        await asyncio.sleep(message_delay)
        if index % batch_size == 0 and index < len(users) and batch_pause:
            await asyncio.sleep(batch_pause)
    async with SessionFactory() as session:
        row = await session.get(Broadcast, broadcast_id)
        if row:
            row.status = "COMPLETED"
            row.success_count = success
            row.failed_count = failed
            row.completed_at = datetime.now(UTC)
            await audit_admin_action(
                session, admin_telegram_id=callback.from_user.id,
                action="broadcast_send",
                details={
                    "broadcast_id": broadcast_id,
                    "success": success,
                    "failed": failed,
                    "audience": len(audience_users),
                    "selected": len(users),
                },
                commit=False,
            )
            await session.commit()
    await callback.message.edit_text(
        f"✅ <b>Рассылка #{broadcast_id} завершена</b>\n\n"
        f"Успешно: <b>{success}</b>\nОшибок: <b>{failed}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="📣 Рассылки", callback_data="admin_broadcasts")]]),
    )


@router.callback_query(F.data == "admin_notifications")
async def admin_notifications(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        cfg = await session.get(NotificationSettings, 1)
        auto = await ensure_automation_settings(session)
        sent = int(await session.scalar(
            select(func.count()).select_from(NotificationLog).where(NotificationLog.status == "SENT")
        ) or 0)
        failed = int(await session.scalar(
            select(func.count()).select_from(NotificationLog).where(NotificationLog.status == "FAILED")
        ) or 0)
    thresholds = ", ".join(str(x) for x in (cfg.thresholds_hours if cfg else [72, 24, 3]))
    await callback.message.edit_text(
        "🔔 <b>Автоматизация подписок</b> · v1.0.6\n\n"
        f"Главный переключатель: {'✅ включён' if cfg and cfg.enabled and auto.enabled else '⛔ выключен'}\n"
        f"До окончания, часов: <code>{thresholds}</code>\n"
        f"Уведомлять после окончания: {'✅' if cfg and cfg.expired_enabled else '⛔'}\n"
        f"Окно после окончания: <b>{auto.expired_notify_window_hours} ч.</b>\n"
        f"Кнопка быстрого продления: {'✅' if auto.renewal_button_enabled else '⛔'}\n"
        f"Админу об истёкших: {'✅' if auto.admin_expired_alert_enabled else '⛔'}\n"
        f"Админу о скором окончании: {'✅' if auto.admin_expiring_alert_enabled else '⛔'}\n\n"
        f"Отправлено клиентам: <b>{sent}</b>\nОшибок: <b>{failed}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="✅/⛔ Вкл./выкл. автоматику", callback_data="admin_notifications_toggle")],
            [InlineKeyboardButton(text="⏰ Интервалы до окончания", callback_data="admin_notifications_thresholds")],
            [InlineKeyboardButton(text="⛔ Уведомление после окончания", callback_data="admin_notifications_expired_toggle")],
            [InlineKeyboardButton(text="🕓 Окно после окончания", callback_data="admin_notifications_expired_window")],
            [InlineKeyboardButton(text="💳 Кнопка быстрого продления", callback_data="admin_notifications_renew_toggle")],
            [InlineKeyboardButton(text="👑 Админу: истёкшие", callback_data="admin_notifications_admin_expired")],
            [InlineKeyboardButton(text="👑 Админу: скоро истекают", callback_data="admin_notifications_admin_expiring")],
            [InlineKeyboardButton(text="📊 Состояние подписок", callback_data="admin_notifications_scan")],
            [InlineKeyboardButton(text="▶️ Проверить и отправить сейчас", callback_data="admin_notifications_run")],
            [InlineKeyboardButton(text="🧾 Последние события", callback_data="admin_notifications_logs")],
            [InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_notifications_toggle")
async def admin_notifications_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await session.get(NotificationSettings, 1)
        if not cfg:
            cfg = NotificationSettings(id=1, enabled=True, thresholds_hours=[72, 24, 3], expired_enabled=True)
            session.add(cfg)
        auto = await ensure_automation_settings(session)
        new_value = not (bool(cfg.enabled) and bool(auto.enabled))
        cfg.enabled = new_value
        auto.enabled = new_value
        await session.commit()
    await callback.answer("Автоматизация включена" if new_value else "Автоматизация выключена", show_alert=True)
    await callback.message.edit_text(
        "✅ Настройка сохранена." if new_value else "⛔ Автоматизация подписок остановлена.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🔔 Автоматизация", callback_data="admin_notifications")]]),
    )


@router.callback_query(F.data == "admin_notifications_expired_toggle")
async def admin_notifications_expired_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await session.get(NotificationSettings, 1)
        if not cfg:
            cfg = NotificationSettings(id=1, enabled=True, thresholds_hours=[72, 24, 3], expired_enabled=True)
            session.add(cfg)
        else:
            cfg.expired_enabled = not cfg.expired_enabled
        await session.commit()
        value = bool(cfg.expired_enabled)
    await callback.answer("Включено" if value else "Выключено")
    await callback.message.edit_text(
        f"Уведомление после окончания: {'✅ включено' if value else '⛔ выключено'}",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🔔 Автоматизация", callback_data="admin_notifications")]]),
    )


@router.callback_query(F.data.in_({
    "admin_notifications_renew_toggle",
    "admin_notifications_admin_expired",
    "admin_notifications_admin_expiring",
}))
async def admin_notifications_automation_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    async with SessionFactory() as session:
        cfg = await ensure_automation_settings(session)
        if callback.data == "admin_notifications_renew_toggle":
            cfg.renewal_button_enabled = not cfg.renewal_button_enabled
            value = cfg.renewal_button_enabled
        elif callback.data == "admin_notifications_admin_expired":
            cfg.admin_expired_alert_enabled = not cfg.admin_expired_alert_enabled
            value = cfg.admin_expired_alert_enabled
        else:
            cfg.admin_expiring_alert_enabled = not cfg.admin_expiring_alert_enabled
            value = cfg.admin_expiring_alert_enabled
        await session.commit()
    await callback.answer("Включено" if value else "Выключено")
    await callback.message.edit_text(
        "✅ Настройка сохранена.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🔔 Автоматизация", callback_data="admin_notifications")]]),
    )


@router.callback_query(F.data == "admin_notifications_thresholds")
async def admin_notifications_thresholds(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(NotificationEdit.thresholds)
    await callback.message.edit_text(
        "⏰ <b>Интервалы уведомлений</b>\n\n"
        "Введите интервалы в часах через запятую.\n\n"
        "Например: <code>168,72,24,3</code> = за 7 дней, 3 дня, 1 день и 3 часа.\n"
        "Допустимо до 10 значений от 1 до 8760 часов.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(NotificationEdit.thresholds)
async def admin_notifications_thresholds_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear(); await message.answer("Отменено."); return
    try:
        values = sorted({int(x.strip()) for x in raw.split(",") if x.strip()}, reverse=True)
        if not values or len(values) > 10 or any(x < 1 or x > 8760 for x in values):
            raise ValueError
    except ValueError:
        await message.answer("Введите до 10 чисел, например: 168,72,24,3")
        return
    async with SessionFactory() as session:
        cfg = await session.get(NotificationSettings, 1)
        if not cfg:
            cfg = NotificationSettings(id=1, enabled=True, thresholds_hours=values, expired_enabled=True)
            session.add(cfg)
        else:
            cfg.thresholds_hours = values
        await session.commit()
    await state.clear()
    await message.answer(
        f"✅ Интервалы сохранены: {', '.join(map(str, values))} ч.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🔔 Автоматизация", callback_data="admin_notifications")]]),
    )


@router.callback_query(F.data == "admin_notifications_expired_window")
async def admin_notifications_expired_window(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(NotificationEdit.expired_window)
    await callback.message.edit_text(
        "🕓 <b>Окно уведомления после окончания</b>\n\n"
        "Сколько часов после истечения подписки бот ещё может отправить клиенту уведомление.\n"
        "Введите число от 1 до 720. Рекомендую 168 часов (7 дней).\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(NotificationEdit.expired_window)
async def admin_notifications_expired_window_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear(); await message.answer("Отменено."); return
    try:
        hours = int(raw)
        if not 1 <= hours <= 720:
            raise ValueError
    except ValueError:
        await message.answer("Введите целое число от 1 до 720.")
        return
    async with SessionFactory() as session:
        cfg = await ensure_automation_settings(session)
        cfg.expired_notify_window_hours = hours
        await session.commit()
    await state.clear()
    await message.answer(
        f"✅ Окно после окончания: {hours} ч.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🔔 Автоматизация", callback_data="admin_notifications")]]),
    )


@router.callback_query(F.data == "admin_notifications_scan")
async def admin_notifications_scan(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.answer("Сканирую Remnawave…")
    async with SessionFactory() as session:
        cfg = await session.get(NotificationSettings, 1)
        thresholds = list(cfg.thresholds_hours or [72, 24, 3]) if cfg else [72, 24, 3]
        horizon = max(thresholds) if thresholds else 72
        stats = await scan_subscription_states(session, remnawave, expiring_hours=horizon)
    await callback.message.edit_text(
        "📊 <b>Состояние VPN-подписок</b>\n\n"
        f"Всего связей: <b>{stats.total}</b>\n"
        f"✅ Активны: <b>{stats.active}</b>\n"
        f"⚠️ Истекают в ближайшие {horizon} ч.: <b>{stats.expiring}</b>\n"
        f"⛔ Истекли: <b>{stats.expired}</b>\n"
        f"❔ Без даты/не определены: <b>{stats.unknown}</b>\n"
        f"❌ Ошибок API: <b>{stats.errors}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🔄 Сканировать снова", callback_data="admin_notifications_scan")],
            [InlineKeyboardButton(text="⬅️ Автоматизация", callback_data="admin_notifications")],
        ]),
    )


@router.callback_query(F.data == "admin_notifications_logs")
async def admin_notifications_logs(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        rows = (await session.execute(
            select(NotificationLog).order_by(NotificationLog.id.desc()).limit(15)
        )).scalars().all()
    lines = []
    for row in rows:
        icon = "✅" if row.status == "SENT" else "❌" if row.status == "FAILED" else "🕓"
        lines.append(
            f"{icon} #{row.id} · <code>{escape(row.event_key)}</code> · RW <code>{row.remnawave_user_id}</code>"
        )
    text = "🔔 <b>Последние события автоматизации</b>\n\n" + ("\n".join(lines) if lines else "Событий пока нет.")
    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="⬅️ Автоматизация", callback_data="admin_notifications")]]),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_notifications_run")
async def admin_notifications_run(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.answer("Проверяю подписки…")
    stats = await run_expiration_check(callback.bot, remnawave)
    await callback.message.edit_text(
        "🔔 <b>Проверка завершена</b>\n\n"
        f"VPN-связей проверено: <b>{stats['checked']}</b>\n"
        f"Скоро истекают: <b>{stats['expiring']}</b>\n"
        f"Истекли: <b>{stats['expired']}</b>\n"
        f"Уведомлений клиентам: <b>{stats['sent']}</b>\n"
        f"Уведомлений администраторам: <b>{stats['admin_alerts']}</b>\n"
        f"Ошибок: <b>{stats['failed']}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🔔 Автоматизация", callback_data="admin_notifications")]]),
    )
