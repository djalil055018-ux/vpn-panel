from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

import logging
from datetime import UTC, datetime
from html import escape

from aiogram import F, Router
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup
from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.affiliate import AffiliateCommission, ResellerProfile
from app.models.engagement import ReferralRelation
from app.models.store import StoreIssuance
from app.models.user import TelegramUser
from app.services.store_directory import client_page, customer_ids, store_accounts
from app.models.vpn_account import VpnAccount
from app.services.affiliate import customer_subscription_url
from app.services.engagement import get_or_create_referral_code
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.seller_auth import cabinet_url
from app.services.store import (
    StoreAccessError,
    StoreIssuanceBusy,
    apply_store_issuance,
    ensure_store_policy,
    monthly_store_issuance_count,
    prepare_store_issuance,
    store_change_devices,
    store_owns_customer,
    store_profile_for_owner,
)
from app.services.users import upsert_telegram_user

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)
log = logging.getLogger(__name__)


def _date(value) -> str:
    if not value:
        return "—"
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return escape(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone().strftime("%d.%m.%Y %H:%M")


def _client_name(user: TelegramUser) -> str:
    if user.username:
        return f"@{escape(user.username)}"
    return escape(" ".join(x for x in (user.first_name, user.last_name) if x) or str(user.telegram_id))


def _chunks(values: list[int], size: int = 4) -> list[list[int]]:
    return [values[index:index + size] for index in range(0, len(values), size)]


async def _store_context(session, telegram_user) -> tuple[TelegramUser, ResellerProfile] | None:
    user = await upsert_telegram_user(session, telegram_user)
    profile = await store_profile_for_owner(session, user.id, active_only=True)
    return None if profile is None else (user, profile)


@router.callback_query(F.data == "store_cabinet")
async def store_cabinet(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user:
        return
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        if context is None:
            await callback.answer("Кабинет доступен только активному магазину.", show_alert=True)
            return
        owner, profile = context
        policy = await ensure_store_policy(session, profile.id)
        clients = int(await session.scalar(select(func.count()).select_from(customer_ids(profile).subquery())) or 0)
        issued = await monthly_store_issuance_count(session, profile.id)
        total_issued = int(await session.scalar(
            select(func.count()).select_from(StoreIssuance).where(
                StoreIssuance.reseller_profile_id == profile.id,
                StoreIssuance.status == "APPLIED",
            )
        ) or 0)
        from app.models.reseller_cabinet import ResellerCommission
        store_sales = int(await session.scalar(select(func.count()).select_from(ResellerCommission).where(ResellerCommission.profile_id==profile.id,ResellerCommission.status=="CREDITED")) or 0)
        paid_sales = store_sales + int(await session.scalar(
            select(func.count()).select_from(AffiliateCommission).where(
                AffiliateCommission.referrer_user_id == owner.id,
                AffiliateCommission.status == "CREDITED",
            )
        ) or 0)
    await callback.message.edit_text(
        f"🏪 <b>Кабинет магазина</b> · v1.3.0\n\n"
        f"Название: <b>{escape(profile.store_name)}</b>\n"
        f"Статус: ✅ активен\n"
        f"Клиентов по вашей ссылке: <b>{clients}</b>\n"
        f"Ручных выдач: <b>{total_issued}</b>\n"
        f"Выдач в этом месяце: <b>{issued} / {policy.monthly_issue_limit}</b>\n"
        f"Оплаченных продаж с начислением: <b>{paid_sales}</b>\n\n"
        "Ручная выдача не создаёт платёж и не начисляет партнёрскую комиссию.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🏪 Кабинет и свои цены", url=cabinet_url(profile.slug))],
            [InlineKeyboardButton(text="👥 Мои клиенты", callback_data="store_clients")],
            [InlineKeyboardButton(text="📋 Выданные подписки", callback_data="store_issuances")],
            [InlineKeyboardButton(text="🔗 Моя реферальная ссылка", callback_data="store_referral_link")],
            [InlineKeyboardButton(text="💳 Баланс и вознаграждения", callback_data="referral")],
            [InlineKeyboardButton(text="⬅️ Мой магазин", callback_data="reseller_profile")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data == "store_referral_link")
async def store_referral_link(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user:
        return
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        if context is None:
            await callback.answer("Магазин неактивен.", show_alert=True)
            return
        owner, profile = context
        code = await get_or_create_referral_code(session, owner)
    me = await callback.bot.get_me()
    link = f"https://t.me/{me.username}?start=store_{profile.slug}"
    await callback.message.edit_text(
        f"🔗 <b>Ссылка магазина {escape(profile.store_name)}</b>\n\n"
        f"<code>{escape(link)}</code>\n\n"
        "Только клиенты, впервые пришедшие по этой ссылке, появятся в кабинете магазина.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⬅️ Кабинет магазина", callback_data="store_cabinet")]
        ]),
    )
    await callback.answer()


@router.callback_query(F.data.regexp(r"^store_clients(?::[0-9]{1,7})?$"))
async def store_clients_list(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user:
        return
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        if context is None:
            await callback.answer("Магазин неактивен.", show_alert=True)
            return
        _, profile = context
        page = int(callback.data.partition(":")[2] or 0)
        clients, total = await client_page(session, profile, page, 12)
    rows = [
        [InlineKeyboardButton(
            text=f"👤 {_client_name(user)}"[:60],
            callback_data=f"store_client:{user.id}",
        )]
        for user in clients
    ]
    navigation = []
    if page:
        navigation.append(InlineKeyboardButton(text="‹ Назад", callback_data=f"store_clients:{page - 1}"))
    if (page + 1) * 12 < total:
        navigation.append(InlineKeyboardButton(text="Далее ›", callback_data=f"store_clients:{page + 1}"))
    if navigation:
        rows.append(navigation)
    rows.append([InlineKeyboardButton(text="⬅️ Кабинет магазина", callback_data="store_cabinet")])
    await callback.message.edit_text(
        "👥 <b>Клиенты вашего магазина</b>\n\n"
        + (f"Клиентов: <b>{total}</b>. Выберите клиента." if total else "У магазина пока нет клиентов."),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("store_client:"))
async def store_client_card(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user or not callback.data:
        return
    customer_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        customer = await session.get(TelegramUser, customer_id)
        if context is None or customer is None:
            await callback.answer("Клиент не найден.", show_alert=True)
            return
        _, profile = context
        if not await store_owns_customer(session, profile=profile, customer_user_id=customer.id):
            await callback.answer("Нет доступа к этому клиенту.", show_alert=True)
            return
        relation = await session.scalar(select(ReferralRelation).where(
            ReferralRelation.referrer_user_id == profile.owner_user_id,
            ReferralRelation.referred_user_id == customer.id,
        ))
        account = await session.scalar(
            store_accounts(profile).where(VpnAccount.telegram_user_id == customer.id).order_by(VpnAccount.id).limit(1)
        )
        policy = await ensure_store_policy(session, profile.id)
        try:
            remote = None if account is None else await remnawave.get_user(account.remnawave_user_id)
        except Exception:
            log.exception("Store cabinet failed to read Remnawave user %s", account.remnawave_user_id if account else None)
            remote = None
    status = escape(str((remote or {}).get("status") or ("Нет подписки" if account is None else "Не найдена")))
    rows = []
    if policy.can_issue:
        rows.append([InlineKeyboardButton(
            text="➕ Выдать / продлить подписку",
            callback_data=f"store_issue:{customer.id}",
        )])
    if policy.can_change_devices and account is not None:
        rows.append([InlineKeyboardButton(
            text="📱 Изменить устройства",
            callback_data=f"store_devices:{customer.id}",
        )])
    rows.append([InlineKeyboardButton(text="⬅️ Мои клиенты", callback_data="store_clients")])
    await callback.message.edit_text(
        "👤 <b>Клиент магазина</b>\n\n"
        f"Telegram: <b>{_client_name(customer)}</b>\n"
        f"ID: <code>{customer.telegram_id}</code>\n"
        f"Пришёл: <b>{_date(relation.created_at if relation else None)}</b>\n"
        f"VPN: <b>{status}</b>\n"
        f"Устройства: <b>{escape(str((remote or {}).get('hwidDeviceLimit') or '—'))}</b>\n"
        f"Срок до: <b>{_date((remote or {}).get('expireAt'))}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("store_issue:"))
async def store_issue_days(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user or not callback.data:
        return
    customer_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        if context is None:
            await callback.answer("Магазин неактивен.", show_alert=True)
            return
        _, profile = context
        if not await store_owns_customer(session, profile=profile, customer_user_id=customer_id):
            await callback.answer("Нет доступа к клиенту.", show_alert=True)
            return
        policy = await ensure_store_policy(session, profile.id)
    rows = [[InlineKeyboardButton(
        text=f"{days} дней",
        callback_data=f"store_issue_days:{customer_id}:{days}",
    )] for days in sorted({int(v) for v in (policy.allowed_duration_days or [])})]
    rows.append([InlineKeyboardButton(text="⬅️ Клиент", callback_data=f"store_client:{customer_id}")])
    await callback.message.edit_text(
        "➕ <b>Выдача подписки</b>\n\nВыберите разрешённый срок:",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("store_issue_days:"))
async def store_issue_devices(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user or not callback.data:
        return
    _, customer_id, days = callback.data.rsplit(":", 2)
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        if context is None:
            await callback.answer("Магазин неактивен.", show_alert=True)
            return
        _, profile = context
        policy = await ensure_store_policy(session, profile.id)
        if int(days) not in {int(v) for v in (policy.allowed_duration_days or [])}:
            await callback.answer("Срок больше не разрешён.", show_alert=True)
            return
    device_values = list(range(1, min(20, int(policy.max_devices)) + 1))
    rows = [[InlineKeyboardButton(
        text=str(value),
        callback_data=f"store_issue_prepare:{customer_id}:{days}:{value}",
    ) for value in group] for group in _chunks(device_values, 5)]
    rows.append([InlineKeyboardButton(text="⬅️ Срок", callback_data=f"store_issue:{customer_id}")])
    await callback.message.edit_text(
        f"➕ <b>Выдача подписки</b>\n\nСрок: <b>{days} дней</b>\nВыберите количество устройств:",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("store_issue_prepare:"))
async def store_issue_prepare(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user or not callback.data:
        return
    _, customer_id, days, devices = callback.data.rsplit(":", 3)
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        customer = await session.get(TelegramUser, int(customer_id))
        if context is None or customer is None:
            await callback.answer("Клиент не найден.", show_alert=True)
            return
        owner, profile = context
        try:
            issuance = await prepare_store_issuance(
                session,
                profile=profile,
                issuer=owner,
                customer=customer,
                days=int(days),
                device_limit=int(devices),
            )
        except StoreAccessError as exc:
            await callback.answer(str(exc)[:190], show_alert=True)
            return
    await callback.message.edit_text(
        "⚠️ <b>Подтвердите выдачу</b>\n\n"
        f"Клиент: <b>{_client_name(customer)}</b>\n"
        f"Срок: <b>+{days} дней</b>\n"
        f"Устройств: <b>{devices}</b>\n\n"
        "Если у клиента уже есть trial или подписка, будет продлён тот же Remnawave-пользователь и сохранён тот же ключ.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="✅ Выдать", callback_data=f"store_issue_confirm:{issuance.id}")],
            [InlineKeyboardButton(text="❌ Отмена", callback_data=f"store_client:{customer.id}")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("store_issue_confirm:"))
async def store_issue_confirm(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user or not callback.data:
        return
    issuance_id = int(callback.data.rsplit(":", 1)[1])
    await callback.answer("Выдаю подписку…")
    try:
        async with SessionFactory() as session:
            context = await _store_context(session, callback.from_user)
            if context is None:
                raise StoreAccessError("Магазин неактивен.")
            owner, profile = context
            issuance, account, remote = await apply_store_issuance(
                session,
                issuance_id=issuance_id,
                issuer=owner,
                remnawave=remnawave,
            )
            customer = await session.get(TelegramUser, issuance.customer_user_id)
            if customer is None:
                raise StoreAccessError("Клиент не найден.")
            subscription_url = await customer_subscription_url(
                session,
                telegram_user_id=customer.id,
                account=account,
                upstream_url=str(remote.get("subscriptionUrl") or ""),
            )
    except (StoreAccessError, StoreIssuanceBusy, RemnawaveError) as exc:
        await callback.message.edit_text(
            f"❌ <b>Выдача не выполнена</b>\n\n{escape(str(exc))}",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="⬅️ Кабинет", callback_data="store_cabinet")]
            ]),
        )
        return
    except Exception:
        log.exception("Unexpected store issuance failure for issuance %s", issuance_id)
        await callback.message.edit_text(
            "❌ <b>Выдача не выполнена</b>\n\nОшибка соединения с Remnawave. Операция сохранена; повторное подтверждение безопасно.",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="🔄 Проверить повторно", callback_data=f"store_issue_confirm:{issuance_id}")],
                [InlineKeyboardButton(text="⬅️ Кабинет", callback_data="store_cabinet")],
            ]),
        )
        return

    op_names = {"NEW": "Новая подписка", "TRIAL_TO_PAID": "Trial → подписка", "EXTEND": "Продление"}
    key_name = "существующий" if issuance.key_mode == "EXISTING" else "новый"
    customer_rows = []
    if subscription_url.startswith(("https://", "http://")):
        customer_rows.append([InlineKeyboardButton(text="🔗 Подключить VPN", url=subscription_url)])
    customer_rows.append([InlineKeyboardButton(text="🏠 Главное меню", callback_data="home")])
    try:
        await callback.bot.send_message(
            customer.telegram_id,
            "✅ <b>Магазин выдал вам VPN-подписку</b>\n\n"
            f"Магазин: <b>{escape(profile.store_name)}</b>\n"
            f"Срок: <b>+{issuance.requested_days} дней</b>\n"
            f"Устройств: <b>{issuance.requested_device_limit}</b>\n"
            f"Действует до: <b>{_date(remote.get('expireAt'))}</b>",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=customer_rows),
        )
    except Exception:
        pass
    admin_text = (
        "🏪 <b>Магазин выдал подписку</b>\n\n"
        f"Выдача: <b>#{issuance.id}</b> · <code>{escape(issuance.public_id)}</code>\n"
        f"Магазин: <b>{escape(profile.store_name)}</b> · #{profile.id}\n"
        f"Клиент: <b>{_client_name(customer)}</b>\n"
        f"Telegram ID: <code>{customer.telegram_id}</code>\n"
        f"Действие: <b>{op_names.get(issuance.operation_type, issuance.operation_type)}</b>\n"
        f"Срок: <b>+{issuance.requested_days} дней</b>\n"
        f"Устройств: <b>{issuance.requested_device_limit}</b>\n"
        f"Remnawave ID: <code>{issuance.remnawave_user_id}</code>\n"
        f"Ключ: <b>{key_name}</b>\n"
        f"Выдал: <code>{callback.from_user.id}</code>\n"
        f"Дата: <b>{_date(issuance.applied_at)}</b>"
    )
    for admin_id in settings.admin_ids:
        try:
            await callback.bot.send_message(
                admin_id,
                admin_text,
                reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                    [InlineKeyboardButton(text="📋 Выдача", callback_data=f"admin_store_issuance:{issuance.id}")],
                    [InlineKeyboardButton(text="👤 Клиент", callback_data=f"admin_client:{customer.id}")],
                    [InlineKeyboardButton(text="🏪 Магазин", callback_data=f"admin_reseller:{profile.id}")],
                ]),
            )
        except Exception:
            pass
    await callback.message.edit_text(
        "✅ <b>Подписка выдана</b>\n\n"
        f"Клиент: <b>{_client_name(customer)}</b>\n"
        f"Операция: <b>{op_names.get(issuance.operation_type, issuance.operation_type)}</b>\n"
        f"Ключ: <b>{key_name}</b>\n"
        f"Срок до: <b>{_date(remote.get('expireAt'))}</b>\n\n"
        "Администратор получил полную запись операции.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="👤 К клиенту", callback_data=f"store_client:{customer.id}")],
            [InlineKeyboardButton(text="📋 Все выдачи", callback_data="store_issuances")],
        ]),
    )


@router.callback_query(F.data == "store_issuances")
async def store_issuances(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user:
        return
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        if context is None:
            await callback.answer("Магазин неактивен.", show_alert=True)
            return
        _, profile = context
        rows_data = (await session.execute(
            select(StoreIssuance).where(StoreIssuance.reseller_profile_id == profile.id)
            .order_by(StoreIssuance.id.desc()).limit(30)
        )).scalars().all()
    rows = [[InlineKeyboardButton(
        text=f"#{row.id} · {row.status} · +{row.requested_days} дн.",
        callback_data=f"store_issuance:{row.id}",
    )] for row in rows_data]
    rows.append([InlineKeyboardButton(text="⬅️ Кабинет магазина", callback_data="store_cabinet")])
    await callback.message.edit_text(
        "📋 <b>Выданные подписки</b>\n\n" + ("Выберите операцию." if rows_data else "Выдач пока нет."),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("store_issuance:"))
async def store_issuance_card(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user or not callback.data:
        return
    issuance_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        row = await session.get(StoreIssuance, issuance_id)
        if context is None or row is None or row.reseller_profile_id != context[1].id:
            await callback.answer("Выдача не найдена.", show_alert=True)
            return
        customer = await session.get(TelegramUser, row.customer_user_id)
    await callback.message.edit_text(
        f"📋 <b>Выдача #{row.id}</b>\n\n"
        f"Клиент: <b>{_client_name(customer) if customer else '—'}</b>\n"
        f"Статус: <b>{row.status}</b>\n"
        f"Операция: <b>{row.operation_type or '—'}</b>\n"
        f"Срок: <b>+{row.requested_days} дней</b>\n"
        f"Устройств: <b>{row.requested_device_limit}</b>\n"
        f"Remnawave ID: <code>{row.remnawave_user_id or '—'}</code>\n"
        f"Ключ: <b>{row.key_mode or '—'}</b>\n"
        f"Дата: <b>{_date(row.applied_at or row.created_at)}</b>"
        + (f"\nОшибка: <code>{escape(row.error_message[:300])}</code>" if row.error_message else ""),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="👤 Клиент", callback_data=f"store_client:{row.customer_user_id}")],
            [InlineKeyboardButton(text="⬅️ Все выдачи", callback_data="store_issuances")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("store_devices:"))
async def store_devices(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user or not callback.data:
        return
    customer_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        context = await _store_context(session, callback.from_user)
        if context is None:
            await callback.answer("Магазин неактивен.", show_alert=True)
            return
        _, profile = context
        if not await store_owns_customer(session, profile=profile, customer_user_id=customer_id):
            await callback.answer("Нет доступа к клиенту.", show_alert=True)
            return
        policy = await ensure_store_policy(session, profile.id)
    values = list(range(1, min(20, int(policy.max_devices)) + 1))
    rows = [[InlineKeyboardButton(
        text=str(value), callback_data=f"store_devices_set:{customer_id}:{value}"
    ) for value in group] for group in _chunks(values, 5)]
    rows.append([InlineKeyboardButton(text="⬅️ Клиент", callback_data=f"store_client:{customer_id}")])
    await callback.message.edit_text(
        "📱 <b>Лимит устройств</b>\n\nВыберите новое значение:",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("store_devices_set:"))
async def store_devices_set(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user or not callback.data:
        return
    _, customer_id, value = callback.data.rsplit(":", 2)
    try:
        async with SessionFactory() as session:
            context = await _store_context(session, callback.from_user)
            customer = await session.get(TelegramUser, int(customer_id))
            if context is None or customer is None:
                raise StoreAccessError("Клиент не найден.")
            owner, profile = context
            account, updated = await store_change_devices(
                session,
                profile=profile,
                actor=owner,
                customer=customer,
                device_limit=int(value),
                remnawave=remnawave,
            )
    except (StoreAccessError, RemnawaveError) as exc:
        await callback.answer(str(exc)[:190], show_alert=True)
        return
    except Exception:
        log.exception("Unexpected store device update failure for customer %s", customer_id)
        await callback.answer("Ошибка соединения с Remnawave.", show_alert=True)
        return
    for admin_id in settings.admin_ids:
        try:
            await callback.bot.send_message(
                admin_id,
                "📱 <b>Магазин изменил лимит устройств</b>\n\n"
                f"Магазин: <b>{escape(profile.store_name)}</b> · #{profile.id}\n"
                f"Клиент: <b>{_client_name(customer)}</b> · <code>{customer.telegram_id}</code>\n"
                f"Remnawave ID: <code>{account.remnawave_user_id}</code>\n"
                f"Новый лимит: <b>{escape(str(updated.get('hwidDeviceLimit') or value))}</b>\n"
                f"Изменил: <code>{callback.from_user.id}</code>",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                    [InlineKeyboardButton(text="👤 Клиент", callback_data=f"admin_client:{customer.id}")],
                    [InlineKeyboardButton(text="🏪 Магазин", callback_data=f"admin_reseller:{profile.id}")],
                ]),
            )
        except Exception:
            pass
    await callback.answer("Лимит изменён", show_alert=True)
    await callback.message.edit_text(
        f"✅ Лимит клиента изменён: <b>{value}</b> устройств.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="👤 К клиенту", callback_data=f"store_client:{customer_id}")]
        ]),
    )
