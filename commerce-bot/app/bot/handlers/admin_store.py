from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

import logging
from html import escape

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.affiliate import ResellerProfile
from app.models.engagement import ReferralRelation
from app.models.store import StoreActionAudit, StoreIssuance
from app.models.user import TelegramUser
from app.services.store_directory import client_page
from app.services.audit import audit_admin_action
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.store import (
    StoreAccessError,
    admin_store_subscription_action,
    ensure_store_policy,
)
from app.services.users import upsert_telegram_user

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)
log = logging.getLogger(__name__)


def _is_admin(telegram_id: int) -> bool:
    return telegram_id in settings.admin_ids


def _name(user: TelegramUser | None) -> str:
    if user is None:
        return "—"
    if user.username:
        return f"@{escape(user.username)}"
    return escape(" ".join(x for x in (user.first_name, user.last_name) if x) or str(user.telegram_id))


class StorePolicyEdit(StatesGroup):
    durations = State()
    max_devices = State()
    monthly_limit = State()


class StoreAdminReason(StatesGroup):
    value = State()


@router.callback_query(F.data.startswith("admin_store_policy:"))
async def admin_store_policy(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    await state.clear()
    profile_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        profile = await session.get(ResellerProfile, profile_id)
        if profile is None:
            await callback.answer("Магазин не найден.", show_alert=True)
            return
        policy = await ensure_store_policy(session, profile.id)
    durations = ", ".join(str(value) for value in sorted(policy.allowed_duration_days or [])) or "—"
    await callback.message.edit_text(
        f"⚙️ <b>Права магазина #{profile.id}</b>\n\n"
        f"Магазин: <b>{escape(profile.store_name)}</b>\n"
        f"Выдача: {'✅' if policy.can_issue else '⛔'}\n"
        f"Продление существующих: {'✅' if policy.can_extend else '⛔'}\n"
        f"Изменение устройств: {'✅' if policy.can_change_devices else '⛔'}\n"
        f"Разрешённые сроки: <b>{durations} дней</b>\n"
        f"Максимум устройств: <b>{policy.max_devices}</b>\n"
        f"Лимит выдач в месяц: <b>{policy.monthly_issue_limit}</b>\n"
        "Комиссия за ручную выдачу: <b>⛔ не начисляется</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="✅/⛔ Выдача", callback_data=f"admin_store_toggle:{profile.id}:issue")],
            [InlineKeyboardButton(text="✅/⛔ Продление", callback_data=f"admin_store_toggle:{profile.id}:extend")],
            [InlineKeyboardButton(text="✅/⛔ Устройства", callback_data=f"admin_store_toggle:{profile.id}:devices")],
            [InlineKeyboardButton(text="📅 Разрешённые сроки", callback_data=f"admin_store_edit:{profile.id}:durations")],
            [InlineKeyboardButton(text="📱 Максимум устройств", callback_data=f"admin_store_edit:{profile.id}:devices")],
            [InlineKeyboardButton(text="📊 Месячный лимит", callback_data=f"admin_store_edit:{profile.id}:limit")],
            [InlineKeyboardButton(text="⬅️ Магазин", callback_data=f"admin_reseller:{profile.id}")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_store_toggle:"))
async def admin_store_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    _, profile_id, target = callback.data.rsplit(":", 2)
    async with SessionFactory() as session:
        profile = await session.get(ResellerProfile, int(profile_id))
        if profile is None:
            await callback.answer("Магазин не найден.", show_alert=True)
            return
        policy = await ensure_store_policy(session, profile.id)
        if target == "issue":
            policy.can_issue = not policy.can_issue
            value = policy.can_issue
        elif target == "extend":
            policy.can_extend = not policy.can_extend
            value = policy.can_extend
        elif target == "devices":
            policy.can_change_devices = not policy.can_change_devices
            value = policy.can_change_devices
        else:
            return
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="store_policy_toggle",
            details={"profile_id": profile.id, "right": target, "enabled": value},
            commit=False,
        )
        await session.commit()
    await callback.answer("Включено" if value else "Выключено")
    await callback.message.edit_text(
        "✅ Настройка сохранена.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⚙️ К правам магазина", callback_data=f"admin_store_policy:{profile_id}")]
        ]),
    )


@router.callback_query(F.data.startswith("admin_store_edit:"))
async def admin_store_edit(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    _, profile_id, target = callback.data.rsplit(":", 2)
    await state.update_data(store_profile_id=int(profile_id), store_policy_target=target)
    if target == "durations":
        await state.set_state(StorePolicyEdit.durations)
        prompt = (
            "📅 <b>Разрешённые сроки</b>\n\nВведите дни через запятую. "
            "Например: <code>30,90,180,365</code>. До 8 вариантов, каждый от 1 до 3650."
        )
    elif target == "devices":
        await state.set_state(StorePolicyEdit.max_devices)
        prompt = "📱 <b>Максимум устройств</b>\n\nВведите целое число от 1 до 20."
    elif target == "limit":
        await state.set_state(StorePolicyEdit.monthly_limit)
        prompt = "📊 <b>Месячный лимит выдач</b>\n\nВведите целое число от 1 до 10000."
    else:
        return
    await callback.message.edit_text(prompt + "\n\n/cancel — отмена")
    await callback.answer()


async def _save_policy_value(message: Message, state: FSMContext, target: str):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    data = await state.get_data()
    profile_id = int(data.get("store_profile_id") or 0)
    if raw == "/cancel":
        await state.clear()
        await message.answer("Изменение отменено.")
        return
    try:
        if target == "durations":
            value = sorted({int(part.strip()) for part in raw.split(",") if part.strip()})
            if not value or len(value) > 8 or any(days < 1 or days > 3650 for days in value):
                raise ValueError
        else:
            value = int(raw)
            maximum = 20 if target == "devices" else 10000
            if not 1 <= value <= maximum:
                raise ValueError
    except ValueError:
        await message.answer("❌ Некорректное значение. Проверьте диапазон и попробуйте снова или /cancel.")
        return
    async with SessionFactory() as session:
        profile = await session.get(ResellerProfile, profile_id)
        if profile is None:
            await state.clear()
            await message.answer("Магазин не найден.")
            return
        policy = await ensure_store_policy(session, profile.id)
        if target == "durations":
            policy.allowed_duration_days = value
        elif target == "devices":
            policy.max_devices = value
        else:
            policy.monthly_issue_limit = value
        await audit_admin_action(
            session,
            admin_telegram_id=message.from_user.id,
            action="store_policy_edit",
            details={"profile_id": profile.id, "field": target, "value": value},
            commit=False,
        )
        await session.commit()
    await state.clear()
    await message.answer(
        "✅ Настройка магазина сохранена.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⚙️ Права магазина", callback_data=f"admin_store_policy:{profile_id}")]
        ]),
    )


@router.message(StorePolicyEdit.durations)
async def admin_store_durations_value(message: Message, state: FSMContext):
    await _save_policy_value(message, state, "durations")


@router.message(StorePolicyEdit.max_devices)
async def admin_store_devices_value(message: Message, state: FSMContext):
    await _save_policy_value(message, state, "devices")


@router.message(StorePolicyEdit.monthly_limit)
async def admin_store_limit_value(message: Message, state: FSMContext):
    await _save_policy_value(message, state, "limit")


@router.callback_query(F.data.regexp(r"^admin_store_clients:[1-9][0-9]{0,15}(?::[0-9]{1,7})?$"))
async def admin_store_clients(callback: CallbackQuery):
    if not callback.message or callback.message.chat.type != "private" or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    _, profile_value, *page_value = callback.data.split(":")
    profile_id, page = int(profile_value), int(page_value[0]) if page_value else 0
    async with SessionFactory() as session:
        profile = await session.get(ResellerProfile, profile_id)
        if profile is None:
            await callback.answer("Магазин не найден.", show_alert=True)
            return
        clients, total = await client_page(session, profile, page, 12)
    rows = [[InlineKeyboardButton(text=f"👤 {_name(user)}"[:60], callback_data=f"admin_client:{user.id}")]
            for user in clients]
    navigation = []
    if page:
        navigation.append(InlineKeyboardButton(text="‹ Назад", callback_data=f"admin_store_clients:{profile_id}:{page - 1}"))
    if (page + 1) * 12 < total:
        navigation.append(InlineKeyboardButton(text="Далее ›", callback_data=f"admin_store_clients:{profile_id}:{page + 1}"))
    if navigation:
        rows.append(navigation)
    rows.append([InlineKeyboardButton(text="⬅️ Магазин", callback_data=f"admin_reseller:{profile.id}")])
    await callback.message.edit_text(
        f"👥 <b>Клиенты магазина {escape(profile.store_name)}</b>\n\nКлиентов: <b>{total}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_store_issuances")
@router.callback_query(F.data.startswith("admin_store_issuances:"))
async def admin_store_issuances(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    profile_id = int(callback.data.rsplit(":", 1)[1]) if ":" in callback.data else None
    async with SessionFactory() as session:
        query = select(StoreIssuance).order_by(StoreIssuance.id.desc()).limit(50)
        if profile_id is not None:
            query = query.where(StoreIssuance.reseller_profile_id == profile_id)
        issuances = (await session.execute(query)).scalars().all()
        profile = None if profile_id is None else await session.get(ResellerProfile, profile_id)
    rows = [[InlineKeyboardButton(
        text=f"#{row.id} · {row.status} · RW {row.remnawave_user_id or '—'}",
        callback_data=f"admin_store_issuance:{row.id}",
    )] for row in issuances]
    back = f"admin_reseller:{profile_id}" if profile_id is not None else "admin_resellers"
    rows.append([InlineKeyboardButton(text="⬅️ Назад", callback_data=back)])
    title = f" магазина {escape(profile.store_name)}" if profile else ""
    await callback.message.edit_text(
        f"📋 <b>Выдачи{title}</b>\n\n" + ("Выберите запись." if issuances else "Выдач пока нет."),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_store_issuance:"))
async def admin_store_issuance(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    await state.clear()
    issuance_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        row = await session.get(StoreIssuance, issuance_id)
        if row is None:
            await callback.answer("Выдача не найдена.", show_alert=True)
            return
        profile = await session.get(ResellerProfile, row.reseller_profile_id)
        customer = await session.get(TelegramUser, row.customer_user_id)
        audit_count = int(await session.scalar(
            select(func.count()).select_from(StoreActionAudit).where(StoreActionAudit.issuance_id == row.id)
        ) or 0)
    action_rows = []
    if row.status == "APPLIED" and row.vpn_account_id is not None:
        action_rows = [
            [
                InlineKeyboardButton(text="➕ 30 дней", callback_data=f"admin_store_action:{row.id}:ADD_DAYS:30"),
                InlineKeyboardButton(text="➖ 30 дней", callback_data=f"admin_store_action:{row.id}:REMOVE_DAYS:30"),
            ],
            [
                InlineKeyboardButton(text="📱 1", callback_data=f"admin_store_action:{row.id}:SET_DEVICES:1"),
                InlineKeyboardButton(text="📱 3", callback_data=f"admin_store_action:{row.id}:SET_DEVICES:3"),
                InlineKeyboardButton(text="📱 5", callback_data=f"admin_store_action:{row.id}:SET_DEVICES:5"),
            ],
            [InlineKeyboardButton(text="♻️ Перевыпустить ключ", callback_data=f"admin_store_action:{row.id}:REVOKE_KEY:0")],
            [InlineKeyboardButton(text="⛔ Отключить", callback_data=f"admin_store_action:{row.id}:DISABLE:0")],
            [InlineKeyboardButton(text="🗑 Удалить подписку", callback_data=f"admin_store_action:{row.id}:DELETE:0")],
        ]
    action_rows.extend([
        [InlineKeyboardButton(text="👤 Клиент", callback_data=f"admin_client:{row.customer_user_id}")],
        [InlineKeyboardButton(text="🏪 Магазин", callback_data=f"admin_reseller:{row.reseller_profile_id}")],
        [InlineKeyboardButton(text="⬅️ Все выдачи", callback_data="admin_store_issuances")],
    ])
    await callback.message.edit_text(
        f"📋 <b>Выдача #{row.id}</b>\n\n"
        f"Магазин: <b>{escape(profile.store_name) if profile else '—'}</b>\n"
        f"Клиент: <b>{_name(customer)}</b> · <code>{customer.telegram_id if customer else '—'}</code>\n"
        f"Статус: <b>{row.status}</b>\n"
        f"Операция: <b>{row.operation_type or '—'}</b>\n"
        f"Срок выдачи: <b>+{row.requested_days} дней</b>\n"
        f"Устройств: <b>{row.requested_device_limit}</b>\n"
        f"Remnawave ID: <code>{row.remnawave_user_id or '—'}</code>\n"
        f"Ключ: <b>{row.key_mode or '—'}</b>\n"
        f"Записей аудита: <b>{audit_count}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=action_rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_store_action:"))
async def admin_store_action(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    _, issuance_id, action, value = callback.data.rsplit(":", 3)
    await state.update_data(
        store_issuance_id=int(issuance_id),
        store_admin_action=action,
        store_admin_value=int(value),
    )
    await state.set_state(StoreAdminReason.value)
    if action == "DELETE":
        prompt = (
            "🗑 <b>Удаление подписки</b>\n\nЭто удалит пользователя в Remnawave и локальную VPN-связь. "
            "Для подтверждения напишите: <code>УДАЛИТЬ причина</code>"
        )
    else:
        labels = {
            "ADD_DAYS": "добавления срока",
            "REMOVE_DAYS": "уменьшения срока",
            "SET_DEVICES": "изменения устройств",
            "REVOKE_KEY": "перевыпуска ключа",
            "DISABLE": "отключения подписки",
        }
        prompt = f"✏️ Укажите причину {labels.get(action, 'изменения')} одним сообщением."
    await callback.message.edit_text(prompt + "\n\n/cancel — отмена")
    await callback.answer()


@router.message(StoreAdminReason.value)
async def admin_store_action_reason(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    data = await state.get_data()
    issuance_id = int(data.get("store_issuance_id") or 0)
    action = str(data.get("store_admin_action") or "")
    value = int(data.get("store_admin_value") or 0)
    if raw == "/cancel":
        await state.clear()
        await message.answer("Действие отменено.")
        return
    if action == "DELETE":
        if not raw.upper().startswith("УДАЛИТЬ "):
            await message.answer("Для подтверждения напишите: УДАЛИТЬ и причину после пробела.")
            return
        reason = raw[len("УДАЛИТЬ "):].strip()
    else:
        reason = raw
    try:
        async with SessionFactory() as session:
            issuance = await session.get(StoreIssuance, issuance_id)
            if issuance is None:
                raise StoreAccessError("Выдача не найдена.")
            actor = await upsert_telegram_user(session, message.from_user)
            result = await admin_store_subscription_action(
                session,
                issuance=issuance,
                actor=actor,
                action=action,
                value=value,
                reason=reason,
                operation_key=f"telegram-message:{message.chat.id}:{message.message_id}",
                remnawave=remnawave,
            )
            await audit_admin_action(
                session,
                admin_telegram_id=message.from_user.id,
                action=f"store_subscription_{action.lower()}",
                telegram_user_id=issuance.customer_user_id,
                vpn_account_id=issuance.vpn_account_id,
                remnawave_user_id=issuance.remnawave_user_id,
                details={"issuance_id": issuance.id, "value": value, "reason": reason},
            )
            customer = await session.get(TelegramUser, issuance.customer_user_id)
    except (StoreAccessError, RemnawaveError, ValueError) as exc:
        await message.answer(f"❌ {escape(str(exc))}\n\nВведите исправленную причину или /cancel.")
        return
    except Exception:
        log.exception("Unexpected admin store action failure for issuance %s", issuance_id)
        await state.clear()
        await message.answer(
            "❌ Ошибка соединения с Remnawave. Откройте карточку выдачи и проверьте текущее состояние перед повтором.",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="📋 К выдаче", callback_data=f"admin_store_issuance:{issuance_id}")]
            ]),
        )
        return
    await state.clear()
    try:
        if customer:
            await message.bot.send_message(
                customer.telegram_id,
                f"ℹ️ Администратор изменил вашу VPN-подписку.\nДействие: <b>{escape(action)}</b>."
            )
    except Exception:
        pass
    status = escape(str((result or {}).get("status") or ("DELETED" if action == "DELETE" else "OK")))
    await message.answer(
        f"✅ Действие выполнено.\nСтатус: <b>{status}</b>\nПричина записана в аудит.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="📋 К выдаче", callback_data=f"admin_store_issuance:{issuance_id}")]
        ]),
    )
