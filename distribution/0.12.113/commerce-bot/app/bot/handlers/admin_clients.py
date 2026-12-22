from __future__ import annotations

from app.services.vpn_provider import create_vpn_client
import hashlib

from datetime import UTC, datetime, timedelta
from html import escape
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import func, or_, select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.audit import AdminAuditLog
from app.models.commerce import Order, Plan
from app.models.legacy import LegacyCustomer
from app.models.user import TelegramUser
from app.services.store_directory import shops_for_customer
from app.models.sync_exclusion import VpnSyncExclusion
from app.models.vpn_account import VpnAccount
from app.services.audit import audit_admin_action
from app.services.remnawave import RemnawaveClient, RemnawaveError

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


class AdminClientEdit(StatesGroup):
    search = State()
    value = State()


def _is_admin(telegram_id: int) -> bool:
    return telegram_id in settings.admin_ids


def _admin_tz():
    try:
        return ZoneInfo(settings.admin_timezone)
    except ZoneInfoNotFoundError:
        return UTC


def _format_dt(value) -> str:
    if not value:
        return "—"
    try:
        if isinstance(value, datetime):
            dt = value
        else:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(_admin_tz()).strftime("%d.%m.%Y %H:%M")
    except Exception:
        return escape(str(value))


def _parse_dt(value) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception:
        return None


def _format_bytes(value) -> str:
    if not value:
        return "0 ГБ"
    return f"{float(value) / 1024**3:.2f} ГБ"


def _format_device_limit(value) -> str:
    if value is None:
        return "⚙️ Fallback Remnawave"
    try:
        number = int(value)
    except (TypeError, ValueError):
        return escape(str(value))
    return "♾ Без ограничения" if number <= 0 else str(number)


def _squads_from_user(user: dict) -> list[str]:
    raw = user.get("activeInternalSquads") or user.get("internalSquads") or []
    result: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                result.append(item)
            elif isinstance(item, dict):
                value = item.get("uuid") or item.get("id")
                if value:
                    result.append(str(value))
    return result


def _client_menu(local_user_id: int, accounts: list[VpnAccount], excluded_count: int = 0) -> InlineKeyboardMarkup:
    rows = []
    for index, account in enumerate(accounts, start=1):
        label = account.remnawave_username or f"Remnawave #{account.remnawave_user_id}"
        rows.append(
            [InlineKeyboardButton(text=f"🔑 {index}. {label}"[:60], callback_data=f"admin_vpn:{account.id}")]
        )
    if excluded_count:
        rows.append([InlineKeyboardButton(text=f"🚫 Отключённые связи: {excluded_count}", callback_data=f"admin_exclusions:{local_user_id}")])
    rows.extend(
        [
            [InlineKeyboardButton(text="🎁 Выдать новую VPN-подписку", callback_data=f"admin_gift:{local_user_id}")],
            [InlineKeyboardButton(text="🧾 Заказы клиента", callback_data=f"admin_client_orders:{local_user_id}")],
            [InlineKeyboardButton(text="⬅️ Клиенты", callback_data="admin_clients")],
        ]
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def _account_menu(account: VpnAccount, status: str) -> InlineKeyboardMarkup:
    toggle = "✅ Включить" if status == "DISABLED" else "⛔ Отключить"
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="➕ 30 дней", callback_data=f"admin_vpn_add30:{account.id}"),
                InlineKeyboardButton(text="➕ Другой срок", callback_data=f"admin_vpn_edit:add:{account.id}"),
            ],
            [
                InlineKeyboardButton(text="➖ Уменьшить срок", callback_data=f"admin_vpn_edit:subtract:{account.id}"),
                InlineKeyboardButton(text="📅 Точная дата", callback_data=f"admin_vpn_edit:expire:{account.id}"),
            ],
            [
                InlineKeyboardButton(text="📱 Устройства", callback_data=f"admin_vpn_edit:devices:{account.id}"),
                InlineKeyboardButton(text="🌐 Трафик", callback_data=f"admin_vpn_edit:traffic:{account.id}"),
            ],
            [InlineKeyboardButton(text="🧩 Squads", callback_data=f"admin_vpn_edit:squads:{account.id}")],
            [InlineKeyboardButton(text=toggle, callback_data=f"admin_vpn_toggle_confirm:{account.id}")],
            [
                InlineKeyboardButton(text="♻️ Сбросить трафик", callback_data=f"admin_vpn_reset_confirm:{account.id}"),
                InlineKeyboardButton(text="🔗 Сбросить ссылку", callback_data=f"admin_vpn_revoke_confirm:{account.id}"),
            ],
            [InlineKeyboardButton(text="🔌 Отвязать от бота", callback_data=f"admin_vpn_unlink_confirm:{account.id}")],
            [InlineKeyboardButton(text="⬅️ Клиент", callback_data=f"admin_client:{account.telegram_user_id}")],
        ]
    )


async def _render_client(callback: CallbackQuery, local_user_id: int) -> None:
    if not callback.message or callback.message.chat.type != "private":
        return
    async with SessionFactory() as session:
        user = await session.get(TelegramUser, local_user_id)
        if not user:
            await callback.answer("Клиент не найден.", show_alert=True)
            return
        accounts = (
            await session.execute(
                select(VpnAccount).where(VpnAccount.telegram_user_id == user.id).order_by(VpnAccount.id)
            )
        ).scalars().all()
        legacy_count = await session.scalar(
            select(func.count()).select_from(LegacyCustomer).where(LegacyCustomer.telegram_user_id == user.id)
        )
        order_count = await session.scalar(
            select(func.count()).select_from(Order).where(Order.telegram_user_id == user.id)
        )
        excluded_count = await session.scalar(
            select(func.count()).select_from(VpnSyncExclusion).where(VpnSyncExclusion.telegram_user_id == user.id)
        )

        shops = await shops_for_customer(session, user.id)

    full_name = " ".join(x for x in [user.first_name, user.last_name] if x) or "—"
    await callback.message.edit_text(
        "👤 <b>Клиент</b>\n\n"
        f"Local ID: <code>{user.id}</code>\n"
        f"Telegram ID: <code>{user.telegram_id}</code>\n"
        f"Username: {'@' + escape(user.username) if user.username else '—'}\n"
        f"Имя: {escape(full_name)}\n"
        f"Trial использован: {'да' if user.trial_used else 'нет'}\n"
        f"Магазины: {', '.join(escape(shop[:64]) for shop in shops[:5]) or '—'}\n"
        f"VPN-подписок: <b>{len(accounts)}</b>\n"
        f"Legacy-записей: <b>{legacy_count or 0}</b>\n"
        f"Заказов: <b>{order_count or 0}</b>\n"
        f"Отключённых автосвязей: <b>{excluded_count or 0}</b>\n"
        f"Регистрация: {_format_dt(user.created_at)}",
        reply_markup=_client_menu(user.id, list(accounts), int(excluded_count or 0)),
    )


@router.callback_query(F.data == "admin_clients")
async def admin_clients(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        total = await session.scalar(select(func.count()).select_from(TelegramUser))
        links = await session.scalar(select(func.count()).select_from(VpnAccount))
        legacy_pending = await session.scalar(
            select(func.count()).select_from(LegacyCustomer).where(LegacyCustomer.telegram_user_id.is_(None))
        )
    await callback.message.edit_text(
        "👥 <b>Клиенты</b>\n\n"
        f"Telegram-клиентов: <b>{total or 0}</b>\n"
        f"Связей Remnawave: <b>{links or 0}</b>\n"
        f"Legacy без Telegram: <b>{legacy_pending or 0}</b>\n\n"
        "Поиск работает по Telegram ID, username, имени, Remnawave userId/username и legacy ID.",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="🔎 Найти клиента", callback_data="admin_clients_search")],
                [InlineKeyboardButton(text="👥 Последние клиенты", callback_data="admin_clients_recent")],
                [InlineKeyboardButton(text="🕓 Legacy без Telegram", callback_data="admin_clients_legacy")],
                [InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")],
            ]
        ),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_clients_recent")
async def admin_clients_recent(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        users = (await session.execute(select(TelegramUser).order_by(TelegramUser.id.desc()).limit(20))).scalars().all()
    rows = []
    for user in users:
        label = f"{user.telegram_id} · @{user.username}" if user.username else str(user.telegram_id)
        rows.append([InlineKeyboardButton(text=label[:60], callback_data=f"admin_client:{user.id}")])
    rows.append([InlineKeyboardButton(text="⬅️ Клиенты", callback_data="admin_clients")])
    await callback.message.edit_text(
        "👥 <b>Последние клиенты</b>", reply_markup=InlineKeyboardMarkup(inline_keyboard=rows)
    )
    await callback.answer()


@router.callback_query(F.data == "admin_clients_legacy")
async def admin_clients_legacy(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        rows_db = (
            await session.execute(
                select(LegacyCustomer)
                .where(LegacyCustomer.telegram_user_id.is_(None))
                .order_by(LegacyCustomer.id)
                .limit(30)
            )
        ).scalars().all()
    rows = []
    for item in rows_db:
        label = item.display_name or item.username or item.raw_telegram_identifier or item.legacy_user_id
        rows.append([InlineKeyboardButton(text=f"🕓 {label}"[:60], callback_data=f"admin_legacy:{item.id}")])
    rows.append([InlineKeyboardButton(text="⬅️ Клиенты", callback_data="admin_clients")])
    await callback.message.edit_text(
        "🕓 <b>Legacy-клиенты без Telegram-привязки</b>\n\n"
        "Эти записи сохранены после миграции, но пока не могут управляться как Telegram-клиенты.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_legacy:"))
async def admin_legacy_card(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    legacy_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        item = await session.get(LegacyCustomer, legacy_id)
    if not item:
        await callback.answer("Legacy-запись не найдена.", show_alert=True)
        return
    await callback.message.edit_text(
        "🕓 <b>Legacy-клиент</b>\n\n"
        f"Legacy user ID: <code>{escape(item.legacy_user_id)}</code>\n"
        f"Старый идентификатор: <code>{escape(item.raw_telegram_identifier or '—')}</code>\n"
        f"Тип: {escape(item.identifier_kind)}\n"
        f"Username: @{escape(item.username) if item.username else '—'}\n"
        f"Имя: {escape(item.display_name or '—')}\n"
        f"Баллы: {item.points}\n"
        f"Реферальный код: <code>{escape(item.referral_code or '—')}</code>\n\n"
        "После первого входа клиента в нового бота запись можно будет связать с настоящим Telegram ID.",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="⬅️ Legacy", callback_data="admin_clients_legacy")]]
        ),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_clients_search")
async def admin_clients_search(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(AdminClientEdit.search)
    await callback.message.edit_text(
        "🔎 <b>Поиск клиента</b>\n\n"
        "Введите Telegram ID, @username, имя, Remnawave userId/username или legacy ID.\n\n"
        "/cancel — отмена"
    )
    await callback.answer()


@router.message(AdminClientEdit.search)
async def admin_clients_search_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    text = (message.text or "").strip()
    if text == "/cancel":
        await state.clear()
        await message.answer("Поиск отменён.")
        return
    if not text:
        await message.answer("Введите значение для поиска.")
        return
    needle = text.lstrip("@").strip()
    numeric = int(needle) if needle.isdigit() else None
    pattern = f"%{needle}%"

    async with SessionFactory() as session:
        conditions = [
            TelegramUser.username.ilike(pattern),
            TelegramUser.first_name.ilike(pattern),
            TelegramUser.last_name.ilike(pattern),
        ]
        if numeric is not None:
            conditions.append(TelegramUser.telegram_id == numeric)
            conditions.append(TelegramUser.id == numeric)
        local_users = (
            await session.execute(select(TelegramUser).where(or_(*conditions)).limit(10))
        ).scalars().all()

        account_conditions = [VpnAccount.remnawave_username.ilike(pattern)]
        if numeric is not None:
            account_conditions.append(VpnAccount.remnawave_user_id == numeric)
        accounts = (
            await session.execute(select(VpnAccount).where(or_(*account_conditions)).limit(10))
        ).scalars().all()
        for account in accounts:
            user = await session.get(TelegramUser, account.telegram_user_id)
            if user and all(existing.id != user.id for existing in local_users):
                local_users.append(user)

        legacy_conditions = [
            LegacyCustomer.legacy_user_id.ilike(pattern),
            LegacyCustomer.raw_telegram_identifier.ilike(pattern),
            LegacyCustomer.username.ilike(pattern),
            LegacyCustomer.display_name.ilike(pattern),
        ]
        legacy = (
            await session.execute(select(LegacyCustomer).where(or_(*legacy_conditions)).limit(10))
        ).scalars().all()

    await state.clear()
    rows = []
    for user in local_users[:10]:
        label = f"👤 {user.telegram_id}" + (f" · @{user.username}" if user.username else "")
        rows.append([InlineKeyboardButton(text=label[:60], callback_data=f"admin_client:{user.id}")])
    for item in legacy:
        if item.telegram_user_id and any(user.id == item.telegram_user_id for user in local_users):
            continue
        label = item.display_name or item.username or item.raw_telegram_identifier or item.legacy_user_id
        if item.telegram_user_id:
            rows.append([InlineKeyboardButton(text=f"👤 {label}"[:60], callback_data=f"admin_client:{item.telegram_user_id}")])
        else:
            rows.append([InlineKeyboardButton(text=f"🕓 {label}"[:60], callback_data=f"admin_legacy:{item.id}")])
    rows.append([InlineKeyboardButton(text="⬅️ Клиенты", callback_data="admin_clients")])
    await message.answer(
        f"🔎 <b>Результаты для:</b> {escape(text)}\n\nНайдено: {max(0, len(rows)-1)}",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )


@router.callback_query(F.data.startswith("admin_client:"))
async def admin_client_card(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id):
        return
    local_user_id = int(callback.data.rsplit(":", 1)[1])
    await _render_client(callback, local_user_id)
    await callback.answer()


@router.callback_query(F.data.startswith("admin_vpn:"))
async def admin_vpn_card(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    account_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        account = await session.get(VpnAccount, account_id)
    if not account:
        await callback.answer("Связь VPN не найдена.", show_alert=True)
        return
    try:
        rw = await remnawave.get_user(account.remnawave_user_id)
    except RemnawaveError as exc:
        await callback.message.edit_text(
            f"⚠️ Remnawave недоступен.\n\n<code>{escape(str(exc)[:500])}</code>",
            reply_markup=InlineKeyboardMarkup(
                inline_keyboard=[[InlineKeyboardButton(text="⬅️ Клиент", callback_data=f"admin_client:{account.telegram_user_id}")]]
            ),
        )
        await callback.answer()
        return
    if not rw:
        await callback.answer("Пользователь Remnawave не найден.", show_alert=True)
        return
    limit = int(rw.get("trafficLimitBytes") or 0)
    traffic = "♾ Безлимит" if limit == 0 else f"{_format_bytes(rw.get('usedTrafficBytes'))} / {_format_bytes(limit)}"
    squads = _squads_from_user(rw)
    await callback.message.edit_text(
        "🔑 <b>VPN-подписка</b>\n\n"
        f"Local link ID: <code>{account.id}</code>\n"
        f"Remnawave userId: <code>{account.remnawave_user_id}</code>\n"
        f"Username: <code>{escape(str(rw.get('username') or account.remnawave_username or '—'))}</code>\n"
        f"Статус: <b>{escape(str(rw.get('status') or '—'))}</b>\n"
        f"Действует до: <b>{_format_dt(rw.get('expireAt'))}</b>\n"
        f"📱 Устройств: <b>{_format_device_limit(rw.get('hwidDeviceLimit'))}</b>\n"
        f"🌐 Трафик: <b>{traffic}</b>\n"
        f"🧩 Squads: <code>{escape(', '.join(squads) if squads else '—')}</code>\n"
        f"🔗 Ссылка: <code>{escape(str(rw.get('subscriptionUrl') or '—'))}</code>\n"
        f"Источник связи: {escape(account.source)}",
        reply_markup=_account_menu(account, str(rw.get("status") or "")),
    )
    await callback.answer()


async def _get_admin_account(account_id: int) -> tuple[VpnAccount | None, TelegramUser | None]:
    async with SessionFactory() as session:
        account = await session.get(VpnAccount, account_id)
        user = await session.get(TelegramUser, account.telegram_user_id) if account else None
        return account, user


@router.callback_query(F.data.startswith("admin_vpn_add30:"))
async def admin_vpn_add30(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    account_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        account = await session.get(VpnAccount, account_id)
        if not account:
            await callback.answer("Подписка не найдена.", show_alert=True)
            return
        try:
            rw = await remnawave.with_operation(f"telegram-callback:{callback.id}").extend_user(account.remnawave_user_id, 30)
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="vpn_extend",
                telegram_user_id=account.telegram_user_id,
                vpn_account_id=account.id,
                remnawave_user_id=account.remnawave_user_id,
                details={"days": 30},
            )
        except Exception as exc:
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="vpn_extend",
                status="FAILED",
                telegram_user_id=account.telegram_user_id,
                vpn_account_id=account.id,
                remnawave_user_id=account.remnawave_user_id,
                details={"days": 30, "error": str(exc)[:500]},
            )
            await callback.answer(f"Ошибка: {str(exc)[:160]}", show_alert=True)
            return
    await callback.answer("✅ Добавлено 30 дней.", show_alert=True)
    await callback.message.edit_text(
        f"✅ Добавлено 30 дней.\nНовый срок: <b>{_format_dt((rw or {}).get('expireAt'))}</b>",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="🔑 Открыть подписку", callback_data=f"admin_vpn:{account_id}")]]
        ),
    )


_EDIT_PROMPTS = {
    "add": "Введите количество дней для добавления (1–3650).",
    "subtract": "Введите количество дней, которое нужно убрать (1–3650).",
    "expire": "Введите новую дату окончания в формате ДД.ММ.ГГГГ ЧЧ:ММ. Часовой пояс: {tz}.",
    "devices": "Введите лимит устройств. 0 = без ограничения.",
    "traffic": "Введите лимит трафика в ГБ. 0 = безлимит.",
    "squads": "Введите UUID Internal Squads через запятую. Отправьте - чтобы очистить список.",
}


@router.callback_query(F.data.startswith("admin_vpn_edit:"))
async def admin_vpn_edit(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    parts = callback.data.split(":")
    if len(parts) != 3 or parts[1] not in _EDIT_PROMPTS:
        await callback.answer("Некорректное действие.", show_alert=True)
        return
    action = parts[1]
    account_id = int(parts[2])
    account, _ = await _get_admin_account(account_id)
    if not account:
        await callback.answer("Подписка не найдена.", show_alert=True)
        return
    await state.set_state(AdminClientEdit.value)
    await state.update_data(action=action, account_id=account_id)
    await callback.message.edit_text(
        "✏️ <b>Изменение подписки</b>\n\n" + _EDIT_PROMPTS[action].format(tz=settings.admin_timezone) + "\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(AdminClientEdit.value)
async def admin_vpn_edit_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    text = (message.text or "").strip()
    data = await state.get_data()
    action = data.get("action")
    account_id = int(data.get("account_id") or 0)
    if text == "/cancel":
        await state.clear()
        await message.answer("Изменение отменено.")
        return
    if action not in _EDIT_PROMPTS or not account_id:
        await state.clear()
        await message.answer("Состояние редактирования потеряно. Откройте карточку подписки заново.")
        return

    async with SessionFactory() as session:
        account = await session.get(VpnAccount, account_id)
        if not account:
            await state.clear()
            await message.answer("Подписка не найдена.")
            return
        try:
            before = await remnawave.get_user(account.remnawave_user_id)
            if not before:
                raise RemnawaveError("Пользователь Remnawave не найден")
            details: dict = {"input": text}
            if action == "add":
                days = int(text)
                if not 1 <= days <= 3650:
                    raise ValueError("Допустимо 1–3650 дней")
                after = await remnawave.with_operation(f"telegram-message:{message.chat.id}:{message.message_id}").extend_user(account.remnawave_user_id, days)
                details["days"] = days
            elif action == "subtract":
                days = int(text)
                if not 1 <= days <= 3650:
                    raise ValueError("Допустимо 1–3650 дней")
                current = _parse_dt(before.get("expireAt"))
                if current is None:
                    raise ValueError("У Remnawave отсутствует корректная дата окончания")
                target = max(datetime.now(UTC), current - timedelta(days=days))
                after = await remnawave.update_user(account.remnawave_user_id, expire_at=target.isoformat())
                details.update({"days": -days, "expireAt": target.isoformat()})
            elif action == "expire":
                local_dt = datetime.strptime(text, "%d.%m.%Y %H:%M").replace(tzinfo=_admin_tz())
                target = local_dt.astimezone(UTC)
                after = await remnawave.update_user(account.remnawave_user_id, expire_at=target.isoformat())
                details["expireAt"] = target.isoformat()
            elif action == "devices":
                value = int(text)
                if not 0 <= value <= 1000:
                    raise ValueError("Допустимо 0–1000")
                after = await remnawave.update_user(account.remnawave_user_id, device_limit=value)
                details["deviceLimit"] = value
            elif action == "traffic":
                value = int(text)
                if not 0 <= value <= 10_000_000:
                    raise ValueError("Некорректное значение")
                after = await remnawave.update_user(account.remnawave_user_id, traffic_limit_bytes=value * 1024**3)
                details["trafficGb"] = value
            else:  # squads
                squads = [] if text == "-" else [x.strip() for x in text.split(",") if x.strip()]
                if any(len(x) < 30 for x in squads):
                    raise ValueError("Проверьте UUID сквадов")
                after = await remnawave.update_user(account.remnawave_user_id, squad_uuids=squads)
                details["squads"] = squads
            await audit_admin_action(
                session,
                admin_telegram_id=message.from_user.id,
                action=f"vpn_{action}",
                telegram_user_id=account.telegram_user_id,
                vpn_account_id=account.id,
                remnawave_user_id=account.remnawave_user_id,
                details=details,
            )
        except Exception as exc:
            await audit_admin_action(
                session,
                admin_telegram_id=message.from_user.id,
                action=f"vpn_{action}",
                status="FAILED",
                telegram_user_id=account.telegram_user_id,
                vpn_account_id=account.id,
                remnawave_user_id=account.remnawave_user_id,
                details={"input": text, "error": str(exc)[:500]},
            )
            await message.answer(f"❌ Не удалось применить изменение:\n<code>{escape(str(exc)[:500])}</code>")
            return
    await state.clear()
    after = after or {}
    if action in {"add", "subtract", "expire"}:
        summary = f"📅 Новый срок: <b>{_format_dt(after.get('expireAt'))}</b>"
    elif action == "devices":
        summary = f"📱 Лимит устройств: <b>{_format_device_limit(after.get('hwidDeviceLimit', details.get('deviceLimit')))}</b>"
    elif action == "traffic":
        limit_bytes = after.get("trafficLimitBytes")
        if limit_bytes is None:
            limit_bytes = int(details.get("trafficGb", 0)) * 1024**3
        summary = "🌐 Трафик: <b>♾ Безлимит</b>" if int(limit_bytes or 0) == 0 else f"🌐 Лимит трафика: <b>{_format_bytes(limit_bytes)}</b>"
    else:
        squads_after = _squads_from_user(after) or list(details.get("squads") or [])
        summary = f"🧩 Squads: <code>{escape(', '.join(squads_after) if squads_after else '—')}</code>"
    await message.answer(
        "✅ <b>Изменение применено</b>\n\n" + summary,
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="🔑 Открыть подписку", callback_data=f"admin_vpn:{account_id}")]]
        ),
    )


@router.callback_query(F.data.startswith("admin_vpn_toggle_confirm:"))
async def admin_vpn_toggle_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    account_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        account = await session.get(VpnAccount, account_id)
    if not account:
        await callback.answer("Подписка не найдена.", show_alert=True)
        return
    try:
        current = await remnawave.get_user(account.remnawave_user_id)
    except Exception as exc:
        await callback.answer(f"Ошибка: {str(exc)[:160]}", show_alert=True)
        return
    if not current:
        await callback.answer("Пользователь Remnawave не найден.", show_alert=True)
        return
    enabling = current.get("status") == "DISABLED"
    action_label = "включить" if enabling else "отключить"
    warning = (
        "Доступ клиента к VPN будет восстановлен."
        if enabling
        else "Клиент потеряет доступ к VPN до повторного включения. Срок подписки при этом не удаляется."
    )
    await callback.message.edit_text(
        f"⚠️ <b>{action_label.capitalize()} VPN-подписку?</b>\n\n"
        f"Remnawave userId: <code>{account.remnawave_user_id}</code>\n"
        f"Username: <code>{escape(str(current.get('username') or account.remnawave_username or '—'))}</code>\n"
        f"Текущий статус: <b>{escape(str(current.get('status') or '—'))}</b>\n\n"
        f"{warning}",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(
                    text="✅ Да, включить" if enabling else "⛔ Да, отключить",
                    callback_data=f"admin_vpn_toggle_do:{account_id}:{'enable' if enabling else 'disable'}",
                )],
                [InlineKeyboardButton(text="❌ Отмена", callback_data=f"admin_vpn:{account_id}")],
            ]
        ),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_vpn_toggle_do:"))
async def admin_vpn_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    parts = callback.data.split(":")
    if len(parts) != 3 or parts[2] not in {"enable", "disable"}:
        await callback.answer("Некорректное действие.", show_alert=True)
        return
    account_id = int(parts[1])
    requested_action = parts[2]
    async with SessionFactory() as session:
        account = await session.get(VpnAccount, account_id)
        if not account:
            await callback.answer("Подписка не найдена.", show_alert=True)
            return
        try:
            current = await remnawave.get_user(account.remnawave_user_id)
            if not current:
                raise RemnawaveError("Пользователь Remnawave не найден")
            enabling = requested_action == "enable"
            result = (
                await remnawave.enable_user(account.remnawave_user_id)
                if enabling
                else await remnawave.disable_user(account.remnawave_user_id)
            )
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="vpn_enable" if enabling else "vpn_disable",
                telegram_user_id=account.telegram_user_id,
                vpn_account_id=account.id,
                remnawave_user_id=account.remnawave_user_id,
            )
        except Exception as exc:
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="vpn_enable" if requested_action == "enable" else "vpn_disable",
                status="FAILED",
                telegram_user_id=account.telegram_user_id,
                vpn_account_id=account.id,
                remnawave_user_id=account.remnawave_user_id,
                details={"error": str(exc)[:500]},
            )
            await callback.answer(f"Ошибка: {str(exc)[:160]}", show_alert=True)
            return
    final_status = (result or {}).get("status") or ("ACTIVE" if requested_action == "enable" else "DISABLED")
    await callback.answer("✅ Статус обновлён.", show_alert=True)
    await callback.message.edit_text(
        "✅ <b>Статус подписки обновлён</b>\n\n"
        f"Remnawave userId: <code>{account.remnawave_user_id}</code>\n"
        f"Новый статус: <b>{escape(str(final_status))}</b>",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="🔑 Открыть подписку", callback_data=f"admin_vpn:{account_id}")]]
        ),
    )


@router.callback_query(F.data.startswith("admin_vpn_revoke_confirm:"))
async def admin_vpn_revoke_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    account_id = int(callback.data.rsplit(":", 1)[1])
    account, _ = await _get_admin_account(account_id)
    if not account:
        await callback.answer("Подписка не найдена.", show_alert=True)
        return
    await callback.message.edit_text(
        "⚠️ <b>Сбросить subscription URL?</b>\n\n"
        f"Remnawave userId: <code>{account.remnawave_user_id}</code>\n"
        "Старая ссылка перестанет работать немедленно. Клиенту понадобится новая ссылка.",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="🔗 Да, сбросить", callback_data=f"admin_vpn_revoke:{account_id}")],
                [InlineKeyboardButton(text="❌ Отмена", callback_data=f"admin_vpn:{account_id}")],
            ]
        ),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_vpn_revoke:"))
async def admin_vpn_revoke(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    account_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        account = await session.get(VpnAccount, account_id)
        if not account:
            await callback.answer("Подписка не найдена.", show_alert=True)
            return
        try:
            rw = await remnawave.with_operation(f"telegram-callback:{callback.id}").revoke_subscription(account.remnawave_user_id)
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="vpn_revoke_subscription",
                telegram_user_id=account.telegram_user_id,
                vpn_account_id=account.id,
                remnawave_user_id=account.remnawave_user_id,
            )
        except Exception as exc:
            await callback.answer(f"Ошибка: {str(exc)[:160]}", show_alert=True)
            return
    await callback.answer("✅ Ссылка подписки сброшена.", show_alert=True)
    await callback.message.edit_text(
        "✅ <b>Новая ссылка создана</b>\n\n"
        f"<code>{escape(str((rw or {}).get('subscriptionUrl') or 'Откройте карточку заново'))}</code>",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="🔑 К подписке", callback_data=f"admin_vpn:{account_id}")]]
        ),
    )


@router.callback_query(F.data.startswith("admin_vpn_reset_confirm:"))
async def admin_vpn_reset_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    account_id = int(callback.data.rsplit(":", 1)[1])
    await callback.message.edit_text(
        "⚠️ Сбросить счётчик использованного трафика этой подписки?",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="♻️ Да, сбросить", callback_data=f"admin_vpn_reset:{account_id}")],
                [InlineKeyboardButton(text="❌ Отмена", callback_data=f"admin_vpn:{account_id}")],
            ]
        ),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_vpn_reset:"))
async def admin_vpn_reset(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    account_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        account = await session.get(VpnAccount, account_id)
        if not account:
            await callback.answer("Подписка не найдена.", show_alert=True)
            return
        try:
            await remnawave.with_operation(f"telegram-callback:{callback.id}").reset_traffic(account.remnawave_user_id)
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="vpn_reset_traffic",
                telegram_user_id=account.telegram_user_id,
                vpn_account_id=account.id,
                remnawave_user_id=account.remnawave_user_id,
            )
        except Exception as exc:
            await callback.answer(f"Ошибка: {str(exc)[:160]}", show_alert=True)
            return
    await callback.answer("✅ Трафик сброшен.", show_alert=True)
    await callback.message.edit_text(
        "✅ Счётчик трафика сброшен.",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="🔑 Открыть подписку", callback_data=f"admin_vpn:{account_id}")]]
        ),
    )


@router.callback_query(F.data.startswith("admin_vpn_unlink_confirm:"))
async def admin_vpn_unlink_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    account_id = int(callback.data.rsplit(":", 1)[1])
    account, user = await _get_admin_account(account_id)
    if not account:
        await callback.answer("Подписка не найдена.", show_alert=True)
        return
    await callback.message.edit_text(
        "⚠️ <b>Отвязать подписку от Telegram-клиента?</b>\n\n"
        f"Telegram ID: <code>{user.telegram_id if user else '—'}</code>\n"
        f"Remnawave userId: <code>{account.remnawave_user_id}</code>\n\n"
        "Пользователь Remnawave НЕ будет удалён или изменён. Исчезнет только локальная связь нового бота, а автопривязка этой пары будет заблокирована.",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="🔌 Да, отвязать", callback_data=f"admin_vpn_unlink:{account_id}")],
                [InlineKeyboardButton(text="❌ Отмена", callback_data=f"admin_vpn:{account_id}")],
            ]
        ),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_vpn_unlink:"))
async def admin_vpn_unlink(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    account_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        account = await session.get(VpnAccount, account_id)
        if not account:
            await callback.answer("Связь уже отсутствует.", show_alert=True)
            return
        local_user_id = account.telegram_user_id
        rw_id = account.remnawave_user_id
        existing_exclusion = await session.scalar(
            select(VpnSyncExclusion).where(
                VpnSyncExclusion.telegram_user_id == local_user_id,
                VpnSyncExclusion.remnawave_user_id == rw_id,
            )
        )
        if existing_exclusion is None:
            session.add(
                VpnSyncExclusion(
                    telegram_user_id=local_user_id,
                    remnawave_user_id=rw_id,
                    created_by_telegram_id=callback.from_user.id,
                )
            )
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="vpn_unlink_local",
            telegram_user_id=local_user_id,
            vpn_account_id=account.id,
            remnawave_user_id=rw_id,
            details={"note": "Remnawave user was not deleted"},
            commit=False,
        )
        await session.delete(account)
        await session.commit()
    await callback.answer("✅ Локальная связь удалена. Remnawave не изменён.", show_alert=True)
    await _render_client(callback, local_user_id)


@router.callback_query(F.data.startswith("admin_exclusions:"))
async def admin_exclusions(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    local_user_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        rows_db = (
            await session.execute(
                select(VpnSyncExclusion)
                .where(VpnSyncExclusion.telegram_user_id == local_user_id)
                .order_by(VpnSyncExclusion.id)
            )
        ).scalars().all()
    rows = [
        [InlineKeyboardButton(text=f"♻️ Разрешить RW #{item.remnawave_user_id}", callback_data=f"admin_exclusion_restore:{item.id}")]
        for item in rows_db
    ]
    rows.append([InlineKeyboardButton(text="⬅️ Клиент", callback_data=f"admin_client:{local_user_id}")])
    await callback.message.edit_text(
        "🚫 <b>Отключённые автосвязи</b>\n\n"
        "Эти Remnawave-пользователи не будут автоматически привязываться снова при /start. "
        "После восстановления связи клиенту достаточно снова открыть /start.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_exclusion_restore:"))
async def admin_exclusion_restore(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    exclusion_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        item = await session.get(VpnSyncExclusion, exclusion_id)
        if not item:
            await callback.answer("Запись уже удалена.", show_alert=True)
            return
        local_user_id = item.telegram_user_id
        rw_id = item.remnawave_user_id
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="vpn_restore_auto_sync",
            telegram_user_id=local_user_id,
            remnawave_user_id=rw_id,
            commit=False,
        )
        await session.delete(item)
        await session.commit()
    await callback.answer("✅ Автопривязка снова разрешена.", show_alert=True)
    await _render_client(callback, local_user_id)


@router.callback_query(F.data.startswith("admin_gift:"))
async def admin_gift(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    local_user_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        user = await session.get(TelegramUser, local_user_id)
        plans = (await session.execute(select(Plan).order_by(Plan.sort_order, Plan.id))).scalars().all()
    if not user:
        await callback.answer("Клиент не найден.", show_alert=True)
        return
    rows = []
    for plan in plans:
        icon = "✅" if plan.is_active else "⛔"
        rows.append(
            [InlineKeyboardButton(text=f"{icon} {plan.name} · {plan.duration_days} дн."[:60], callback_data=f"admin_gift_plan:{user.id}:{plan.id}")]
        )
    rows.append([InlineKeyboardButton(text="⬅️ Клиент", callback_data=f"admin_client:{user.id}")])
    await callback.message.edit_text(
        "🎁 <b>Выдать новую VPN-подписку</b>\n\n"
        "Выберите тариф. Оплата не создаётся; Remnawave-пользователь будет создан сразу.\n"
        "Можно выбрать и отключённый тариф — это административная выдача.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_gift_plan:"))
async def admin_gift_plan(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    parts = callback.data.split(":")
    if len(parts) != 3:
        await callback.answer("Некорректный запрос.", show_alert=True)
        return
    local_user_id, plan_id = int(parts[1]), int(parts[2])
    async with SessionFactory() as session:
        user = await session.get(TelegramUser, local_user_id)
        plan = await session.get(Plan, plan_id)
        if not user or not plan:
            await callback.answer("Клиент или тариф не найден.", show_alert=True)
            return
        if not plan.squad_uuids:
            await callback.answer("У тарифа не настроен Internal Squad.", show_alert=True)
            return
        try:
            ref = f"gift_{user.id}_{int(datetime.now(UTC).timestamp())}"
            if getattr(remnawave, "durable_operations", False):
                ref = "g_" + hashlib.sha256(callback.id.encode()).hexdigest()[:18]
            rw = await remnawave.create_paid_user(
                telegram_id=user.telegram_id,
                days=plan.duration_days,
                traffic_gb=plan.traffic_limit_gb,
                device_limit=plan.device_limit,
                squad_uuids=plan.squad_uuids,
                order_ref=ref,
            )
            rw_id = int(rw["id"])
            existing = await session.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id == rw_id))
            if existing is None:
                session.add(
                    VpnAccount(
                        telegram_user_id=user.id,
                        remnawave_user_id=rw_id,
                        remnawave_uuid=rw.get("uuid"),
                        remnawave_short_uuid=rw.get("shortUuid"),
                        remnawave_username=rw.get("username"),
                        source="admin_gift",
                    )
                )
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="vpn_gift_create",
                telegram_user_id=user.id,
                remnawave_user_id=rw_id,
                details={"plan_id": plan.id, "days": plan.duration_days},
                commit=False,
            )
            await session.commit()
        except Exception as exc:
            await callback.answer(f"Ошибка: {str(exc)[:160]}", show_alert=True)
            return
    await callback.message.edit_text(
        "✅ <b>VPN выдан</b>\n\n"
        f"Тариф: {escape(plan.name)}\n"
        f"Remnawave userId: <code>{rw_id}</code>\n"
        f"Срок: {_format_dt(rw.get('expireAt'))}\n"
        f"Ссылка: <code>{escape(str(rw.get('subscriptionUrl') or '—'))}</code>",
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="👤 К клиенту", callback_data=f"admin_client:{user.id}")]]
        ),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_client_orders:"))
async def admin_client_orders(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    local_user_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        user = await session.get(TelegramUser, local_user_id)
        orders = (
            await session.execute(
                select(Order).where(Order.telegram_user_id == local_user_id).order_by(Order.id.desc()).limit(20)
            )
        ).scalars().all()
    if not user:
        await callback.answer("Клиент не найден.", show_alert=True)
        return
    lines = ["🧾 <b>Заказы клиента</b>", f"Telegram ID: <code>{user.telegram_id}</code>", ""]
    for order in orders:
        lines.append(
            f"#{order.id} · {escape(order.status)} · {escape(order.currency)} {order.amount} · {_format_dt(order.created_at)}"
        )
    if not orders:
        lines.append("Заказов пока нет.")
    await callback.message.edit_text(
        "\n".join(lines),
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="⬅️ Клиент", callback_data=f"admin_client:{local_user_id}")]]
        ),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_audit")
async def admin_audit(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        logs = (await session.execute(select(AdminAuditLog).order_by(AdminAuditLog.id.desc()).limit(30))).scalars().all()
    lines = ["📜 <b>Журнал администратора</b>", ""]
    for row in logs:
        icon = "✅" if row.status == "SUCCESS" else "❌"
        target = f" RW:{row.remnawave_user_id}" if row.remnawave_user_id else ""
        lines.append(f"{icon} #{row.id} {escape(row.action)}{target} · {_format_dt(row.created_at)}")
    if not logs:
        lines.append("Журнал пока пуст.")
    await callback.message.edit_text(
        "\n".join(lines),
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")]]
        ),
    )
    await callback.answer()
