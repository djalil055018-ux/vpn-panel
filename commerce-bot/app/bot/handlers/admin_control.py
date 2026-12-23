from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

from datetime import UTC, datetime
from html import escape
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from aiogram import Bot, F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import func, or_, select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.commerce import Order, PaymentGateway
from app.models.support import SupportTicket
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.backups import backup_disk_info, latest_backup
from app.services.control_center import ensure_control_center_settings, human_bytes, node_status
from app.services.node_presentation import online_label, total_online_label, uptime_label
from app.services.devices import ensure_device_settings, resolve_device_limit_state
from app.services.remnawave import RemnawaveClient
from app.services.system_control import check_system_health
from app.services.telegram_transport import proxy_public_label, sanitize_telegram_error
from app.services.ui import ui_button

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


class ControlSearch(StatesGroup):
    query = State()


def _is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


def _admin_tz():
    try:
        return ZoneInfo(settings.admin_timezone)
    except ZoneInfoNotFoundError:
        return UTC


def _format_dt(value) -> str:
    if not value:
        return "—"
    try:
        dt = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(_admin_tz()).strftime("%d.%m.%Y %H:%M")
    except Exception:
        return escape(str(value))


def _user_status(user: dict) -> str:
    status = str(user.get("status") or "UNKNOWN").upper()
    icons = {"ACTIVE": "✅", "DISABLED": "⛔", "EXPIRED": "⌛", "LIMITED": "⚠️"}
    return f"{icons.get(status, '❔')} {status}"


async def _control_keyboard(session, *, alerts_enabled: bool) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [await ui_button(session, "control_nodes", callback_data="admin_control_nodes")],
        [await ui_button(session, "control_health", callback_data="admin_control_health")],
        [await ui_button(session, "control_client", callback_data="admin_control_client_search")],
        [await ui_button(
            session,
            "control_alerts",
            callback_data="admin_control_alerts",
            suffix=" · ВКЛ" if alerts_enabled else " · ВЫКЛ",
        )],
        [await ui_button(session, "control_refresh", callback_data="admin_control")],
        [await ui_button(session, "control_back", callback_data="admin")],
    ])


@router.callback_query(F.data == "admin_control")
async def admin_control(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    await callback.answer("Обновляю…")

    nodes: list[dict] = []
    node_error: str | None = None
    try:
        nodes = await remnawave.get_nodes()
    except Exception as exc:
        node_error = str(exc)[:300]

    online = sum(1 for n in nodes if bool(n.get("isConnected")) and not bool(n.get("isDisabled")))
    disabled = sum(1 for n in nodes if bool(n.get("isDisabled")))
    total_online_users = total_online_label(nodes)

    async with SessionFactory() as session:
        cfg = await ensure_control_center_settings(session)
        linked = await session.scalar(select(func.count()).select_from(VpnAccount))
        users = await session.scalar(select(func.count()).select_from(TelegramUser))
        open_tickets = await session.scalar(
            select(func.count()).select_from(SupportTicket).where(SupportTicket.status != "CLOSED")
        )
        pending_orders = await session.scalar(
            select(func.count()).select_from(Order).where(Order.status.in_(("PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT")))
        )
        kb = await _control_keyboard(session, alerts_enabled=cfg.node_alerts_enabled)

    nodes_line = (
        f"✅ {online}/{len(nodes)} доступны · ⏸ {disabled} отключено · 👤 {total_online_users} online"
        if not node_error
        else f"❌ API: <code>{escape(node_error)}</code>"
    )
    text = (
        "🛰 <b>WPS VPN Control Center</b> · v1.1.0\n\n"
        f"🌐 Узлы Remnawave: {nodes_line}\n"
        f"👥 Пользователей бота: <b>{users or 0}</b>\n"
        f"🔗 Связей Remnawave: <b>{linked or 0}</b>\n"
        f"🎧 Открытых тикетов: <b>{open_tickets or 0}</b>\n"
        f"🧾 Неоплаченных заказов: <b>{pending_orders or 0}</b>\n\n"
        "Здесь собраны узлы, здоровье инфраструктуры и быстрая диагностика клиента."
    )
    await callback.message.edit_text(text, reply_markup=kb)


@router.callback_query(F.data == "admin_control_nodes")
async def admin_control_nodes(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.answer("Читаю узлы…")
    try:
        nodes = await remnawave.get_nodes()
    except Exception as exc:
        await callback.message.edit_text(
            "🌐 <b>Узлы Remnawave</b>\n\n"
            f"❌ Не удалось получить список узлов.\n<code>{escape(str(exc)[:800])}</code>",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="🔄 Повторить", callback_data="admin_control_nodes")],
                [InlineKeyboardButton(text="⬅️ Control Center", callback_data="admin_control")],
            ]),
        )
        return

    rows: list[list[InlineKeyboardButton]] = []
    online = offline = disabled = connecting = 0
    for node in sorted(nodes, key=lambda n: (int(n.get("viewPosition") or 9999), str(n.get("name") or ""))):
        status, icon = node_status(node)
        if status == "ONLINE": online += 1
        elif status == "OFFLINE": offline += 1
        elif status == "DISABLED": disabled += 1
        else: connecting += 1
        name = str(node.get("name") or node.get("uuid") or "Node")
        users_online = online_label(node)
        rows.append([InlineKeyboardButton(
            text=f"{icon} {name} · {users_online} online"[:64],
            callback_data=f"admin_control_node:{node.get('uuid')}",
        )])
    rows.append([InlineKeyboardButton(text="🔄 Обновить", callback_data="admin_control_nodes")])
    rows.append([InlineKeyboardButton(text="⬅️ Control Center", callback_data="admin_control")])
    await callback.message.edit_text(
        "🌐 <b>VPN-узлы</b>\n\n"
        f"✅ Online: <b>{online}</b>\n"
        f"❌ Offline: <b>{offline}</b>\n"
        f"🟡 Подключаются: <b>{connecting}</b>\n"
        f"⏸ Отключены: <b>{disabled}</b>\n"
        f"👤 Соединений сейчас: <b>{total_online_label(nodes)}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )


@router.callback_query(F.data.startswith("admin_control_node:"))
async def admin_control_node(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    uuid = callback.data.split(":", 1)[1]
    await callback.answer("Обновляю узел…")
    try:
        nodes = await remnawave.get_nodes()
        node = next((n for n in nodes if str(n.get("uuid")) == uuid), None)
    except Exception as exc:
        await callback.answer(str(exc)[:180], show_alert=True)
        return
    if not node:
        await callback.answer("Узел не найден.", show_alert=True)
        return
    status, icon = node_status(node)
    versions = node.get("versions") if isinstance(node.get("versions"), dict) else {}
    address = str(node.get("address") or "—")
    port = node.get("port")
    endpoint = f"{address}:{port}" if port else address
    used = node.get("trafficUsedBytes")
    limit = node.get("trafficLimitBytes")
    limit_text = "—" if limit is None else ("♾" if not limit else human_bytes(limit))
    used_text = "—" if used is None else human_bytes(used)
    core_name = str(versions.get("coreType") or "Xray")
    core_version = str(versions.get("core") or versions.get("xray") or "—")
    checked = "Последняя проверка" if node.get("lastCheckedAt") else "Последняя смена статуса"
    tags = node.get("tags") if isinstance(node.get("tags"), list) else []
    text = (
        f"{icon} <b>{escape(str(node.get('name') or 'VPN Node'))}</b>\n\n"
        f"Статус: <b>{status}</b>\n"
        f"Адрес: <code>{escape(endpoint)}</code>\n"
        f"Страна: <b>{escape(str(node.get('countryCode') or '—'))}</b>\n"
        f"Online: <b>{online_label(node)}</b>\n"
        f"Трафик узла: <b>{used_text} / {limit_text}</b>\n"
        f"Время работы ядра: <b>{uptime_label(node)}</b>\n"
        f"Node version: <code>{escape(str(versions.get('node') or '—'))}</code>\n"
        f"Версия {escape(core_name)}: <code>{escape(core_version)}</code>\n"
        f"{checked}: <b>{_format_dt(node.get('lastCheckedAt') or node.get('lastStatusChange'))}</b>\n"
        f"Теги: <code>{escape(', '.join(str(x) for x in tags) or '—')}</code>\n\n"
        f"Сообщение: <code>{escape(str(node.get('lastStatusMessage') or '—'))}</code>"
    )
    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🔄 Обновить", callback_data=f"admin_control_node:{uuid}")],
            [InlineKeyboardButton(text="⬅️ Узлы", callback_data="admin_control_nodes")],
        ]),
    )


@router.callback_query(F.data == "admin_control_health")
async def admin_control_health(callback: CallbackQuery, bot: Bot):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.answer("Полная диагностика…")
    result = await check_system_health(remnawave)

    telegram_ok = False
    telegram_error = None
    try:
        me = await bot.get_me()
        telegram_ok = bool(me.id)
    except Exception as exc:
        telegram_error = sanitize_telegram_error(exc, settings.telegram_proxy_url)

    async with SessionFactory() as session:
        gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB"))
        cfg = await ensure_control_center_settings(session)
    yoomoney_ok = bool(gateway and gateway.is_active and (gateway.requisites or "").strip() and settings.yoomoney_notification_secret)
    yoomoney_detail = (
        "активен, реквизиты и webhook secret настроены"
        if yoomoney_ok
        else "проверьте активность шлюза, реквизиты и webhook secret"
    )

    try:
        disk = backup_disk_info()
        disk_ok = disk.free >= 512 * 1024 * 1024
        disk_detail = f"свободно {human_bytes(disk.free)} из {human_bytes(disk.total)}"
    except Exception as exc:
        disk_ok = False
        disk_detail = str(exc)[:300]
    backup = latest_backup()
    backup_ok = backup is not None
    backup_detail = f"{backup.name} · {human_bytes(backup.size)}" if backup else "копий нет"

    def line(name: str, ok: bool, detail: str | None = None) -> str:
        suffix = f" — {escape(detail)}" if detail else ""
        return f"{'✅' if ok else '❌'} {name}{suffix}"

    text = (
        "🩺 <b>Полная диагностика WPS</b>\n\n"
        + line("PostgreSQL", result.database, result.database_error) + "\n"
        + line("Redis", result.redis, result.redis_error) + "\n"
        + line("Remnawave API", result.remnawave, result.remnawave_error) + "\n"
        + line("Публичный HTTPS backend", result.public_backend, result.public_backend_error) + "\n"
        + line("Telegram Bot API", telegram_ok, telegram_error) + "\n"
        + line("Транспорт Telegram", True, proxy_public_label(settings.telegram_proxy_url)) + "\n"
        + line(
            "Автоочистка чата",
            settings.message_cleanup_enabled,
            "включена" if settings.message_cleanup_enabled else "выключена",
        ) + "\n"
        + line("ЮMoney", yoomoney_ok, yoomoney_detail) + "\n"
        + line("Свободное место", disk_ok, disk_detail) + "\n"
        + line("Последний backup", backup_ok, backup_detail) + "\n\n"
        f"🚨 Алерты узлов: {'✅ включены' if cfg.node_alerts_enabled else '⛔ выключены'}\n"
        f"🕓 Последняя проверка узлов: <b>{_format_dt(cfg.last_nodes_check_at)}</b>"
    )
    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🔄 Проверить снова", callback_data="admin_control_health")],
            [InlineKeyboardButton(text="⬅️ Control Center", callback_data="admin_control")],
        ]),
    )


@router.callback_query(F.data == "admin_control_alerts")
async def admin_control_alerts(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await ensure_control_center_settings(session)
        cfg.node_alerts_enabled = not cfg.node_alerts_enabled
        await session.commit()
        enabled = cfg.node_alerts_enabled
    await callback.answer("Алерты узлов включены" if enabled else "Алерты узлов выключены", show_alert=True)
    await callback.message.edit_reply_markup(
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🔄 Вернуться в Control Center", callback_data="admin_control")]
        ])
    )


@router.callback_query(F.data == "admin_control_client_search")
async def admin_control_client_search(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(ControlSearch.query)
    await callback.message.edit_text(
        "🔎 <b>Диагностика клиента</b>\n\n"
        "Введите Telegram ID, @username, имя, Remnawave userId или Remnawave username.\n\n"
        "/cancel — отмена"
    )
    await callback.answer()


@router.message(ControlSearch.query)
async def admin_control_client_search_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw.lower() == "/cancel":
        await state.clear()
        await message.answer("Поиск отменён.")
        return
    needle = raw.lstrip("@").strip()
    if not needle:
        await message.answer("Введите значение для поиска.")
        return
    numeric = int(needle) if needle.isdigit() else None
    pattern = f"%{needle}%"
    async with SessionFactory() as session:
        cond = [TelegramUser.username.ilike(pattern), TelegramUser.first_name.ilike(pattern), TelegramUser.last_name.ilike(pattern)]
        if numeric is not None:
            cond.extend([TelegramUser.telegram_id == numeric, TelegramUser.id == numeric])
        users = list((await session.execute(select(TelegramUser).where(or_(*cond)).limit(12))).scalars().all())
        acc_cond = [VpnAccount.remnawave_username.ilike(pattern)]
        if numeric is not None:
            acc_cond.append(VpnAccount.remnawave_user_id == numeric)
        accounts = list((await session.execute(select(VpnAccount).where(or_(*acc_cond)).limit(12))).scalars().all())
        for account in accounts:
            user = await session.get(TelegramUser, account.telegram_user_id)
            if user and all(u.id != user.id for u in users):
                users.append(user)
    await state.clear()
    if not users:
        await message.answer(
            "Ничего не найдено.",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🛰 Control Center", callback_data="admin_control")]]),
        )
        return
    rows = []
    for user in users[:15]:
        label = f"👤 {user.telegram_id}" + (f" · @{user.username}" if user.username else "")
        rows.append([InlineKeyboardButton(text=label[:64], callback_data=f"admin_control_client:{user.id}")])
    rows.append([InlineKeyboardButton(text="⬅️ Control Center", callback_data="admin_control")])
    await message.answer("🔎 <b>Результаты</b>", reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))


@router.callback_query(F.data.startswith("admin_control_client:"))
async def admin_control_client(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    local_id = int(callback.data.rsplit(":", 1)[1])
    await callback.answer("Диагностика…")
    async with SessionFactory() as session:
        user = await session.get(TelegramUser, local_id)
        if not user:
            await callback.answer("Клиент не найден", show_alert=True)
            return
        accounts = list((await session.execute(
            select(VpnAccount).where(VpnAccount.telegram_user_id == local_id).order_by(VpnAccount.id)
        )).scalars().all())
        orders = await session.scalar(select(func.count()).select_from(Order).where(Order.telegram_user_id == local_id))
        open_tickets = await session.scalar(
            select(func.count()).select_from(SupportTicket).where(
                SupportTicket.telegram_user_id == local_id,
                SupportTicket.status != "CLOSED",
            )
        )
        device_cfg = await ensure_device_settings(session)

    lines = [
        "🔎 <b>Диагностика клиента</b>",
        "",
        f"Telegram ID: <code>{user.telegram_id}</code>",
        f"Username: {'@' + escape(user.username) if user.username else '—'}",
        f"VPN-аккаунтов: <b>{len(accounts)}</b>",
        f"Заказов: <b>{orders or 0}</b>",
        f"Открытых тикетов: <b>{open_tickets or 0}</b>",
    ]
    for idx, account in enumerate(accounts, 1):
        lines.extend(["", f"<b>VPN #{idx}</b> · Remnawave <code>{account.remnawave_user_id}</code>"])
        try:
            rw = await remnawave.get_user(account.remnawave_user_id)
            if not rw:
                lines.append("❌ Пользователь не найден в Remnawave")
                continue
            devices = await remnawave.get_hwid_devices(account.remnawave_user_id)
            lines.append(f"Статус: <b>{_user_status(rw)}</b>")
            lines.append(f"Имя: <code>{escape(str(rw.get('username') or account.remnawave_username or '—'))}</code>")
            lines.append(f"Действует до: <b>{_format_dt(rw.get('expireAt'))}</b>")
            limit_state = await resolve_device_limit_state(
                remnawave, account.remnawave_user_id, rw, device_cfg.fallback_device_limit
            )
            limit_text = "♾" if limit_state.unlimited else (str(limit_state.limit) if limit_state.limit is not None else "?")
            lines.append(f"Устройства: <b>{len(devices)} / {limit_text}</b>")
            used = rw.get("usedTrafficBytes") or 0
            traffic_limit = rw.get("trafficLimitBytes")
            traffic_limit_text = "♾" if not traffic_limit else human_bytes(traffic_limit)
            lines.append(f"Трафик: <b>{human_bytes(used)} / {traffic_limit_text}</b>")
        except Exception as exc:
            lines.append(f"❌ Ошибка Remnawave: <code>{escape(str(exc)[:300])}</code>")

    await callback.message.edit_text(
        "\n".join(lines),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="👤 Полная карточка", callback_data=f"admin_client:{local_id}")],
            [InlineKeyboardButton(text="🧾 Заказы клиента", callback_data=f"admin_client_orders:{local_id}")],
            [InlineKeyboardButton(text="🎧 Центр поддержки", callback_data="admin_support")],
            [InlineKeyboardButton(text="🔄 Проверить снова", callback_data=f"admin_control_client:{local_id}")],
            [InlineKeyboardButton(text="⬅️ Control Center", callback_data="admin_control")],
        ]),
    )
