from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

from datetime import datetime
from html import escape
from pathlib import Path

from aiogram import F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, FSInputFile, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import func, select

from app.bot.keyboards.main import back_menu
from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.user import TelegramUser
from app.models.legacy import LegacyCustomer
from app.models.server_favorite import ServerFavorite
from app.models.vpn_account import VpnAccount
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.message_ui import asset_for_status, get_message_icons, status_label
from app.services.client_ui import back_home_keyboard, profile_keyboard, subscription_keyboard, support_keyboard
from app.services.account_links import sync_account_links_for_telegram_user
from app.services.devices import ensure_device_settings, resolve_device_limit_state
from app.services.users import upsert_telegram_user
from app.services.start_notice import deliver_start_notice
from app.services.system_control import ensure_system_settings, sales_block_reason
from app.services.engagement import attach_referral_by_code
from app.services.affiliate import customer_subscription_url
from app.services.trials import (
    ensure_trial_user_ready,
    find_existing_trial_user,
    resolve_trial_squad_uuids,
)
from app.services.web_auth import consume_telegram_challenge
from app.services.ui import build_admin_menu, build_main_menu, build_more_menu, ensure_ui_defaults, get_ui_media, get_ui_text

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)
PAUK_WELCOME_BANNER = Path(__file__).resolve().parents[3] / "assets" / "pauk-welcome-brand.png"


def _is_admin(telegram_id: int) -> bool:
    return telegram_id in settings.admin_ids


def _format_bytes(value: int | float | None) -> str:
    if not value:
        return "0 ГБ"
    return f"{float(value) / 1024**3:.2f} ГБ"


def _format_date(value: str | None) -> str:
    if not value:
        return "—"
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.strftime("%d.%m.%Y %H:%M")
    except ValueError:
        return value


async def _device_home_summary(telegram_id: int) -> tuple[str, str]:
    try:
        async with SessionFactory() as session:
            local_user = await session.scalar(
                select(TelegramUser).where(TelegramUser.telegram_id == telegram_id)
            )
            cfg = await ensure_device_settings(session)
            if local_user is None:
                return "📱 Устройства: <b>0</b>", " · 0"
            links = (
                await session.execute(
                    select(VpnAccount)
                    .where(VpnAccount.telegram_user_id == local_user.id)
                    .order_by(VpnAccount.id)
                )
            ).scalars().all()
        if not links:
            return "📱 Устройства: <b>0</b>", " · 0"

        used_total = 0
        finite_total = 0
        has_unlimited = False
        unknown = False
        for link in links:
            rw_user = await remnawave.get_user(link.remnawave_user_id)
            if not rw_user:
                unknown = True
                continue
            devices = await remnawave.get_hwid_devices(link.remnawave_user_id)
            used_total += len(devices)
            state = await resolve_device_limit_state(
                remnawave, link.remnawave_user_id, rw_user, cfg.fallback_device_limit
            )
            if state.unlimited:
                has_unlimited = True
            elif state.limit is not None:
                finite_total += state.limit
            else:
                unknown = True

        if has_unlimited:
            return (
                f"📱 Устройства: <b>{used_total}</b> зарегистрировано · <b>♾ без лимита</b>",
                f" · {used_total} · ♾",
            )
        if unknown and finite_total == 0:
            return f"📱 Устройства: <b>{used_total}</b> · лимит —", f" · {used_total}"
        return (
            f"📱 Устройства: <b>{used_total}/{finite_total}</b>",
            f" · {used_total} из {finite_total}",
        )
    except Exception:
        return "📱 Устройства: <b>—</b>", ""


async def _home_ui(telegram_id: int, *, force_fallback: bool = False):
    _, device_suffix = await _device_home_summary(telegram_id)
    async with SessionFactory() as session:
        await ensure_ui_defaults(session)
        title = await get_ui_text(session, "home_title", settings.bot_name)
        intro = await get_ui_text(
            session,
            "home_intro",
            "Открытый интернет — без лишних границ. Подключение, тарифы и устройства в одном месте.",
        )
        if intro == "Открытый интернет — без лишних границ. Подключение, тарифы и устройства в одном месте.":
            intro = "Выберите действие 👇"
        kb = await build_main_menu(
            session,
            is_admin=_is_admin(telegram_id),
            devices_suffix=device_suffix,
            force_fallback=force_fallback,
        )
        banner = await get_ui_media(session, "main_banner")
        ui_cfg = await ensure_ui_defaults(session)
    text = f"<b>{escape(title)}</b>\n\n{escape(intro)}"
    banner_to_show = None
    if ui_cfg.main_banner_enabled:
        banner_to_show = banner
    return text, kb, banner_to_show


def _welcome_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="Начать", callback_data="welcome_start", style="success")],
        [InlineKeyboardButton(text="Узнать больше", callback_data="welcome_more")],
    ])


async def _show_welcome(target: Message):
    async with SessionFactory() as session:
        await ensure_ui_defaults(session)
        banner = await get_ui_media(session, "main_banner")
        cfg = await ensure_ui_defaults(session)
    banner_to_show = banner or (
        PAUK_WELCOME_BANNER
        if cfg.main_banner_enabled and PAUK_WELCOME_BANNER.is_file()
        else None
    )
    if cfg.main_banner_enabled and banner_to_show:
        try:
            banner_caption = "<b>PAUK VPN</b> · VPN ДЛЯ СВОБОДНЫХ ЛЮДЕЙ\n<i>БОЛЬШЕ ЧЕМ VPN</i>"
            if isinstance(banner_to_show, Path):
                await target.answer_photo(FSInputFile(banner_to_show), caption=banner_caption, parse_mode="HTML")
            elif banner_to_show.media_type == "animation":
                await target.answer_animation(banner_to_show.telegram_file_id, caption=banner_caption, parse_mode="HTML")
            else:
                await target.answer_photo(banner_to_show.telegram_file_id, caption=banner_caption, parse_mode="HTML")
        except Exception:
            pass
    text = (
        "Привет! 👋\n"
        "Я — официальный бот PAUK VPN.\n\n"
        "Помогу подключиться к открытому интернету, выбрать сервер и управлять подпиской.\n\n"
        "Свобода ближе, чем кажется."
    )
    await target.answer(text, reply_markup=_welcome_keyboard())


@router.callback_query(F.data == "welcome_start")
async def welcome_start(callback: CallbackQuery, state: FSMContext):
    if callback.from_user and callback.message and callback.message.chat.type == "private":
        await deliver_start_notice(callback.bot, callback.from_user.id)
    await home(callback, state)


@router.callback_query(F.data == "welcome_more")
async def welcome_more(callback: CallbackQuery):
    if not callback.message:
        return
    await callback.message.edit_text(
        "<b>PAUK VPN</b>\n\n"
        "Приватное и стабильное подключение к открытому интернету.\n"
        "Управляйте подпиской, устройствами и настройкой прямо в Telegram.\n\n"
        "Тарифы, оплата и продление — в личном кабинете PAUK. Войти можно через Telegram.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="Начать", callback_data="welcome_start", style="success")],
            [InlineKeyboardButton(text="⬅️ Назад", callback_data="welcome_back")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data == "welcome_back")
async def welcome_back(callback: CallbackQuery):
    if not callback.message:
        return
    await callback.message.edit_text(
        "Привет! 👋\n"
        "Я — официальный бот PAUK VPN.\n\n"
        "Помогу подключиться к открытому интернету, выбрать сервер и управлять подпиской.\n\n"
        "Свобода ближе, чем кажется.",
        reply_markup=_welcome_keyboard(),
    )
    await callback.answer()


@router.message(CommandStart())
async def start(message: Message):
    if not message.from_user:
        return
    async with SessionFactory() as session:
        existed = await session.scalar(
            select(TelegramUser).where(TelegramUser.telegram_id == message.from_user.id)
        )
        local_user = await upsert_telegram_user(session, message.from_user)
        if message.chat.type == "private":
            await deliver_start_notice(message.bot, message.from_user.id)

        raw_text = (message.text or "").strip()
        parts = raw_text.split(maxsplit=1)
        payload = parts[1].strip() if len(parts) == 2 else ""

        if payload.startswith("web_"):
            try:
                await consume_telegram_challenge(
                    session,
                    code=payload[4:],
                    telegram_user=local_user,
                )
                await message.answer(
                    "✅ <b>Telegram успешно привязан</b>\n\n"
                    "Вернитесь на сайт — профиль и подписки уже синхронизированы."
                )
            except ValueError as exc:
                await message.answer(f"⚠️ Не удалось привязать профиль: {escape(str(exc))}")

        # Referral deep links are accepted only on the user's first registration in
        # this bot. This prevents an existing customer from changing their inviter.
        if existed is None:
            if payload.startswith("ref_"):
                code = payload[4:].strip()
                if code:
                    await attach_referral_by_code(
                        session, referred_user=local_user, code=code, source="deep_link"
                    )
        try:
            await sync_account_links_for_telegram_user(session, local_user, remnawave)
        except RemnawaveError:
            # Start must remain available even if the panel is temporarily offline.
            pass
    await _show_welcome(message)


@router.callback_query(F.data == "home")
async def home(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user:
        return
    await state.clear()
    text, kb, _ = await _home_ui(callback.from_user.id)
    try:
        await callback.message.edit_text(text, reply_markup=kb)
    except TelegramBadRequest as exc:
        if "custom emoji" not in str(exc).lower():
            raise
        text, kb, _ = await _home_ui(callback.from_user.id, force_fallback=True)
        await callback.message.edit_text(text, reply_markup=kb)
    await callback.answer()


@router.callback_query(F.data == "connect")
async def connect(callback: CallbackQuery):
    # Existing customers go straight to their connection link. The empty state
    # below offers the tariff list to new customers.
    await my_subscriptions(callback)


@router.callback_query(F.data == "more")
async def more(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        await ensure_ui_defaults(session)
        kb = await build_more_menu(session)
    await callback.message.edit_text(
        "🎁 <b>Бонусы и промокоды</b>\n\n"
        "Попробуйте VPN, активируйте промокод или пригласите друзей.",
        reply_markup=kb,
    )
    await callback.answer()


def _country_flag(value: object, name: str = "") -> str:
    code = str(value or "").strip().upper()
    if len(code) == 2 and code.isalpha() and code.isascii():
        return "".join(chr(0x1F1E6 + ord(char) - ord("A")) for char in code)
    normalized = name.strip().lower()
    for country, flag in (
        ("германия", "🇩🇪"),
        ("нидерланды", "🇳🇱"),
        ("финляндия", "🇫🇮"),
        ("швеция", "🇸🇪"),
        ("франция", "🇫🇷"),
        ("великобритания", "🇬🇧"),
        ("сша", "🇺🇸"),
        ("япония", "🇯🇵"),
        ("сингапур", "🇸🇬"),
        ("турция", "🇹🇷"),
    ):
        if normalized.startswith(country):
            return flag
    return "🌐"


SERVER_FILTERS = ("all", "popular", "streaming", "favorites")
SERVER_PAGE_SIZE = 7
SERVER_FILTER_LABELS = {
    "all": "Все",
    "popular": "Популярные",
    "streaming": "Стриминг",
    "favorites": "Избранное",
}


def _server_order(node: dict) -> tuple[int, str]:
    try:
        order = int(node.get("viewPosition") or 9999)
    except (TypeError, ValueError):
        order = 9999
    return order, str(node.get("name") or "")


def _is_streaming_node(node: dict) -> bool:
    tags = node.get("tags") if isinstance(node.get("tags"), list) else []
    labels = [str(tag).lower() for tag in tags]
    labels.append(str(node.get("name") or "").lower())
    return any(
        marker in value
        for value in labels
        for marker in ("stream", "youtube", "netflix", "video", "стрим")
    )


async def _server_nodes() -> list[dict]:
    try:
        nodes = await remnawave.get_nodes()
    except Exception:
        return []
    return [node for node in nodes if not bool(node.get("isDisabled"))]


async def _render_servers(
    callback: CallbackQuery,
    category: str,
    *,
    notice: str | None = None,
    page: int = 0,
) -> None:
    if not callback.message or not callback.from_user:
        return
    if category not in SERVER_FILTERS:
        category = "all"
    nodes = await _server_nodes()
    async with SessionFactory() as session:
        user = await upsert_telegram_user(session, callback.from_user)
        favorite_ids = set((await session.execute(
            select(ServerFavorite.node_uuid).where(ServerFavorite.telegram_user_id == user.id)
        )).scalars().all())
        favorite_counts = dict((await session.execute(
            select(ServerFavorite.node_uuid, func.count(ServerFavorite.id))
            .group_by(ServerFavorite.node_uuid)
        )).all())

    nodes.sort(key=_server_order)
    if category == "favorites":
        visible_nodes = [node for node in nodes if str(node.get("uuid") or "") in favorite_ids]
    elif category == "streaming":
        visible_nodes = [node for node in nodes if _is_streaming_node(node)]
    elif category == "popular":
        visible_nodes = [node for node in nodes if int(favorite_counts.get(str(node.get("uuid") or ""), 0)) > 0]
        visible_nodes.sort(
            key=lambda node: (-int(favorite_counts.get(str(node.get("uuid") or ""), 0)), _server_order(node))
        )
    else:
        visible_nodes = nodes
    page_count = max(1, (len(visible_nodes) + SERVER_PAGE_SIZE - 1) // SERVER_PAGE_SIZE)
    page = max(0, min(page, page_count - 1))
    page_nodes = visible_nodes[page * SERVER_PAGE_SIZE : (page + 1) * SERVER_PAGE_SIZE]

    tab_rows = []
    for keys in (("all", "popular", "streaming"), ("favorites",)):
        buttons = []
        for key in keys:
            selected = key == category
            label = SERVER_FILTER_LABELS[key]
            buttons.append(InlineKeyboardButton(
                text=(f"✓ {label}" if selected else label),
                callback_data=f"servers:{key}",
                style="success" if selected else None,
            ))
        tab_rows.append(buttons)

    node_rows = []
    for node in page_nodes:
        node_uuid = str(node.get("uuid") or "")
        name = str(node.get("name") or "VPN-сервер").strip()[:34]
        flag = _country_flag(node.get("countryCode"), name)
        status = "🟢" if bool(node.get("isConnected")) else "🔴"
        favorite = node_uuid in favorite_ids
        node_rows.append([
            InlineKeyboardButton(
                text=f"{flag} {name} · {status}",
                callback_data=f"server:{category}:{page}:{node_uuid}",
            ),
            InlineKeyboardButton(
                text="⭐" if favorite else "☆",
                callback_data=f"server_fav:{category}:{page}:{node_uuid}",
            ),
        ])

    if category == "popular" and not visible_nodes:
        empty = "Пока нет статистики избранных локаций. Добавьте сервер ⭐ во вкладке «Все» — популярные появятся здесь."
    elif category == "streaming" and not visible_nodes:
        empty = "Серверы для стриминга пока не отмечены в панели. Откройте вкладку «Все», чтобы увидеть доступные локации."
    elif category == "favorites" and not visible_nodes:
        empty = "Сохранённых локаций пока нет. Нажмите ☆ рядом с сервером во вкладке «Все»."
    elif not nodes:
        empty = "Список узлов временно недоступен. Попробуйте обновить его позже."
    else:
        empty = ""

    descriptions = {
        "all": "Быстрые и стабильные серверы по всему миру. Нажмите на локацию для деталей, ☆ — в избранное.",
        "popular": "Локации, которые чаще всего сохраняют пользователи PAUK.",
        "streaming": "Локации, отмеченные в панели для потокового видео.",
        "favorites": "Ваши сохранённые локации.",
    }
    body = "\n".join([
        f"<b>{SERVER_FILTER_LABELS[category]}</b>",
        descriptions[category],
        "",
        empty or f"Локаций: <b>{len(visible_nodes)}</b> · 🟢 доступен · 🔴 недоступен"
        + (f"\nСтраница {page + 1} из {page_count}" if page_count > 1 else ""),
    ])
    rows = [*tab_rows, *node_rows]
    if page_count > 1:
        page_buttons = []
        if page > 0:
            page_buttons.append(InlineKeyboardButton(
                text="⬅️", callback_data=f"servers:{category}:page:{page - 1}"
            ))
        page_buttons.append(InlineKeyboardButton(text=f"{page + 1}/{page_count}", callback_data=f"servers:{category}:page:{page}"))
        if page + 1 < page_count:
            page_buttons.append(InlineKeyboardButton(
                text="➡️", callback_data=f"servers:{category}:page:{page + 1}"
            ))
        rows.append(page_buttons)
    rows.extend([
        [InlineKeyboardButton(text="🔄 Обновить список", callback_data=f"servers:{category}")],
        [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
    ])
    await callback.message.edit_text(
        f"🌐 <b>Выберите страну</b>\n\n{body}\n\n"
        "Локацию для подключения выберите в VPN-приложении.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    if notice:
        await callback.answer(notice)
    else:
        await callback.answer()


@router.callback_query(F.data == "servers")
async def servers(callback: CallbackQuery):
    await _render_servers(callback, "all")


@router.callback_query(F.data.startswith("servers:"))
async def servers_filter(callback: CallbackQuery):
    if not callback.data:
        return
    parts = callback.data.split(":")
    category = parts[1] if len(parts) > 1 else "all"
    page = 0
    if len(parts) >= 4 and parts[2] == "page":
        try:
            page = int(parts[3])
        except ValueError:
            page = 0
    await _render_servers(callback, category, page=page)


@router.callback_query(F.data.startswith("server:"))
async def server_details(callback: CallbackQuery):
    if not callback.message or not callback.data or not callback.from_user:
        return
    parts = callback.data.split(":", 3)
    if len(parts) not in {3, 4}:
        await callback.answer("Локация не найдена", show_alert=True)
        return
    category = parts[1]
    if len(parts) == 4:
        try:
            page = max(0, int(parts[2]))
        except ValueError:
            page = 0
        node_uuid = parts[3]
    else:
        page, node_uuid = 0, parts[2]
    node = next((item for item in await _server_nodes() if str(item.get("uuid") or "") == node_uuid), None)
    if not node:
        await callback.answer("Эта локация больше не доступна", show_alert=True)
        return
    name = str(node.get("name") or "VPN-сервер")
    flag = _country_flag(node.get("countryCode"), name)
    status = "🟢 доступен" if bool(node.get("isConnected")) else "🔴 недоступен"
    async with SessionFactory() as session:
        user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id))
        is_favorite = bool(user and await session.scalar(select(ServerFavorite.id).where(
            ServerFavorite.telegram_user_id == user.id,
            ServerFavorite.node_uuid == node_uuid,
        )))
    await callback.message.edit_text(
        f"{flag} <b>{escape(name)}</b>\n\n"
        f"Статус узла: <b>{status}</b>\n\n"
        "Добавьте ссылку подписки в VPN-приложение, чтобы использовать эту локацию.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(
                text="Убрать из избранного" if is_favorite else "⭐ В избранное",
                callback_data=f"server_fav:{category}:{page}:{node_uuid}",
            )],
            [InlineKeyboardButton(text="🔑 Открыть подписку", callback_data="my_subscriptions")],
            [InlineKeyboardButton(text="⬅️ К списку серверов", callback_data=f"servers:{category}:page:{page}")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("server_fav:"))
async def server_favorite_toggle(callback: CallbackQuery):
    if not callback.from_user or not callback.data:
        return
    parts = callback.data.split(":", 3)
    if len(parts) not in {3, 4}:
        await callback.answer("Не удалось обновить избранное", show_alert=True)
        return
    category = parts[1]
    if len(parts) == 4:
        try:
            page = max(0, int(parts[2]))
        except ValueError:
            page = 0
        node_uuid = parts[3]
    else:
        page, node_uuid = 0, parts[2]
    if category not in SERVER_FILTERS:
        category = "all"
    if not any(str(node.get("uuid") or "") == node_uuid for node in await _server_nodes()):
        await callback.answer("Эта локация больше не доступна", show_alert=True)
        return
    async with SessionFactory() as session:
        user = await upsert_telegram_user(session, callback.from_user)
        favorite = await session.scalar(select(ServerFavorite).where(
            ServerFavorite.telegram_user_id == user.id,
            ServerFavorite.node_uuid == node_uuid,
        ))
        if favorite:
            await session.delete(favorite)
            notice = "Удалено из избранного"
        else:
            session.add(ServerFavorite(telegram_user_id=user.id, node_uuid=node_uuid))
            notice = "Добавлено в избранное"
        await session.commit()
    await _render_servers(callback, category, notice=notice, page=page)


@router.callback_query(F.data == "profile")
async def profile(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id))
        accounts = []
        if user:
            accounts = (await session.execute(
                select(VpnAccount)
                .where(VpnAccount.telegram_user_id == user.id)
                .order_by(VpnAccount.id)
            )).scalars().all()
    remote_users: list[dict] = []
    panel_reachable = True
    try:
        if accounts:
            for account in accounts:
                remote_user = await remnawave.get_user(account.remnawave_user_id)
                if remote_user:
                    remote_users.append(remote_user)
        else:
            remote_users = await remnawave.get_users_by_telegram_id(callback.from_user.id)
    except Exception:
        panel_reachable = False
    account_count = len(remote_users) if panel_reachable else len(accounts)
    first_name = callback.from_user.full_name or "Пользователь"
    username = f"@{callback.from_user.username}" if callback.from_user.username else "не указан"
    trial_label = "использован" if user and user.trial_used else ("доступен" if settings.trial_enabled else "отключён")
    created = user.created_at.strftime("%d.%m.%Y") if user and user.created_at else "—"
    language = (user.language_code if user else None) or callback.from_user.language_code or "ru"
    language_name = {
        "ru": "Русский",
        "en": "English",
        "uk": "Українська",
        "de": "Deutsch",
    }.get(language.lower().split("-")[0], language.upper())
    if not panel_reachable:
        subscription_summary = "Статус подписки: не удалось обновить"
    elif not remote_users:
        subscription_summary = "Активная подписка: не найдена"
    else:
        primary = remote_users[0]
        status = str(primary.get("status") or "—")
        title = "активна" if status.upper() in {"ACTIVE", "ENABLED"} else status_label(status).lower()
        subscription_summary = (
            f"Подписка: <b>{escape(title)}</b> · до {_format_date(primary.get('expireAt'))}\n"
            f"Трафик: {_format_bytes(primary.get('usedTrafficBytes'))} / "
            f"{'♾ безлимит' if not primary.get('trafficLimitBytes') else _format_bytes(primary.get('trafficLimitBytes'))}"
        )
        if account_count > 1:
            subscription_summary = f"Подписок: <b>{account_count}</b>\n" + subscription_summary
    await callback.message.edit_text(
        "👤 <b>Мой профиль</b>\n\n"
        "<blockquote>"
        f"{escape(first_name)}\n"
        f"Telegram: {escape(username)}\n"
        f"Язык: <b>{escape(language_name)}</b>\n"
        f"Профиль создан: {created}\n"
        f"Пробный период: <b>{trial_label}</b>"
        "</blockquote>\n\n"
        f"<blockquote>{subscription_summary}</blockquote>",
        reply_markup=profile_keyboard(),
    )
    await callback.answer()


@router.callback_query(F.data == "faq")
async def faq(callback: CallbackQuery):
    if not callback.message:
        return
    await callback.message.edit_text(
        "<b>FAQ · частые вопросы</b>\n\n"
        "<b>Как подключиться?</b>\nОткройте «Моя подписка», добавьте ссылку в VPN-приложение и включите соединение.\n\n"
        "<b>Где выбрать страну?</b>\nПосле добавления подписки выберите локацию в VPN-приложении. Список серверов в боте показывает доступность узлов.\n\n"
        "<b>Как подключить новое устройство?</b>\nОткройте «Мои устройства» и следуйте подсказкам. Лимит зависит от тарифа.\n\n"
        "<b>Как продлить доступ?</b>\nОткройте «Тарифы и оплата» и перейдите в панель PAUK. Войдите через Telegram и выберите подписку для продления.\n\n"
        "Если что-то не работает — напишите в поддержку, поможем разобраться.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🎧 Написать в поддержку", callback_data="support")],
            [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data == "my_subscriptions")
async def my_subscriptions(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    try:
        async with SessionFactory() as session:
            local_user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id))
            pairs: list[tuple[dict, VpnAccount | None]] = []
            if local_user is not None:
                links = (await session.execute(select(VpnAccount).where(VpnAccount.telegram_user_id == local_user.id).order_by(VpnAccount.id))).scalars().all()
                for link in links:
                    rw_user = await remnawave.get_user(link.remnawave_user_id)
                    if rw_user:
                        display_user = dict(rw_user)
                        display_user["customerSubscriptionUrl"] = await customer_subscription_url(
                            session,
                            telegram_user_id=local_user.id,
                            account=link,
                            upstream_url=str(rw_user.get("subscriptionUrl") or ""),
                        )
                        pairs.append((display_user, link))
            if not pairs:
                remote = await remnawave.get_users_by_telegram_id(callback.from_user.id)
                pairs = [(u, None) for u in remote]
            msg_icons = await get_message_icons(session, "subscription", "paid", "warning", "error", "devices", "connect")
            device_cfg = await ensure_device_settings(session)
    except RemnawaveError as exc:
        async with SessionFactory() as session:
            kb = await back_home_keyboard(session)
        await callback.message.edit_text(f"⚠️ Не удалось получить подписку.\n\n<code>{escape(str(exc)[:500])}</code>", reply_markup=kb)
        await callback.answer(); return

    if not pairs:
        kb = InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="Выбрать тариф", callback_data="buy", style="success")],
            [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
        ])
        await callback.message.edit_text(
            f"{msg_icons.get('subscription','🔑')} <b>Моя подписка</b>\n\n"
            "Подписки пока нет. Выберите тариф, чтобы подключиться к PAUK VPN.",
            reply_markup=kb,
        )
        await callback.answer(); return

    blocks = []
    primary_url = None
    primary_account_id = None
    for i, (user, account) in enumerate(pairs, start=1):
        limit = user.get("trafficLimitBytes")
        traffic_line = "♾ <b>Безлимит</b>" if not limit else f"{_format_bytes(user.get('usedTrafficBytes'))} / {_format_bytes(limit)}"
        status = str(user.get("status") or "—")
        status_icon = msg_icons.get(asset_for_status(status), msg_icons.get("warning", "⚠️"))
        device_line = "—"
        try:
            if account is not None:
                devices = await remnawave.get_hwid_devices(account.remnawave_user_id)
                state = await resolve_device_limit_state(remnawave, account.remnawave_user_id, user, device_cfg.fallback_device_limit)
                device_line = f"{len(devices)} · ♾ без ограничения" if state.unlimited else (f"{len(devices)} из {state.limit}" if state.limit is not None else str(len(devices)))
        except Exception:
            pass
        url = str(user.get("customerSubscriptionUrl") or user.get("subscriptionUrl") or "")
        if i == 1:
            primary_url = url or None
            primary_account_id = account.id if account else None
        title = "VPN активен" if status.upper() in {"ACTIVE","ENABLED"} else status_label(status)
        blocks.append(
            f"{status_icon} <b>{escape(title)}</b>" + (f" · #{i}" if len(pairs) > 1 else "") + "\n"
            "<blockquote>"
            f"Действует до: <b>{_format_date(user.get('expireAt'))}</b>\n"
            f"Трафик: {traffic_line}\n"
            f"Устройства: <b>{escape(device_line)}</b>"
            "</blockquote>"
        )
    async with SessionFactory() as session:
        kb = await subscription_keyboard(session, subscription_url=primary_url, account_id=primary_account_id)
    header = "Моя подписка" if len(pairs) == 1 else "Мои подписки"
    await callback.message.edit_text(f"{msg_icons['subscription']} <b>{header}</b>\n\n" + "\n\n".join(blocks), reply_markup=kb)
    await callback.answer()


@router.callback_query(F.data == "trial")
async def trial(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    if not settings.trial_enabled:
        await callback.answer("Пробный период сейчас отключён.", show_alert=True)
        return

    async with SessionFactory() as session:
        blocked = await sales_block_reason(session)
        if blocked:
            await callback.answer(blocked[:180], show_alert=True)
            return
        result = await session.execute(
            select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id)
        )
        local_user = result.scalar_one_or_none()
        if local_user is None:
            local_user = await upsert_telegram_user(session, callback.from_user)

        try:
            squad_uuids = await resolve_trial_squad_uuids(
                session,
                settings.trial_squad_uuids,
            )
            remote_users = await remnawave.get_users_by_telegram_id(callback.from_user.id)
            existing_trial = await find_existing_trial_user(
                session,
                local_user,
                remnawave,
                remote_users,
            )
            repaired = False
            if local_user.trial_used:
                if existing_trial is None:
                    await callback.answer("Вы уже использовали пробный период.", show_alert=True)
                    return
                rw_user = await ensure_trial_user_ready(
                    remnawave,
                    existing_trial,
                    squad_uuids=squad_uuids,
                    traffic_gb=settings.trial_traffic_gb,
                    device_limit=settings.trial_device_limit,
                )
                repaired = True
            elif existing_trial is not None:
                # A previous attempt may have created the Remnawave user before
                # the local transaction completed. Adopt and repair it instead
                # of creating a duplicate or granting extra trial time.
                rw_user = await ensure_trial_user_ready(
                    remnawave,
                    existing_trial,
                    squad_uuids=squad_uuids,
                    traffic_gb=settings.trial_traffic_gb,
                    device_limit=settings.trial_device_limit,
                )
                repaired = True
            elif remote_users:
                await callback.answer("У вас уже есть подписка Remnawave.", show_alert=True)
                return
            else:
                created = await remnawave.create_trial_user(
                    telegram_id=callback.from_user.id,
                    days=settings.trial_days,
                    traffic_gb=settings.trial_traffic_gb,
                    device_limit=settings.trial_device_limit,
                    squad_uuids=squad_uuids,
                )
                rw_user = await ensure_trial_user_ready(
                    remnawave,
                    created,
                    squad_uuids=squad_uuids,
                    traffic_gb=settings.trial_traffic_gb,
                    device_limit=settings.trial_device_limit,
                )
        except RemnawaveError as exc:
            await callback.message.edit_text(
                f"⚠️ Не удалось активировать пробный период.\n\n<code>{escape(str(exc)[:500])}</code>",
                reply_markup=back_menu(),
            )
            await callback.answer()
            return

        rw_id = rw_user.get("id")
        if rw_id is None:
            await callback.message.edit_text(
                "⚠️ Remnawave не вернул ID пробной подписки. Повторите попытку.",
                reply_markup=back_menu(),
            )
            await callback.answer()
            return
        existing_link = await session.scalar(
            select(VpnAccount).where(VpnAccount.remnawave_user_id == int(rw_id))
        )
        if existing_link is not None and existing_link.telegram_user_id != local_user.id:
            await callback.message.edit_text(
                "⚠️ Эта подписка уже связана с другим клиентом. Обратитесь в поддержку.",
                reply_markup=back_menu(),
            )
            await callback.answer()
            return
        if existing_link is None:
            existing_link = VpnAccount(
                telegram_user_id=local_user.id,
                remnawave_user_id=int(rw_id),
                source="trial",
            )
            session.add(existing_link)
        existing_link.remnawave_uuid = rw_user.get("uuid") or existing_link.remnawave_uuid
        existing_link.remnawave_short_uuid = rw_user.get("shortUuid") or existing_link.remnawave_short_uuid
        existing_link.remnawave_username = rw_user.get("username") or existing_link.remnawave_username
        existing_link.source = "trial"
        local_user.trial_used = True
        await session.commit()
        await session.refresh(existing_link)
        trial_subscription_url = await customer_subscription_url(
            session,
            telegram_user_id=local_user.id,
            account=existing_link,
            upstream_url=str(rw_user.get("subscriptionUrl") or ""),
        )
        trial_icons = await get_message_icons(session, "trial", "paid")
        trial_title = (
            "Пробный период восстановлен"
            if repaired
            else await get_ui_text(session, "trial_success_title", "Пробный период активирован")
        )
        trial_kb = await subscription_keyboard(
            session,
            subscription_url=trial_subscription_url,
            account_id=existing_link.id,
        )

    await callback.message.edit_text(
        f"{trial_icons['paid']} <b>{escape(trial_title)}</b>\n\n"
        "<blockquote>"
        f"Срок: <b>{settings.trial_days} дн.</b>\n"
        f"Трафик: <b>{settings.trial_traffic_gb} ГБ</b>\n"
        f"Устройств: <b>{settings.trial_device_limit}</b>"
        "</blockquote>\n"
        "Нажмите «Открыть подписку», чтобы добавить VPN в приложение.",
        reply_markup=trial_kb,
    )
    await callback.answer()


@router.callback_query(F.data == "support_legacy")
async def support_legacy(callback: CallbackQuery):
    if not callback.message:
        return
    async with SessionFactory() as session:
        icons = await get_message_icons(session, "support")
        title = await get_ui_text(session, "support_title", "Поддержка")
        kb = await support_keyboard(session, settings.support_url)
    await callback.message.edit_text(
        f"{icons['support']} <b>{escape(title)}</b>\n\n"
        "Если VPN не подключается, не работает ключ или возник вопрос по оплате — напишите в поддержку.\n\n"
        "Перед обращением можно попробовать обновить подписку в приложении или перевыпустить ключ в разделе «Устройства».",
        reply_markup=kb,
    )
    await callback.answer()


@router.callback_query(F.data == "admin")
async def admin(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user:
        return
    if not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    await state.clear()

    async with SessionFactory() as session:
        total = await session.scalar(select(func.count()).select_from(TelegramUser))
        trials = await session.scalar(
            select(func.count()).select_from(TelegramUser).where(TelegramUser.trial_used.is_(True))
        )
        legacy_total = await session.scalar(select(func.count()).select_from(LegacyCustomer))
        legacy_pending = await session.scalar(
            select(func.count()).select_from(LegacyCustomer).where(LegacyCustomer.telegram_user_id.is_(None))
        )
        sys_cfg = await ensure_system_settings(session)
        admin_kb = await build_admin_menu(session)

    admin_text = (
        "🛠 <b>Админ-панель</b> · v2.1.2\n\n"
        f"Пользователей бота: <b>{total or 0}</b>\n"
        f"Использовали trial: <b>{trials or 0}</b>\n"
        f"Перенесено legacy-клиентов: <b>{legacy_total or 0}</b>\n"
        f"Ждут привязки Telegram: <b>{legacy_pending or 0}</b>\n\n"
        f"🛒 Продажи: {'✅ включены' if sys_cfg.sales_enabled else '⛔ выключены'}\n"
        f"🛠 Техработы: {'✅ включены' if sys_cfg.maintenance_enabled else '⛔ выключены'}\n\n"
        "Управление клиентами, подписками, тарифами, заказами и состоянием системы доступно прямо из Telegram."
    )
    try:
        await callback.message.edit_text(admin_text, reply_markup=admin_kb)
    except TelegramBadRequest as exc:
        if "custom emoji" not in str(exc).lower():
            raise
        async with SessionFactory() as session:
            admin_kb = await build_admin_menu(session, force_fallback=True)
        await callback.message.edit_text(admin_text, reply_markup=admin_kb)
    await callback.answer()
