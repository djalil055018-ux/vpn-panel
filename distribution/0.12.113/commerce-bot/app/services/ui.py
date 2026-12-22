from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, WebAppInfo
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ui import UiButton, UiMedia, UiSettings, UiText


@dataclass(frozen=True)
class ButtonDefault:
    key: str
    section: str
    label: str
    emoji: str
    order: int
    row: int
    style: str | None = None


MAIN_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("buy_vpn", "main", "Подключиться", "⚡", 10, 10, "success"),
    ButtonDefault("servers", "main", "Серверы", "🌐", 20, 20),
    ButtonDefault("tariffs", "main", "Тарифы и оплата", "👑", 30, 20),
    ButtonDefault("devices", "main", "Мои устройства", "📱", 40, 30),
    ButtonDefault("profile", "main", "Мой профиль", "👤", 50, 30),
    ButtonDefault("support", "main", "Поддержка", "🎧", 60, 40),
    ButtonDefault("faq", "main", "FAQ · частые вопросы", "❔", 70, 40),
    ButtonDefault("admin", "main", "Админ-панель", "⚙️", 90, 60),
)


# Recognize the last native-chat menu as the default layout so it can move to
# the compact PAUK reference layout without overwriting an administrator's edits.
PRE_DESIGN_MAIN_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("buy_vpn", "main", "Подключиться", "⚡", 10, 10, "success"),
    ButtonDefault("servers", "main", "Серверы", "🌐", 20, 20),
    ButtonDefault("tariffs", "main", "Тарифы", "👑", 30, 20),
    ButtonDefault("devices", "main", "Мои устройства", "📱", 40, 30),
    ButtonDefault("profile", "main", "Мой профиль", "👤", 50, 30),
    ButtonDefault("support", "main", "Поддержка", "🎧", 60, 40),
    ButtonDefault("faq", "main", "FAQ · частые вопросы", "❔", 70, 40),
    ButtonDefault("more", "main", "Ещё возможности", "☰", 80, 50),
    ButtonDefault("admin", "main", "Админ-панель", "⚙️", 90, 60),
)


MORE_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("my_subscription", "main", "Моя подписка", "🔑", 10, 10),
    ButtonDefault("my_payments", "main", "История оплат", "🧾", 20, 20),
    ButtonDefault("trial", "main", "Пробный период", "🎁", 30, 30),
    ButtonDefault("promo", "main", "Промокод", "🎟", 40, 40),
    ButtonDefault("referral", "main", "Пригласить друзей", "🤝", 50, 50),
    ButtonDefault("setup_help", "main", "Как подключить", "🔗", 60, 60),
)


PREVIOUS_PAUK_MAIN_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("buy_vpn", "main", "Подключиться", "⚡", 10, 10, "success"),
    ButtonDefault("my_subscription", "main", "Моя подписка", "🔑", 20, 20),
    ButtonDefault("devices", "main", "Мои устройства", "📱", 30, 20),
    ButtonDefault("my_payments", "main", "История оплат", "🧾", 40, 30),
    ButtonDefault("trial", "main", "Пробный период", "🎁", 50, 30),
    ButtonDefault("promo", "main", "Промокод", "🎟", 60, 40),
    ButtonDefault("referral", "main", "Пригласить друзей", "🤝", 70, 40),
    ButtonDefault("setup_help", "main", "Как подключить", "🔗", 80, 50),
    ButtonDefault("support", "main", "Поддержка", "🎧", 90, 50),
    ButtonDefault("admin", "main", "Админ-панель", "⚙️", 100, 60),
)


LEGACY_MAIN_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("buy_vpn", "main", "Купить VPN", "🚀", 10, 10, "primary"),
    ButtonDefault("my_subscription", "main", "Моя подписка", "🔑", 20, 10, "primary"),
    ButtonDefault("devices", "main", "Устройства", "📱", 30, 20, "primary"),
    ButtonDefault("my_payments", "main", "Мои платежи", "🧾", 40, 20),
    ButtonDefault("trial", "main", "Пробный период", "🎁", 50, 30),
    ButtonDefault("promo", "main", "Промокод", "🎟", 60, 40),
    ButtonDefault("referral", "main", "Партнёрская программа", "🤝", 70, 40),
    ButtonDefault("setup_help", "main", "Как подключить", "🔗", 80, 50),
    ButtonDefault("support", "main", "Поддержка", "🎧", 90, 50),
    ButtonDefault("admin", "main", "Админ-панель", "⚙️", 100, 60),
)


ADMIN_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("admin_dashboard", "admin", "Статистика", "📊", 10, 10),
    ButtonDefault("admin_clients", "admin", "Клиенты", "👥", 20, 20),
    ButtonDefault("admin_control", "admin", "Control Center", "🛰", 23, 23, "primary"),
    ButtonDefault("admin_sales", "admin", "Sales & Retention", "💠", 24, 24, "primary"),
    ButtonDefault("admin_support", "admin", "Поддержка", "🎧", 25, 25, "primary"),
    ButtonDefault("admin_setup", "admin", "Подключение", "🔗", 27, 27, "primary"),
    ButtonDefault("admin_plans", "admin", "Тарифы", "📦", 30, 30),
    ButtonDefault("admin_orders", "admin", "Заказы", "🧾", 40, 40),
    ButtonDefault("admin_payments", "admin", "Способы оплаты", "💳", 50, 50),
    ButtonDefault("admin_promos", "admin", "Промокоды", "🎟", 60, 60),
    ButtonDefault("admin_referrals", "admin", "Рефералы", "🤝", 70, 70),
    ButtonDefault("admin_broadcasts", "admin", "Рассылка", "📣", 80, 80),
    ButtonDefault("admin_notifications", "admin", "Автоматизация", "🔔", 90, 90),
    ButtonDefault("admin_audit", "admin", "Журнал действий", "📜", 100, 100),
    ButtonDefault("admin_system", "admin", "Система", "🧰", 110, 110),
    ButtonDefault("admin_ui", "admin", "Интерфейс", "🎨", 120, 120, "primary"),
    ButtonDefault("admin_migration", "admin", "Миграция клиентов", "🔄", 130, 130),
    ButtonDefault("home", "admin", "В главное меню", "⬅️", 140, 140),
)


CLIENT_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("client_buy", "client", "Купить / продлить", "💳", 10, 10, "success"),
    ButtonDefault("client_open_subscription", "client", "Открыть подписку", "🔗", 20, 10, "primary"),
    ButtonDefault("client_devices", "client", "Устройства", "📱", 30, 20, "primary"),
    ButtonDefault("client_reissue", "client", "Перевыпустить ключ", "♻️", 40, 20),
    ButtonDefault("client_support", "client", "Написать в поддержку", "🎧", 50, 30, "primary"),
    ButtonDefault("support_new", "support", "Новое обращение", "➕", 10, 10, "primary"),
    ButtonDefault("support_my", "support", "Мои обращения", "🎧", 20, 20),
    ButtonDefault("support_external", "support", "Внешняя поддержка", "🔗", 30, 30),
    ButtonDefault("client_back", "client", "В главное меню", "⬅️", 60, 40),
    ButtonDefault("client_back_plans", "client", "К тарифам", "⬅️", 70, 40),
    ButtonDefault("client_plan", "client", "Выбрать тариф", "📅", 80, 50, "primary"),
    ButtonDefault("client_extend_target", "client", "Продлить подписку", "♻️", 90, 60, "primary"),
    ButtonDefault("client_new_target", "client", "Создать новую подписку", "➕", 100, 70, "success"),
    ButtonDefault("client_payment", "client", "Оплатить", "💳", 110, 80, "success"),
    ButtonDefault("client_yoomoney", "client", "Оплатить через ЮMoney", "💜", 120, 90, "success"),
    ButtonDefault("client_stars", "client", "Оплатить Telegram Stars", "⭐", 130, 100, "success"),
    ButtonDefault("client_manual_paid", "client", "Я оплатил — отправить чек", "✅", 140, 110, "success"),
)

CONTROL_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("control_nodes", "control", "Узлы Remnawave", "🌐", 10, 10, "primary"),
    ButtonDefault("control_health", "control", "Полная диагностика", "🩺", 20, 20, "primary"),
    ButtonDefault("control_client", "control", "Диагностика клиента", "🔎", 30, 30),
    ButtonDefault("control_alerts", "control", "Алерты узлов", "🚨", 40, 40, "danger"),
    ButtonDefault("control_refresh", "control", "Обновить", "🔄", 50, 50),
    ButtonDefault("control_back", "control", "Админ-панель", "⬅️", 60, 60),
)


SETUP_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("setup_ios", "setup", "iPhone / iPad", "🍎", 10, 10, "primary"),
    ButtonDefault("setup_android", "setup", "Android", "🤖", 20, 10, "primary"),
    ButtonDefault("setup_windows", "setup", "Windows", "🪟", 30, 20, "primary"),
    ButtonDefault("setup_macos", "setup", "macOS", "💻", 40, 20, "primary"),
    ButtonDefault("setup_download", "setup", "Скачать приложение", "📥", 50, 30, "success"),
    ButtonDefault("setup_open", "setup", "Открыть подписку", "🔗", 60, 40, "primary"),
    ButtonDefault("setup_show_key", "setup", "Показать ключ", "🔑", 70, 50),
    ButtonDefault("setup_qr", "setup", "QR-код", "▦", 80, 50),
    ButtonDefault("setup_check", "setup", "Проверить подписку", "🩺", 90, 60, "primary"),
    ButtonDefault("setup_reissue", "setup", "Перевыпустить ключ", "♻️", 100, 70, "danger"),
    ButtonDefault("setup_back", "setup", "К выбору устройства", "⬅️", 110, 80),
    ButtonDefault("setup_back_platform", "setup", "Назад", "⬅️", 120, 90),
)

DEVICE_BUTTONS: tuple[ButtonDefault, ...] = (
    ButtonDefault("device_buy", "devices", "Докупить +1 устройство", "➕", 10, 10, "success"),
    ButtonDefault("device_revoke", "devices", "Перевыпустить ключ", "♻️", 20, 20, "primary"),
    ButtonDefault("device_delete_all", "devices", "Удалить все устройства", "🧹", 30, 30, "danger"),
    ButtonDefault("device_refresh", "devices", "Обновить", "🔄", 40, 40),
    ButtonDefault("device_back", "devices", "В главное меню", "⬅️", 50, 50),
    ButtonDefault("device_delete_one", "devices", "Удалить это устройство", "🗑", 60, 60, "danger"),
    ButtonDefault("device_item", "devices", "Устройство", "📱", 70, 70),
    ButtonDefault("device_confirm_delete_all", "devices", "Да, удалить все", "🧹", 80, 80, "danger"),
    ButtonDefault("device_confirm_revoke", "devices", "Да, перевыпустить", "♻️", 90, 90, "danger"),
    ButtonDefault("device_cancel", "devices", "Отмена", "❌", 100, 100),
    ButtonDefault("device_back_list", "devices", "К устройствам", "⬅️", 110, 110),
    ButtonDefault("device_pay", "devices", "Оплатить", "💜", 120, 120, "success"),
)

DEFAULT_TEXTS: dict[str, tuple[str, str]] = {
    "home_intro": ("main", "Открытый интернет — без лишних границ. Подключение, тарифы и устройства в одном месте."),
    "home_title": ("main", "Главное меню"),
    "devices_title": ("devices", "Мои устройства"),
    "support_title": ("support", "Поддержка"),
    "status_active_title": ("status", "Подписка активна"),
    "status_expired_title": ("status", "Подписка истекла"),
    "status_expiring_title": ("status", "Подписка скоро закончится"),
    "payment_success_title": ("status", "Оплата прошла успешно"),
    "payment_delayed_title": ("status", "Оплата получена"),
    "trial_success_title": ("status", "Пробный период активирован"),
}


LEGACY_DEFAULT_TEXTS = {
    "home_intro": "Быстрый и удобный доступ к VPN. Управляйте подпиской прямо в Telegram.",
    "home_title": "WPS VPN",
}

PREVIOUS_PAUK_DEFAULT_TEXTS = {
    "home_intro": "Безопасный доступ к открытому интернету. Управляйте подключением, подпиской и устройствами прямо в Telegram.\n\nСвобода всегда рядом.",
    "home_title": "PAUK VPN",
}

CALLBACKS = {
    "buy_vpn": "connect",
    "servers": "servers",
    "tariffs": "buy",
    "profile": "profile",
    "faq": "faq",
    "more": "more",
    "my_subscription": "my_subscriptions",
    "my_payments": "my_payments",
    "trial": "trial",
    "promo": "promo_enter",
    "referral": "referral",
    "setup_help": "setup_help",
    "devices": "devices",
    "support": "support",
    "admin": "admin",
    "admin_dashboard": "admin_dashboard",
    "admin_clients": "admin_clients",
    "admin_control": "admin_control",
    "admin_sales": "admin_sales",
    "admin_support": "admin_support",
    "admin_setup": "admin_setup",
    "admin_plans": "admin_plans",
    "admin_orders": "admin_orders",
    "admin_payments": "admin_payments",
    "admin_promos": "admin_promos",
    "admin_referrals": "admin_referrals",
    "admin_broadcasts": "admin_broadcasts",
    "admin_notifications": "admin_notifications",
    "admin_audit": "admin_audit",
    "admin_system": "admin_system",
    "admin_ui": "admin_ui",
    "admin_migration": "admin_migration",
    "home": "home",
}


def all_button_defaults() -> tuple[ButtonDefault, ...]:
    return MAIN_BUTTONS + MORE_BUTTONS + ADMIN_BUTTONS + CONTROL_BUTTONS + SETUP_BUTTONS + DEVICE_BUTTONS + CLIENT_BUTTONS


async def ensure_ui_defaults(session: AsyncSession) -> UiSettings:
    cfg = await session.get(UiSettings, 1)
    if cfg is None:
        cfg = UiSettings(
            id=1,
            preset="PAUK_NOIR_LIME",
            custom_emoji_enabled=True,
            button_styles_enabled=True,
            main_banner_enabled=True,
        )
        session.add(cfg)
    elif cfg.preset == "WPS_NEON":
        cfg.preset = "PAUK_NOIR_LIME"
        cfg.main_banner_enabled = True

    existing = {
        item.button_key: item
        for item in (await session.execute(select(UiButton))).scalars().all()
    }
    legacy_by_key = {item.key: item for item in LEGACY_MAIN_BUTTONS}
    previous_pauk_by_key = {item.key: item for item in PREVIOUS_PAUK_MAIN_BUTTONS}
    current_by_key = {item.key: item for item in MAIN_BUTTONS}
    for key, item in existing.items():
        updated = current_by_key.get(key)
        if updated is None:
            updated = next((candidate for candidate in MORE_BUTTONS if candidate.key == key), None)
        if updated is None:
            continue
        previous_defaults = [previous_pauk_by_key.get(key), legacy_by_key.get(key)]
        is_previous_default = any(
            previous is not None
            and item.label == previous.label
            and item.emoji == previous.emoji
            and item.fallback_emoji == previous.emoji
            and item.button_style == previous.style
            and item.visible
            and item.sort_order == previous.order
            and item.row_group == previous.row
            for previous in previous_defaults
        )
        if is_previous_default:
            item.label = updated.label
            item.emoji = updated.emoji
            item.fallback_emoji = updated.emoji
            item.button_style = updated.style
            item.visible = True
            item.sort_order = updated.order
            item.row_group = updated.row
    for d in all_button_defaults():
        if d.key not in existing:
            session.add(UiButton(
                button_key=d.key,
                section=d.section,
                label=d.label,
                icon_mode="emoji",
                emoji=d.emoji,
                fallback_emoji=d.emoji,
                button_style=d.style,
                visible=True,
                sort_order=d.order,
                row_group=d.row,
            ))
    text_items = {
        item.text_key: item
        for item in (await session.execute(select(UiText))).scalars().all()
    }
    for key, previous in [*LEGACY_DEFAULT_TEXTS.items(), *PREVIOUS_PAUK_DEFAULT_TEXTS.items()]:
        item = text_items.get(key)
        if item is not None and item.value == previous:
            item.value = DEFAULT_TEXTS[key][1]
    texts = set(text_items)
    for key, (section, value) in DEFAULT_TEXTS.items():
        if key not in texts:
            session.add(UiText(text_key=key, section=section, value=value))
    await session.commit()
    await session.refresh(cfg)
    return cfg


async def get_ui_text(session: AsyncSession, key: str, fallback: str) -> str:
    item = await session.scalar(select(UiText).where(UiText.text_key == key))
    return item.value if item else fallback


async def get_ui_media(session: AsyncSession, key: str) -> UiMedia | None:
    return await session.scalar(select(UiMedia).where(UiMedia.media_key == key, UiMedia.enabled.is_(True)))


def _display_text(
    item: UiButton, suffix: str | None = None, label_override: str | None = None
) -> str:
    label = (label_override if label_override is not None else item.label).strip() or item.button_key
    if suffix:
        label = f"{label}{suffix}"
    if item.icon_mode == "none":
        return label
    if item.icon_mode == "custom":
        # Telegram renders the custom emoji separately via icon_custom_emoji_id.
        # Do not duplicate it in the text; fallback is handled by button args.
        return label
    emoji = (item.emoji or item.fallback_emoji or "").strip()
    return f"{emoji} {label}".strip()


def render_button(
    item: UiButton,
    *,
    callback_data: str | None = None,
    url: str | None = None,
    web_app: WebAppInfo | None = None,
    suffix: str | None = None,
    label_override: str | None = None,
    force_fallback: bool = False,
    styles_enabled: bool = True,
    custom_enabled: bool = True,
    button_style_override: str | None = "inherit",
    show_icon: bool = True,
) -> InlineKeyboardButton:
    use_custom = (
        item.icon_mode == "custom"
        and bool(item.custom_emoji_id)
        and custom_enabled
        and not force_fallback
        and show_icon
    )
    base_label = (label_override if label_override is not None else item.label).strip() or item.button_key
    if use_custom:
        text = base_label
        if suffix:
            text = f"{text}{suffix}"
    elif not show_icon:
        text = f"{base_label}{suffix or ''}"
    else:
        text = _display_text(item, suffix=suffix, label_override=base_label)
        if item.icon_mode == "custom":
            fallback = (item.fallback_emoji or item.emoji or "").strip()
            if fallback:
                text = f"{fallback} {text}".strip()
    kwargs: dict = {"text": text}
    if callback_data is not None:
        kwargs["callback_data"] = callback_data
    if url is not None:
        kwargs["url"] = url
    if web_app is not None:
        kwargs["web_app"] = web_app
    if use_custom:
        kwargs["icon_custom_emoji_id"] = item.custom_emoji_id
    button_style = item.button_style if button_style_override == "inherit" else button_style_override
    if styles_enabled and button_style in {"primary", "success", "danger"}:
        kwargs["style"] = button_style
    return InlineKeyboardButton(**kwargs)


async def _section(session: AsyncSession, name: str) -> tuple[list[UiButton], UiSettings]:
    cfg = await ensure_ui_defaults(session)
    items = list((await session.execute(
        select(UiButton).where(UiButton.section == name).order_by(UiButton.sort_order, UiButton.id)
    )).scalars().all())
    return items, cfg


async def build_main_menu(
    session: AsyncSession,
    *,
    is_admin: bool,
    devices_suffix: str | None = None,
    force_fallback: bool = False,
) -> InlineKeyboardMarkup:
    items, cfg = await _section(session, "main")
    primary_keys = {item.key for item in MAIN_BUTTONS}
    current_by_key = {item.key: item for item in MAIN_BUTTONS}
    pre_design_by_key = {item.key: item for item in PRE_DESIGN_MAIN_BUTTONS}
    rows_map: dict[int, list[InlineKeyboardButton]] = {}
    for item in items:
        if item.button_key not in primary_keys or not item.visible or (item.button_key == "admin" and not is_admin):
            continue
        callback = CALLBACKS.get(item.button_key)
        if not callback:
            continue
        desired = current_by_key[item.button_key]
        previous = pre_design_by_key.get(item.button_key)
        matches_previous_default = bool(previous and (
            item.label == previous.label
            and item.emoji == previous.emoji
            and item.fallback_emoji == previous.emoji
            and item.button_style == previous.style
            and item.visible
            and item.sort_order == previous.order
            and item.row_group == previous.row
        ))
        row_group = desired.row if matches_previous_default else item.row_group
        label_override = desired.label if matches_previous_default else None
        suffix = devices_suffix if item.button_key == "devices" else None
        rows_map.setdefault(row_group, []).append(render_button(
            item,
            callback_data=callback,
            suffix=suffix,
            label_override=label_override,
            force_fallback=force_fallback,
            styles_enabled=cfg.button_styles_enabled,
            custom_enabled=cfg.custom_emoji_enabled,
        ))
    return InlineKeyboardMarkup(inline_keyboard=[rows_map[k] for k in sorted(rows_map)])


async def build_more_menu(session: AsyncSession, *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    items, cfg = await _section(session, "main")
    more_keys = {"trial", "promo", "referral"}
    rows: list[list[InlineKeyboardButton]] = []
    for item in items:
        if not item.visible or item.button_key not in more_keys:
            continue
        callback = CALLBACKS.get(item.button_key)
        if callback:
            rows.append([render_button(
                item,
                callback_data=callback,
                force_fallback=force_fallback,
                styles_enabled=cfg.button_styles_enabled,
                custom_enabled=cfg.custom_emoji_enabled,
            )])
    rows.append([InlineKeyboardButton(text="⬅️ К профилю", callback_data="profile")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def build_admin_menu(session: AsyncSession, *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    items, cfg = await _section(session, "admin")
    rows: list[list[InlineKeyboardButton]] = []
    for item in items:
        if not item.visible:
            continue
        callback = CALLBACKS.get(item.button_key)
        if callback:
            rows.append([render_button(
                item,
                callback_data=callback,
                force_fallback=force_fallback,
                styles_enabled=cfg.button_styles_enabled,
                custom_enabled=cfg.custom_emoji_enabled,
            )])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def get_button(session: AsyncSession, key: str) -> tuple[UiButton | None, UiSettings]:
    cfg = await ensure_ui_defaults(session)
    item = await session.scalar(select(UiButton).where(UiButton.button_key == key))
    return item, cfg


async def ui_button(
    session: AsyncSession,
    key: str,
    *,
    callback_data: str | None = None,
    url: str | None = None,
    suffix: str | None = None,
    label_override: str | None = None,
    force_fallback: bool = False,
    button_style_override: str | None = "inherit",
    show_icon: bool = True,
) -> InlineKeyboardButton:
    item, cfg = await get_button(session, key)
    if item is None:
        return InlineKeyboardButton(text=label_override or key, callback_data=callback_data, url=url)
    return render_button(
        item,
        callback_data=callback_data,
        url=url,
        suffix=suffix,
        label_override=label_override,
        force_fallback=force_fallback,
        button_style_override=button_style_override,
        show_icon=show_icon,
        styles_enabled=cfg.button_styles_enabled,
        custom_enabled=cfg.custom_emoji_enabled,
    )


async def device_button(
    session: AsyncSession,
    key: str,
    **kwargs,
) -> InlineKeyboardButton:
    return await ui_button(session, key, **kwargs)
