from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import FSInputFile, InputSticker
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ui import UiButton
from app.models.ui_emoji import UiEmojiAsset, UiEmojiPack


@dataclass(frozen=True)
class EmojiAssetDefault:
    key: str
    title: str
    file_name: str
    alt_emoji: str
    order: int


ASSET_DEFAULTS: tuple[EmojiAssetDefault, ...] = (
    EmojiAssetDefault("brand", "WPS — главная эмблема", "brand.webm", "🛡️", 5),
    EmojiAssetDefault("buy_vpn", "Купить VPN", "buy_vpn.webm", "🚀", 10),
    EmojiAssetDefault("subscription", "Подписка", "subscription.webm", "🔑", 20),
    EmojiAssetDefault("devices", "Устройства", "devices.webm", "📱", 30),
    EmojiAssetDefault("payments", "Платежи", "payments.webm", "💳", 40),
    EmojiAssetDefault("trial", "Пробный период", "trial.webm", "🎁", 50),
    EmojiAssetDefault("promo", "Промокод", "promo.webm", "🎟", 60),
    EmojiAssetDefault("referral", "Рефералы", "referral.webm", "👥", 70),
    EmojiAssetDefault("connect", "Подключить", "connect.webm", "🔗", 80),
    EmojiAssetDefault("support", "Поддержка", "support.webm", "🎧", 90),
    EmojiAssetDefault("admin", "Админ-панель", "admin.webm", "⚙️", 100),
    EmojiAssetDefault("extend", "Продлить", "extend.webm", "📅", 110),
    EmojiAssetDefault("device_add", "Докупить устройство", "device_add.webm", "➕", 120),
    EmojiAssetDefault("device_delete", "Удалить устройство", "device_delete.webm", "❌", 130),
    EmojiAssetDefault("device_delete_all", "Удалить все устройства", "device_delete_all.webm", "🧹", 140),
    EmojiAssetDefault("key_reissue", "Перевыпуск ключа", "key_reissue.webm", "♻️", 150),
    EmojiAssetDefault("refresh", "Обновить", "refresh.webm", "🔄", 160),
    EmojiAssetDefault("yoomoney", "ЮMoney", "yoomoney.webm", "💜", 170),
    EmojiAssetDefault("paid", "Оплачено", "paid.webm", "✅", 180),
    EmojiAssetDefault("error", "Ошибка", "error.webm", "❎", 190),
    EmojiAssetDefault("warning", "Внимание", "warning.webm", "⚠️", 200),
    EmojiAssetDefault("back", "Назад", "back.webm", "⬅️", 210),
)

# One branded asset may be reused by multiple functional buttons.
BUTTON_ASSET_MAP: dict[str, str] = {
    "buy_vpn": "buy_vpn",
    "my_subscription": "subscription",
    "devices": "devices",
    "my_payments": "payments",
    "trial": "trial",
    "promo": "promo",
    "referral": "referral",
    "setup_help": "connect",
    "support": "support",
    "admin": "admin",
    "admin_control": "admin",
    "admin_sales": "promo",
    "control_nodes": "connect",
    "control_health": "paid",
    "control_client": "referral",
    "control_alerts": "warning",
    "control_refresh": "refresh",
    "control_back": "back",
    "admin_ui": "admin",
    "admin_support": "support",
    "admin_setup": "connect",
    "setup_ios": "connect",
    "setup_android": "connect",
    "setup_windows": "connect",
    "setup_macos": "connect",
    "setup_download": "connect",
    "setup_open": "connect",
    "setup_show_key": "subscription",
    "setup_qr": "connect",
    "setup_check": "paid",
    "setup_reissue": "key_reissue",
    "setup_back": "back",
    "setup_back_platform": "back",
    "device_buy": "device_add",
    "device_revoke": "key_reissue",
    "device_delete_one": "device_delete",
    "device_delete_all": "device_delete_all",
    "device_confirm_delete_all": "device_delete_all",
    "device_confirm_revoke": "key_reissue",
    "device_refresh": "refresh",
    "device_item": "devices",
    "admin_payments": "payments",
    "admin_promos": "promo",
    "admin_referrals": "referral",
    "client_buy": "extend",
    "client_open_subscription": "connect",
    "client_devices": "devices",
    "client_reissue": "key_reissue",
    "client_support": "support",
    "support_new": "support",
    "support_my": "support",
    "support_external": "connect",
    "client_plan": "extend",
    "client_extend_target": "extend",
    "client_new_target": "subscription",
    "client_payment": "payments",
    "client_yoomoney": "yoomoney",
    "client_stars": "payments",
    "client_manual_paid": "paid",
    "client_back": "back",
    "client_back_plans": "back",
    "device_back": "back",
    "device_back_list": "back",
    "home": "back",
}


def assets_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "assets" / "wps_emoji_pack" / "webm"


async def ensure_emoji_pack_defaults(session: AsyncSession) -> UiEmojiPack:
    pack = await session.get(UiEmojiPack, 1)
    if pack is None:
        pack = UiEmojiPack(id=1, sticker_set_title="WPS VPN Icons", status="NOT_CREATED")
        session.add(pack)

    existing = {
        row.asset_key: row
        for row in (await session.execute(select(UiEmojiAsset))).scalars().all()
    }
    for d in ASSET_DEFAULTS:
        if d.key not in existing:
            session.add(
                UiEmojiAsset(
                    asset_key=d.key,
                    title=d.title,
                    file_name=d.file_name,
                    alt_emoji=d.alt_emoji,
                    sort_order=d.order,
                    enabled=True,
                )
            )
    await session.commit()
    await session.refresh(pack)
    return pack


def _safe_pack_name(bot_username: str, owner_id: int) -> str:
    username = re.sub(r"[^A-Za-z0-9_]", "_", bot_username.lstrip("@"))
    username = re.sub(r"_+", "_", username).strip("_") or "bot"
    suffix = f"_by_{username}"
    base = f"wpsvpn{owner_id}"
    max_base = max(1, 64 - len(suffix))
    return f"{base[:max_base]}{suffix}"


async def _get_pack_or_none(bot: Bot, name: str):
    try:
        return await bot.get_sticker_set(name=name)
    except TelegramBadRequest as exc:
        text = str(exc).lower()
        if "stickerset_invalid" in text or "sticker set name is invalid" in text or "not found" in text:
            return None
        raise


async def install_builtin_pack(
    bot: Bot,
    session: AsyncSession,
    *,
    owner_telegram_id: int,
) -> tuple[UiEmojiPack, int]:
    pack = await ensure_emoji_pack_defaults(session)
    me = await bot.get_me()
    username = me.username or "wpsvpn_bot"
    if not pack.sticker_set_name:
        pack.sticker_set_name = _safe_pack_name(username, owner_telegram_id)
    pack.owner_telegram_id = owner_telegram_id
    pack.status = "INSTALLING"
    pack.last_error = None
    await session.commit()

    rows = list(
        (await session.execute(select(UiEmojiAsset).order_by(UiEmojiAsset.sort_order, UiEmojiAsset.id)))
        .scalars()
        .all()
    )
    root = assets_dir()
    missing = [str(root / row.file_name) for row in rows if not (root / row.file_name).exists()]
    if missing:
        pack.status = "ERROR"
        pack.last_error = "Не найдены встроенные emoji-файлы: " + ", ".join(missing[:5])
        await session.commit()
        raise RuntimeError(pack.last_error)

    try:
        tg_pack = await _get_pack_or_none(bot, pack.sticker_set_name)
        if tg_pack is None:
            first = rows[0]
            await bot.create_new_sticker_set(
                user_id=owner_telegram_id,
                name=pack.sticker_set_name,
                title=pack.sticker_set_title,
                stickers=[
                    InputSticker(
                        sticker=FSInputFile(root / first.file_name),
                        format="video",
                        emoji_list=[first.alt_emoji],
                        keywords=[first.asset_key.replace("_", " ")],
                    )
                ],
                sticker_type="custom_emoji",
                needs_repainting=False,
            )
            tg_pack = await bot.get_sticker_set(name=pack.sticker_set_name)

        # v1.0.3.3: an existing WPS pack is updated in place. This is important
        # because changing the bundled WEBM animation (for example pulse -> lightning)
        # must replace Telegram's existing sticker rather than merely keeping its old file.
        existing = list(tg_pack.stickers)
        replace_count = min(len(existing), len(rows))
        for idx in range(replace_count):
            row = rows[idx]
            await bot.replace_sticker_in_set(
                user_id=owner_telegram_id,
                name=pack.sticker_set_name,
                old_sticker=existing[idx].file_id,
                sticker=InputSticker(
                    sticker=FSInputFile(root / row.file_name),
                    format="video",
                    emoji_list=[row.alt_emoji],
                    keywords=[row.asset_key.replace("_", " ")],
                ),
            )

        # Add assets that are new to a later bundled revision.
        tg_pack = await bot.get_sticker_set(name=pack.sticker_set_name)
        current_count = len(tg_pack.stickers)
        for row in rows[current_count:]:
            await bot.add_sticker_to_set(
                user_id=owner_telegram_id,
                name=pack.sticker_set_name,
                sticker=InputSticker(
                    sticker=FSInputFile(root / row.file_name),
                    format="video",
                    emoji_list=[row.alt_emoji],
                    keywords=[row.asset_key.replace("_", " ")],
                ),
            )

        tg_pack = await bot.get_sticker_set(name=pack.sticker_set_name)
        # Assets are created in a deterministic order. If the owner manually edits the
        # pack, we still preserve as many positional mappings as possible and surface
        # the actual count in the UI instead of guessing IDs.
        for idx, row in enumerate(rows):
            if idx >= len(tg_pack.stickers):
                break
            sticker = tg_pack.stickers[idx]
            row.custom_emoji_id = str(sticker.custom_emoji_id) if sticker.custom_emoji_id else None
            row.telegram_file_id = sticker.file_id

        mapped = sum(1 for row in rows if row.custom_emoji_id)
        pack.status = "READY" if mapped == len(rows) else "PARTIAL"
        pack.last_error = None if mapped == len(rows) else f"Telegram вернул ID для {mapped}/{len(rows)} иконок"
        await session.commit()
        await session.refresh(pack)
        return pack, mapped
    except Exception as exc:
        pack.status = "ERROR"
        pack.last_error = str(exc)[:1500]
        await session.commit()
        raise


async def sync_pack_ids(bot: Bot, session: AsyncSession) -> tuple[UiEmojiPack, int]:
    pack = await ensure_emoji_pack_defaults(session)
    if not pack.sticker_set_name:
        return pack, 0
    tg_pack = await bot.get_sticker_set(name=pack.sticker_set_name)
    rows = list(
        (await session.execute(select(UiEmojiAsset).order_by(UiEmojiAsset.sort_order, UiEmojiAsset.id)))
        .scalars()
        .all()
    )
    for idx, row in enumerate(rows):
        if idx >= len(tg_pack.stickers):
            row.custom_emoji_id = None
            row.telegram_file_id = None
            continue
        sticker = tg_pack.stickers[idx]
        row.custom_emoji_id = str(sticker.custom_emoji_id) if sticker.custom_emoji_id else None
        row.telegram_file_id = sticker.file_id
    mapped = sum(1 for row in rows if row.custom_emoji_id)
    pack.status = "READY" if mapped == len(rows) else "PARTIAL"
    pack.last_error = None if mapped == len(rows) else f"Синхронизировано {mapped}/{len(rows)} иконок"
    await session.commit()
    return pack, mapped


async def apply_pack_to_buttons(session: AsyncSession) -> int:
    await ensure_emoji_pack_defaults(session)
    assets = {
        row.asset_key: row
        for row in (await session.execute(select(UiEmojiAsset))).scalars().all()
        if row.custom_emoji_id
    }
    buttons = list((await session.execute(select(UiButton))).scalars().all())
    changed = 0
    for button in buttons:
        asset_key = BUTTON_ASSET_MAP.get(button.button_key)
        if not asset_key:
            continue
        asset = assets.get(asset_key)
        if not asset:
            continue
        button.icon_mode = "custom"
        button.custom_emoji_id = asset.custom_emoji_id
        # Keep the existing Unicode emoji as a guaranteed fallback.
        if not button.fallback_emoji:
            button.fallback_emoji = asset.alt_emoji
        changed += 1
    await session.commit()
    return changed
