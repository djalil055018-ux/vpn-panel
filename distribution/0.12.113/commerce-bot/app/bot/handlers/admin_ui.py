from __future__ import annotations

from html import escape
from io import BytesIO
from pathlib import Path

from aiogram import Bot, F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    FSInputFile,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    InputProfilePhotoAnimated,
    InputProfilePhotoStatic,
    Message,
)
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.ui import UiButton, UiMedia, UiSettings, UiText
from app.models.ui_emoji import UiEmojiAsset, UiEmojiPack
from app.services.audit import audit_admin_action
from app.services.emoji_pack import (
    apply_pack_to_buttons,
    ensure_emoji_pack_defaults,
    install_builtin_pack,
    sync_pack_ids,
)
from app.services.ui import (
    DEFAULT_TEXTS,
    all_button_defaults,
    build_main_menu,
    ensure_ui_defaults,
)

router = Router()
settings = get_settings()
PAUK_WELCOME_BANNER = Path(__file__).resolve().parents[3] / "assets" / "pauk-welcome-brand.png"


class UiEdit(StatesGroup):
    button_label = State()
    button_emoji = State()
    button_custom = State()
    text_value = State()
    main_banner = State()
    bot_name = State()
    bot_short_description = State()
    bot_profile_photo = State()


def _is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


def _cancel(raw: str) -> bool:
    return raw.strip().lower() == "/cancel"


def _mode_label(item: UiButton) -> str:
    if item.icon_mode == "custom":
        return "✨ Custom Emoji"
    if item.icon_mode == "none":
        return "🚫 Без иконки"
    return f"😀 Emoji: {item.emoji or item.fallback_emoji or '—'}"


def _style_label(value: str | None) -> str:
    return {None: "Default", "primary": "🔵 Primary", "success": "🟢 Success", "danger": "🔴 Danger"}.get(value, "Default")


async def _render_root(callback: CallbackQuery) -> None:
    async with SessionFactory() as session:
        cfg = await ensure_ui_defaults(session)
        banner = await session.scalar(select(UiMedia).where(UiMedia.media_key == "main_banner"))
    banner_enabled = cfg.main_banner_enabled and (banner is not None or PAUK_WELCOME_BANNER.is_file())
    text = (
        "🎨 <b>Интерфейс PAUK</b> · v1.1.0\n\n"
        "Здесь меняется внешний вид без изменения внутренних callback-функций.\n\n"
        f"✨ Custom Emoji: {'✅' if cfg.custom_emoji_enabled else '⛔'}\n"
        f"🎨 Цветные стили: {'✅' if cfg.button_styles_enabled else '⛔'}\n"
        f"🖼 Стартовый баннер: {'✅' if banner_enabled else '⛔'}\n"
        f"⚡ Пресет: <b>{escape(cfg.preset)}</b>"
    )
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🏠 Главное меню", callback_data="ui_section:main")],
        [InlineKeyboardButton(text="🛠 Админ-панель", callback_data="ui_section:admin")],
        [InlineKeyboardButton(text="🛰 Control Center", callback_data="ui_section:control")],
        [InlineKeyboardButton(text="📱 Устройства", callback_data="ui_section:devices")],
        [InlineKeyboardButton(text="👤 Клиентские экраны", callback_data="ui_section:client")],
        [InlineKeyboardButton(text="🔗 Подключение", callback_data="ui_section:setup")],
        [InlineKeyboardButton(text="🎧 Поддержка", callback_data="ui_section:support")],
        [InlineKeyboardButton(text="✨ WPS Emoji Pack", callback_data="ui_emoji_pack")],
        [InlineKeyboardButton(text="📝 Тексты", callback_data="ui_texts")],
        [InlineKeyboardButton(text="🖼 Баннер", callback_data="ui_banner")],
        [InlineKeyboardButton(text="🤖 Профиль бота", callback_data="ui_bot_profile")],
        [InlineKeyboardButton(text="⚙️ Общие настройки", callback_data="ui_general")],
        [InlineKeyboardButton(text="👁 Предпросмотр меню", callback_data="ui_preview")],
        [InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")],
    ])
    await callback.message.edit_text(text, reply_markup=kb)


@router.callback_query(F.data == "admin_ui")
async def admin_ui(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    await _render_root(callback)
    await callback.answer()


@router.callback_query(F.data.startswith("ui_section:"))
async def ui_section(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    section = callback.data.split(":", 1)[1]
    if section not in {"main", "admin", "control", "devices", "client", "support", "setup"}:
        return
    async with SessionFactory() as session:
        await ensure_ui_defaults(session)
        items = list((await session.execute(
            select(UiButton).where(UiButton.section == section).order_by(UiButton.sort_order, UiButton.id)
        )).scalars().all())
    title = {"main": "🏠 Главное меню", "admin": "🛠 Админ-панель", "control": "🛰 Control Center", "devices": "📱 Устройства", "client": "👤 Клиентские экраны", "support": "🎧 Поддержка", "setup": "🔗 Подключение"}[section]
    rows = []
    for item in items:
        status = "✅" if item.visible else "⛔"
        icon = "✨" if item.icon_mode == "custom" else (item.emoji or item.fallback_emoji or "•") if item.icon_mode == "emoji" else "▫️"
        rows.append([InlineKeyboardButton(
            text=f"{status} {icon} {item.label}", callback_data=f"ui_button:{item.id}"
        )])
    rows.append([InlineKeyboardButton(text="⬅️ Интерфейс", callback_data="admin_ui")])
    await callback.message.edit_text(
        f"{title}\n\nВыберите кнопку. Внутреннее действие кнопки защищено и через этот редактор не меняется.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


async def _render_button(callback: CallbackQuery, button_id: int) -> None:
    async with SessionFactory() as session:
        item = await session.get(UiButton, button_id)
    if not item:
        await callback.answer("Кнопка не найдена", show_alert=True)
        return
    text = (
        "🎨 <b>Редактирование кнопки</b>\n\n"
        f"Ключ: <code>{escape(item.button_key)}</code>\n"
        f"Раздел: <b>{escape(item.section)}</b>\n"
        f"Текст: <b>{escape(item.label)}</b>\n"
        f"Иконка: <b>{escape(_mode_label(item))}</b>\n"
        f"Custom Emoji ID: <code>{escape(item.custom_emoji_id or '—')}</code>\n"
        f"Стиль: <b>{escape(_style_label(item.button_style))}</b>\n"
        f"Видимость: {'✅ показывать' if item.visible else '⛔ скрыта'}\n"
        f"Порядок: <b>{item.sort_order}</b>"
    )
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="✏️ Текст", callback_data=f"ui_label:{item.id}"), InlineKeyboardButton(text="😀 Emoji", callback_data=f"ui_emoji:{item.id}")],
        [InlineKeyboardButton(text="✨ Custom Emoji", callback_data=f"ui_custom:{item.id}"), InlineKeyboardButton(text="🚫 Без иконки", callback_data=f"ui_noicon:{item.id}")],
        [InlineKeyboardButton(text="🎨 Сменить стиль", callback_data=f"ui_style:{item.id}"), InlineKeyboardButton(text="👁 Показать/скрыть", callback_data=f"ui_visible:{item.id}")],
        [InlineKeyboardButton(text="⬆️ Выше", callback_data=f"ui_move:{item.id}:up"), InlineKeyboardButton(text="⬇️ Ниже", callback_data=f"ui_move:{item.id}:down")],
        [InlineKeyboardButton(text="♻️ Сбросить кнопку", callback_data=f"ui_reset:{item.id}")],
        [InlineKeyboardButton(text="⬅️ К разделу", callback_data=f"ui_section:{item.section}")],
    ])
    await callback.message.edit_text(text, reply_markup=kb)


@router.callback_query(F.data.startswith("ui_button:"))
async def ui_button(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    try:
        button_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        return
    await _render_button(callback, button_id)
    await callback.answer()


@router.callback_query(F.data.startswith("ui_label:"))
async def ui_label(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    button_id = int(callback.data.split(":", 1)[1])
    await state.set_state(UiEdit.button_label)
    await state.update_data(button_id=button_id)
    await callback.message.edit_text("✏️ <b>Текст кнопки</b>\n\nВведите новый текст без иконки (1–60 символов).\n/cancel — отмена")
    await callback.answer()


@router.message(UiEdit.button_label)
async def ui_label_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if _cancel(raw):
        await state.clear(); await message.answer("Отменено."); return
    if not 1 <= len(raw) <= 60:
        await message.answer("Введите от 1 до 60 символов."); return
    data = await state.get_data(); button_id = int(data["button_id"])
    async with SessionFactory() as session:
        item = await session.get(UiButton, button_id)
        if not item: return
        old = item.label; item.label = raw
        await audit_admin_action(session, admin_telegram_id=message.from_user.id, action="ui_button_label", details={"button_key": item.button_key, "old": old, "new": raw})
    await state.clear()
    await message.answer("✅ Текст сохранён.", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🎨 К кнопке", callback_data=f"ui_button:{button_id}")]]))


@router.callback_query(F.data.startswith("ui_emoji:"))
async def ui_emoji(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    button_id = int(callback.data.split(":", 1)[1])
    await state.set_state(UiEdit.button_emoji); await state.update_data(button_id=button_id)
    await callback.message.edit_text("😀 <b>Обычный Emoji</b>\n\nОтправьте один emoji. Он будет fallback-иконкой и может использоваться вместо Custom Emoji.\n/cancel — отмена")
    await callback.answer()


@router.message(UiEdit.button_emoji)
async def ui_emoji_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id): return
    raw = (message.text or "").strip()
    if _cancel(raw): await state.clear(); await message.answer("Отменено."); return
    if not raw or len(raw) > 16:
        await message.answer("Отправьте один короткий emoji."); return
    data = await state.get_data(); button_id = int(data["button_id"])
    async with SessionFactory() as session:
        item = await session.get(UiButton, button_id)
        if not item: return
        item.icon_mode = "emoji"; item.emoji = raw; item.fallback_emoji = raw
        await audit_admin_action(session, admin_telegram_id=message.from_user.id, action="ui_button_emoji", details={"button_key": item.button_key, "emoji": raw})
    await state.clear()
    await message.answer("✅ Emoji сохранён.", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🎨 К кнопке", callback_data=f"ui_button:{button_id}")]]))


@router.callback_query(F.data.startswith("ui_custom:"))
async def ui_custom(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    button_id = int(callback.data.split(":", 1)[1])
    await state.set_state(UiEdit.button_custom); await state.update_data(button_id=button_id)
    await callback.message.edit_text(
        "✨ <b>Custom Emoji</b>\n\nОтправьте в этот чат нужный Telegram Custom Emoji одним сообщением. Бот сам извлечёт <code>custom_emoji_id</code>.\n\nЕсли Telegram не разрешит эту иконку на кнопке, интерфейс использует сохранённый обычный fallback emoji.\n/cancel — отмена"
    )
    await callback.answer()


def _custom_emoji_id(message: Message) -> str | None:
    entities = list(message.entities or []) + list(message.caption_entities or [])
    for entity in entities:
        value = getattr(entity, "custom_emoji_id", None)
        entity_type = str(getattr(entity.type, "value", entity.type))
        if value and entity_type == "custom_emoji":
            return str(value)
    return None


@router.message(UiEdit.button_custom)
async def ui_custom_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id): return
    raw = (message.text or message.caption or "").strip()
    if _cancel(raw): await state.clear(); await message.answer("Отменено."); return
    custom_id = _custom_emoji_id(message)
    if not custom_id:
        await message.answer("Не вижу Custom Emoji. Отправьте именно кастомный emoji Telegram, а не обычный Unicode-смайлик.")
        return
    data = await state.get_data(); button_id = int(data["button_id"])
    async with SessionFactory() as session:
        item = await session.get(UiButton, button_id)
        if not item: return
        item.icon_mode = "custom"; item.custom_emoji_id = custom_id
        await audit_admin_action(session, admin_telegram_id=message.from_user.id, action="ui_button_custom_emoji", details={"button_key": item.button_key, "custom_emoji_id": custom_id})
    await state.clear()
    await message.answer("✅ Custom Emoji привязан к кнопке.", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🎨 К кнопке", callback_data=f"ui_button:{button_id}")]]))


@router.callback_query(F.data.startswith("ui_noicon:"))
async def ui_noicon(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    button_id = int(callback.data.split(":", 1)[1])
    async with SessionFactory() as session:
        item = await session.get(UiButton, button_id)
        if not item: return
        item.icon_mode = "none"
        await audit_admin_action(session, admin_telegram_id=callback.from_user.id, action="ui_button_no_icon", details={"button_key": item.button_key})
    await _render_button(callback, button_id); await callback.answer("Сохранено")


@router.callback_query(F.data.startswith("ui_style:"))
async def ui_style(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    button_id = int(callback.data.split(":", 1)[1])
    cycle = [None, "primary", "success", "danger"]
    async with SessionFactory() as session:
        item = await session.get(UiButton, button_id)
        if not item: return
        current = item.button_style if item.button_style in cycle else None
        item.button_style = cycle[(cycle.index(current) + 1) % len(cycle)]
        await audit_admin_action(session, admin_telegram_id=callback.from_user.id, action="ui_button_style", details={"button_key": item.button_key, "style": item.button_style})
    await _render_button(callback, button_id); await callback.answer("Стиль изменён")


@router.callback_query(F.data.startswith("ui_visible:"))
async def ui_visible(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    button_id = int(callback.data.split(":", 1)[1])
    async with SessionFactory() as session:
        item = await session.get(UiButton, button_id)
        if not item: return
        # Never allow hiding the only route back to the main menu from admin.
        if item.button_key == "home" and item.visible:
            await callback.answer("Кнопку возврата скрывать нельзя", show_alert=True); return
        item.visible = not item.visible
        await audit_admin_action(session, admin_telegram_id=callback.from_user.id, action="ui_button_visibility", details={"button_key": item.button_key, "visible": item.visible})
    await _render_button(callback, button_id); await callback.answer("Сохранено")


@router.callback_query(F.data.startswith("ui_move:"))
async def ui_move(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    _, raw_id, direction = callback.data.split(":", 2)
    button_id = int(raw_id)
    async with SessionFactory() as session:
        item = await session.get(UiButton, button_id)
        if not item: return
        items = list((await session.execute(select(UiButton).where(UiButton.section == item.section).order_by(UiButton.sort_order, UiButton.id))).scalars().all())
        idx = next((i for i, x in enumerate(items) if x.id == item.id), -1)
        target = idx - 1 if direction == "up" else idx + 1
        if idx < 0 or target < 0 or target >= len(items):
            await callback.answer("Дальше переместить нельзя", show_alert=True); return
        other = items[target]
        item.sort_order, other.sort_order = other.sort_order, item.sort_order
        item.row_group, other.row_group = other.row_group, item.row_group
        await audit_admin_action(session, admin_telegram_id=callback.from_user.id, action="ui_button_move", details={"button_key": item.button_key, "direction": direction})
    await _render_button(callback, button_id); await callback.answer("Перемещено")


@router.callback_query(F.data.startswith("ui_reset:"))
async def ui_reset(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    button_id = int(callback.data.split(":", 1)[1])
    defaults = {d.key: d for d in all_button_defaults()}
    async with SessionFactory() as session:
        item = await session.get(UiButton, button_id)
        if not item: return
        d = defaults.get(item.button_key)
        if not d:
            await callback.answer("Нет заводского шаблона", show_alert=True); return
        item.label = d.label; item.icon_mode = "emoji"; item.emoji = d.emoji; item.fallback_emoji = d.emoji
        item.custom_emoji_id = None; item.button_style = d.style; item.visible = True; item.sort_order = d.order; item.row_group = d.row
        await audit_admin_action(session, admin_telegram_id=callback.from_user.id, action="ui_button_reset", details={"button_key": item.button_key})
    await _render_button(callback, button_id); await callback.answer("Сброшено")


@router.callback_query(F.data == "ui_general")
async def ui_general(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session:
        cfg = await ensure_ui_defaults(session)
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text=f"✨ Custom Emoji: {'✅' if cfg.custom_emoji_enabled else '⛔'}", callback_data="ui_toggle_custom")],
        [InlineKeyboardButton(text=f"🎨 Стили кнопок: {'✅' if cfg.button_styles_enabled else '⛔'}", callback_data="ui_toggle_styles")],
        [InlineKeyboardButton(text="♻️ Сбросить ВСЕ кнопки", callback_data="ui_reset_all_confirm")],
        [InlineKeyboardButton(text="⬅️ Интерфейс", callback_data="admin_ui")],
    ])
    await callback.message.edit_text("⚙️ <b>Общие настройки интерфейса</b>\n\nCustom Emoji и цветные стили можно временно отключить без удаления настроек.", reply_markup=kb)
    await callback.answer()


@router.callback_query(F.data.in_({"ui_toggle_custom", "ui_toggle_styles"}))
async def ui_toggle(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    async with SessionFactory() as session:
        cfg = await ensure_ui_defaults(session)
        if callback.data == "ui_toggle_custom": cfg.custom_emoji_enabled = not cfg.custom_emoji_enabled
        else: cfg.button_styles_enabled = not cfg.button_styles_enabled
        await session.commit()
    await ui_general(callback)


@router.callback_query(F.data == "ui_reset_all_confirm")
async def ui_reset_all_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id): return
    await callback.message.edit_text(
        "⚠️ <b>Сбросить оформление всех кнопок?</b>\n\nТексты, emoji, custom emoji, стили, видимость и порядок вернутся к стандартному PAUK-пресету.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="♻️ Да, сбросить", callback_data="ui_reset_all")],
            [InlineKeyboardButton(text="❌ Отмена", callback_data="ui_general")],
        ]),
    ); await callback.answer()


@router.callback_query(F.data == "ui_reset_all")
async def ui_reset_all(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id): return
    defaults = {d.key: d for d in all_button_defaults()}
    async with SessionFactory() as session:
        await ensure_ui_defaults(session)
        items = list((await session.execute(select(UiButton))).scalars().all())
        for item in items:
            d = defaults.get(item.button_key)
            if not d: continue
            item.label=d.label; item.icon_mode="emoji"; item.emoji=d.emoji; item.fallback_emoji=d.emoji; item.custom_emoji_id=None
            item.button_style=d.style; item.visible=True; item.sort_order=d.order; item.row_group=d.row
        await audit_admin_action(session, admin_telegram_id=callback.from_user.id, action="ui_reset_all", details={"count": len(items)})
    await _render_root(callback); await callback.answer("Интерфейс сброшен")


@router.callback_query(F.data == "ui_texts")
async def ui_texts(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session:
        await ensure_ui_defaults(session)
        items = list((await session.execute(select(UiText).order_by(UiText.section, UiText.id))).scalars().all())
    rows = [[InlineKeyboardButton(text=f"📝 {item.text_key}", callback_data=f"ui_text:{item.id}")] for item in items]
    rows.append([InlineKeyboardButton(text="⬅️ Интерфейс", callback_data="admin_ui")])
    await callback.message.edit_text("📝 <b>Тексты интерфейса</b>\n\nВыберите текст для редактирования.", reply_markup=InlineKeyboardMarkup(inline_keyboard=rows)); await callback.answer()


@router.callback_query(F.data.startswith("ui_text:"))
async def ui_text(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    text_id=int(callback.data.split(":",1)[1])
    async with SessionFactory() as session: item=await session.get(UiText,text_id)
    if not item: return
    await state.set_state(UiEdit.text_value); await state.update_data(text_id=text_id)
    await callback.message.edit_text(f"📝 <b>{escape(item.text_key)}</b>\n\nТекущее значение:\n{escape(item.value)}\n\nВведите новый текст (до 1500 символов).\n/cancel — отмена"); await callback.answer()


@router.message(UiEdit.text_value)
async def ui_text_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id): return
    raw=(message.text or "").strip()
    if _cancel(raw): await state.clear(); await message.answer("Отменено."); return
    if not 1<=len(raw)<=1500: await message.answer("Введите от 1 до 1500 символов."); return
    data=await state.get_data(); text_id=int(data["text_id"])
    async with SessionFactory() as session:
        item=await session.get(UiText,text_id)
        if not item: return
        old=item.value; item.value=raw
        await audit_admin_action(session, admin_telegram_id=message.from_user.id, action="ui_text_changed", details={"text_key":item.text_key,"old":old[:300],"new":raw[:300]})
    await state.clear(); await message.answer("✅ Текст сохранён.", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="📝 К текстам",callback_data="ui_texts")]]))


@router.callback_query(F.data == "ui_banner")
async def ui_banner(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session:
        cfg=await ensure_ui_defaults(session)
        media=await session.scalar(select(UiMedia).where(UiMedia.media_key=="main_banner"))
    builtin_available = PAUK_WELCOME_BANNER.is_file()
    selected_banner = "Telegram-файл" if media else "встроенный PAUK-баннер" if builtin_available else "—"
    banner_available = bool(media) or builtin_available
    text=("🖼 <b>Стартовый баннер</b>\n\n"
          f"Источник: <b>{selected_banner}</b>\n"
          f"Показывать при /start: {'✅' if cfg.main_banner_enabled and banner_available else '⛔'}\n\n"
          "Баннер отправляется отдельным сообщением перед приветствием и меню.")
    rows=[[InlineKeyboardButton(text="⬆️ Загрузить фото/анимацию",callback_data="ui_banner_upload")]]
    if media or builtin_available:
        rows.append([InlineKeyboardButton(text="👁 Показать",callback_data="ui_banner_preview")])
    if banner_available:
        rows.append([InlineKeyboardButton(text="✅/⛔ Вкл./выкл.",callback_data="ui_banner_toggle")])
    if media:
        rows.append([InlineKeyboardButton(text="🗑 Удалить",callback_data="ui_banner_delete")])
    rows.append([InlineKeyboardButton(text="⬅️ Интерфейс",callback_data="admin_ui")])
    await callback.message.edit_text(text,reply_markup=InlineKeyboardMarkup(inline_keyboard=rows)); await callback.answer()


@router.callback_query(F.data == "ui_banner_upload")
async def ui_banner_upload(callback: CallbackQuery,state:FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id): return
    await state.set_state(UiEdit.main_banner)
    await callback.message.edit_text("🖼 Отправьте фотографию или GIF/анимацию, которая будет показываться перед главным меню при /start.\n/cancel — отмена"); await callback.answer()


@router.message(UiEdit.main_banner)
async def ui_banner_value(message:Message,state:FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id): return
    if _cancel((message.text or "").strip()): await state.clear(); await message.answer("Отменено."); return
    media_type=None; file_id=None
    if message.photo:
        media_type="photo"; file_id=message.photo[-1].file_id
    elif message.animation:
        media_type="animation"; file_id=message.animation.file_id
    if not file_id:
        await message.answer("Нужна фотография или Telegram-анимация/GIF."); return
    async with SessionFactory() as session:
        cfg=await ensure_ui_defaults(session)
        row=await session.scalar(select(UiMedia).where(UiMedia.media_key=="main_banner"))
        if row is None:
            row=UiMedia(media_key="main_banner",media_type=media_type,telegram_file_id=file_id,enabled=True); session.add(row)
        else:
            row.media_type=media_type; row.telegram_file_id=file_id; row.enabled=True
        cfg.main_banner_enabled=True
        await audit_admin_action(session,admin_telegram_id=message.from_user.id,action="ui_main_banner",details={"media_type":media_type})
    await state.clear(); await message.answer("✅ Баннер сохранён и включён.",reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🖼 Баннер",callback_data="ui_banner")]]))


@router.callback_query(F.data == "ui_banner_toggle")
async def ui_banner_toggle(callback:CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session:
        cfg=await ensure_ui_defaults(session); cfg.main_banner_enabled=not cfg.main_banner_enabled; await session.commit()
    await ui_banner(callback)


@router.callback_query(F.data == "ui_banner_delete")
async def ui_banner_delete(callback:CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session:
        media=await session.scalar(select(UiMedia).where(UiMedia.media_key=="main_banner"))
        cfg=await ensure_ui_defaults(session)
        if media: await session.delete(media)
        cfg.main_banner_enabled=PAUK_WELCOME_BANNER.is_file(); await session.commit()
    await ui_banner(callback)


@router.callback_query(F.data == "ui_banner_preview")
async def ui_banner_preview(callback:CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session: media=await session.scalar(select(UiMedia).where(UiMedia.media_key=="main_banner"))
    if not media:
        if not PAUK_WELCOME_BANNER.is_file():
            await callback.answer("Баннер не загружен",show_alert=True); return
        await callback.message.answer_photo(
            FSInputFile(PAUK_WELCOME_BANNER), caption="👁 Предпросмотр встроенного PAUK-баннера"
        )
    elif media.media_type=="animation":
        await callback.message.answer_animation(media.telegram_file_id,caption="👁 Предпросмотр стартового баннера")
    else:
        await callback.message.answer_photo(media.telegram_file_id,caption="👁 Предпросмотр стартового баннера")
    await callback.answer()


@router.callback_query(F.data == "ui_preview")
async def ui_preview(callback:CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id): return
    async with SessionFactory() as session:
        kb=await build_main_menu(session,is_admin=True,devices_suffix=" · ♾")
    try:
        await callback.message.answer("👁 <b>Предпросмотр главного меню</b>\n\nТак кнопки будут выглядеть у администратора. Значения подписки/устройств подставляются динамически.",reply_markup=kb)
    except Exception as exc:
        if "custom emoji" not in str(exc).lower():
            raise
        async with SessionFactory() as session:
            kb=await build_main_menu(session,is_admin=True,devices_suffix=" · ♾",force_fallback=True)
        await callback.message.answer("👁 <b>Предпросмотр главного меню</b>\n\nCustom Emoji недоступны для этого бота/аккаунта, поэтому показан fallback-вариант.",reply_markup=kb)
    await callback.answer()


async def _render_bot_profile(callback: CallbackQuery) -> None:
    if not callback.message:
        return
    me = await callback.bot.get_me()
    try:
        short = await callback.bot.get_my_short_description()
        short_value = getattr(short, "short_description", "") or "—"
    except Exception:
        short_value = "—"
    text = (
        "🤖 <b>Профиль бота</b>\n\n"
        f"Название: <b>{escape(me.first_name)}</b>\n"
        f"Username: @{escape(me.username or '—')}\n"
        f"Короткое описание: {escape(short_value)}\n\n"
        "Здесь меняется сам профиль бота. Иконки внутри кнопок настраиваются отдельно через Custom Emoji."
    )
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="✏️ Название бота", callback_data="ui_bot_name")],
        [InlineKeyboardButton(text="📝 Короткое описание", callback_data="ui_bot_short")],
        [InlineKeyboardButton(text="🖼 Новая аватарка", callback_data="ui_bot_avatar")],
        [InlineKeyboardButton(text="🗑 Удалить текущую аватарку", callback_data="ui_bot_avatar_remove_confirm")],
        [InlineKeyboardButton(text="⬅️ Интерфейс", callback_data="admin_ui")],
    ])
    await callback.message.edit_text(text, reply_markup=kb)


@router.callback_query(F.data == "ui_bot_profile")
async def ui_bot_profile(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    await _render_bot_profile(callback)
    await callback.answer()


@router.callback_query(F.data == "ui_bot_name")
async def ui_bot_name(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(UiEdit.bot_name)
    await callback.message.edit_text(
        "✏️ <b>Название бота</b>\n\nВведите новое название (1–64 символа).\n/cancel — отмена"
    )
    await callback.answer()


@router.message(UiEdit.bot_name)
async def ui_bot_name_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if _cancel(raw):
        await state.clear(); await message.answer("Отменено."); return
    if not 1 <= len(raw) <= 64:
        await message.answer("Введите от 1 до 64 символов."); return
    await message.bot.set_my_name(name=raw)
    async with SessionFactory() as session:
        await audit_admin_action(
            session,
            admin_telegram_id=message.from_user.id,
            action="ui_bot_name",
            details={"name": raw},
        )
    await state.clear()
    await message.answer(
        "✅ Название бота изменено.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🤖 Профиль бота", callback_data="ui_bot_profile")]
        ]),
    )


@router.callback_query(F.data == "ui_bot_short")
async def ui_bot_short(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(UiEdit.bot_short_description)
    await callback.message.edit_text(
        "📝 <b>Короткое описание</b>\n\nВведите текст до 120 символов. Для удаления отправьте <code>-</code>.\n/cancel — отмена"
    )
    await callback.answer()


@router.message(UiEdit.bot_short_description)
async def ui_bot_short_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if _cancel(raw):
        await state.clear(); await message.answer("Отменено."); return
    if raw == "-":
        raw = ""
    if len(raw) > 120:
        await message.answer("Максимум 120 символов."); return
    await message.bot.set_my_short_description(short_description=raw)
    async with SessionFactory() as session:
        await audit_admin_action(
            session,
            admin_telegram_id=message.from_user.id,
            action="ui_bot_short_description",
            details={"value": raw},
        )
    await state.clear()
    await message.answer(
        "✅ Короткое описание обновлено.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🤖 Профиль бота", callback_data="ui_bot_profile")]
        ]),
    )


@router.callback_query(F.data == "ui_bot_avatar")
async def ui_bot_avatar(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(UiEdit.bot_profile_photo)
    await callback.message.edit_text(
        "🖼 <b>Аватар бота</b>\n\n"
        "Отправьте фотографию для статичной аватарки или MP4-видео для анимированной. "
        "Файл будет скачан ботом и заново загружен в Telegram, как требует Bot API.\n\n"
        "/cancel — отмена"
    )
    await callback.answer()


async def _download_telegram_file(message: Message, file_id: str) -> bytes:
    tg_file = await message.bot.get_file(file_id)
    if not tg_file.file_path:
        raise RuntimeError("Telegram не вернул путь к файлу")
    buf = BytesIO()
    await message.bot.download_file(tg_file.file_path, destination=buf)
    return buf.getvalue()


@router.message(UiEdit.bot_profile_photo)
async def ui_bot_avatar_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    if _cancel((message.text or "").strip()):
        await state.clear(); await message.answer("Отменено."); return
    try:
        if message.photo:
            raw = await _download_telegram_file(message, message.photo[-1].file_id)
            await message.bot.set_my_profile_photo(
                photo=InputProfilePhotoStatic(
                    photo=BufferedInputFile(raw, filename="wps-bot-avatar.jpg")
                )
            )
            kind = "static"
        elif message.video and (message.video.mime_type or "").lower() == "video/mp4":
            raw = await _download_telegram_file(message, message.video.file_id)
            await message.bot.set_my_profile_photo(
                photo=InputProfilePhotoAnimated(
                    animation=BufferedInputFile(raw, filename="wps-bot-avatar.mp4")
                )
            )
            kind = "animated"
        else:
            await message.answer("Отправьте фотографию или MP4-видео.")
            return
    except Exception as exc:
        await message.answer(f"❌ Telegram не принял аватарку: <code>{escape(str(exc)[:500])}</code>")
        return
    async with SessionFactory() as session:
        await audit_admin_action(
            session,
            admin_telegram_id=message.from_user.id,
            action="ui_bot_profile_photo",
            details={"type": kind},
        )
    await state.clear()
    await message.answer(
        "✅ Аватар бота обновлён.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🤖 Профиль бота", callback_data="ui_bot_profile")]
        ]),
    )


@router.callback_query(F.data == "ui_bot_avatar_remove_confirm")
async def ui_bot_avatar_remove_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.message.edit_text(
        "⚠️ <b>Удалить текущую аватарку бота?</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🗑 Да, удалить", callback_data="ui_bot_avatar_remove")],
            [InlineKeyboardButton(text="❌ Отмена", callback_data="ui_bot_profile")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data == "ui_bot_avatar_remove")
async def ui_bot_avatar_remove(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.bot.remove_my_profile_photo()
    async with SessionFactory() as session:
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="ui_bot_profile_photo_removed",
            details={},
        )
    await _render_bot_profile(callback)
    await callback.answer("Аватарка удалена")


async def _render_emoji_pack(callback: CallbackQuery) -> None:
    async with SessionFactory() as session:
        pack = await ensure_emoji_pack_defaults(session)
        assets = list(
            (await session.execute(select(UiEmojiAsset).order_by(UiEmojiAsset.sort_order, UiEmojiAsset.id)))
            .scalars()
            .all()
        )
    ready = sum(1 for x in assets if x.custom_emoji_id)
    assigned = 0
    if ready:
        async with SessionFactory() as session:
            buttons = list((await session.execute(select(UiButton))).scalars().all())
            assigned = sum(1 for x in buttons if x.icon_mode == "custom" and x.custom_emoji_id)

    status_label = {
        "NOT_CREATED": "⚪ не создан",
        "INSTALLING": "🟡 создаётся",
        "READY": "✅ готов",
        "PARTIAL": "🟠 частично",
        "ERROR": "❌ ошибка",
    }.get(pack.status, escape(pack.status))
    text = (
        "✨ <b>WPS Custom Emoji Pack</b>\n\n"
        "Встроенный фирменный набор WPS Contour Lightning HD v5: 22 WEBM/VP9-анимации 100×100, включая фирменный щит WPS для главного заголовка. Иконки увеличены до 96% рабочей области, а электрический разряд движется по реальному контуру каждой пиктограммы, а не по окружности. "
        "Бот может сам создать Telegram Custom Emoji Pack, получить custom_emoji_id и применить их к кнопкам.\n\n"
        f"Статус: <b>{status_label}</b>\n"
        f"Иконок с Telegram ID: <b>{ready}/{len(assets)}</b>\n"
        f"Custom-иконок на кнопках: <b>{assigned}</b>\n"
        f"Владелец pack: <code>{pack.owner_telegram_id or '—'}</code>\n"
        f"Набор: <code>{escape(pack.sticker_set_name or 'ещё не создан')}</code>"
    )
    if pack.last_error:
        text += f"\n\nПоследняя ошибка:\n<code>{escape(pack.last_error[:700])}</code>"

    rows = [
        [InlineKeyboardButton(text="⚡ Создать / обновить WPS Brand Pack", callback_data="ui_emoji_pack_install")],
        [InlineKeyboardButton(text="🔄 Синхронизировать Telegram ID", callback_data="ui_emoji_pack_sync")],
        [InlineKeyboardButton(text="🎨 Применить pack к кнопкам", callback_data="ui_emoji_pack_apply")],
        [InlineKeyboardButton(text="📋 Список иконок", callback_data="ui_emoji_pack_assets")],
    ]
    if pack.sticker_set_name:
        rows.append([
            InlineKeyboardButton(
                text="✨ Открыть emoji pack",
                url=f"https://t.me/addemoji/{pack.sticker_set_name}",
            )
        ])
    rows.append([InlineKeyboardButton(text="⬅️ Интерфейс", callback_data="admin_ui")])
    await callback.message.edit_text(text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))


@router.callback_query(F.data == "ui_emoji_pack")
async def ui_emoji_pack(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await _render_emoji_pack(callback)
    await callback.answer()


@router.callback_query(F.data == "ui_emoji_pack_install")
async def ui_emoji_pack_install(callback: CallbackQuery, bot: Bot):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.answer("Обновляю WPS Brand Pack…")
    await callback.message.edit_text(
        "⚡ <b>Обновление WPS Lightning Pack</b>\n\n"
        "Обновляю 22 иконки до Contour Lightning HD v5: фирменный щит WPS заменяет ключ в главном заголовке; молния идёт по контуру щита. Остальные иконки сохраняют HD Contour-стиль: значок занимает до 96% canvas, резкий неоновый контур усилен, лишняя дымка уменьшена, а молния следует реальному силуэту. Telegram обновит custom_emoji_id; после завершения они автоматически применятся к кнопкам."
    )
    try:
        async with SessionFactory() as session:
            pack = await ensure_emoji_pack_defaults(session)
            owner_id = pack.owner_telegram_id or callback.from_user.id
            pack, mapped = await install_builtin_pack(
                bot, session, owner_telegram_id=owner_id
            )
            applied = await apply_pack_to_buttons(session)
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="ui_emoji_pack_install",
                details={"pack": pack.sticker_set_name, "mapped": mapped, "buttons_applied": applied},
            )
    except Exception as exc:
        await callback.message.edit_text(
            "❌ <b>Не удалось создать emoji pack</b>\n\n"
            f"<code>{escape(str(exc)[:1200])}</code>\n\n"
            "Ничего в существующем интерфейсе не изменено.",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="✨ К Emoji Pack", callback_data="ui_emoji_pack")]
            ]),
        )
        return
    await _render_emoji_pack(callback)


@router.callback_query(F.data == "ui_emoji_pack_sync")
async def ui_emoji_pack_sync(callback: CallbackQuery, bot: Bot):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    try:
        async with SessionFactory() as session:
            pack, mapped = await sync_pack_ids(bot, session)
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="ui_emoji_pack_sync",
                details={"pack": pack.sticker_set_name, "mapped": mapped},
            )
        await callback.answer(f"Синхронизировано: {mapped}")
    except Exception as exc:
        await callback.answer(str(exc)[:180], show_alert=True)
        return
    await _render_emoji_pack(callback)


@router.callback_query(F.data == "ui_emoji_pack_apply")
async def ui_emoji_pack_apply(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        changed = await apply_pack_to_buttons(session)
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="ui_emoji_pack_apply",
            details={"buttons_changed": changed},
        )
    if changed == 0:
        await callback.answer("Сначала создайте pack — Telegram ID ещё не получены", show_alert=True)
        return
    await callback.answer(f"Применено к {changed} кнопкам")
    await _render_emoji_pack(callback)


@router.callback_query(F.data == "ui_emoji_pack_assets")
async def ui_emoji_pack_assets(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        rows = list(
            (await session.execute(select(UiEmojiAsset).order_by(UiEmojiAsset.sort_order, UiEmojiAsset.id)))
            .scalars()
            .all()
        )
    lines = ["📋 <b>WPS Emoji Assets</b>", ""]
    for i, row in enumerate(rows, start=1):
        state = "✅" if row.custom_emoji_id else "▫️"
        lines.append(f"{state} {i}. {escape(row.title)} · <code>{escape(row.asset_key)}</code>")
    lines.append("\n✅ = Telegram уже выдал custom_emoji_id")
    await callback.message.edit_text(
        "\n".join(lines),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⬅️ Emoji Pack", callback_data="ui_emoji_pack")]
        ]),
    )
    await callback.answer()
