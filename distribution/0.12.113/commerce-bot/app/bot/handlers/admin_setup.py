from __future__ import annotations

from html import escape

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.setup import SetupPlatform
from app.services.audit import audit_admin_action
from app.services.setup_center import ensure_setup_defaults

router = Router()
settings = get_settings()


class SetupAdminEdit(StatesGroup):
    app_name = State()
    download_url = State()
    instruction = State()


def _is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


async def _root(callback: CallbackQuery) -> None:
    async with SessionFactory() as session:
        rows = await ensure_setup_defaults(session)
    kb_rows = []
    for p in rows:
        kb_rows.append([InlineKeyboardButton(
            text=f"{'✅' if p.enabled else '⛔'} {p.title} · {p.app_name}", callback_data=f"admin_setup_platform:{p.id}"
        )])
    kb_rows.append([InlineKeyboardButton(text="🎨 Редактор кнопок подключения", callback_data="ui_section:setup")])
    kb_rows.append([InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")])
    await callback.message.edit_text(
        "🔗 <b>Мастер подключения</b> · v1.1.0\n\n"
        "Настройте рекомендуемое приложение, ссылку загрузки и инструкцию отдельно для каждой платформы.\n\n"
        "Subscription URL клиента всегда берётся из его текущей Remnawave-подписки и здесь не хранится.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=kb_rows),
    )


@router.callback_query(F.data == "admin_setup")
async def admin_setup(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id): return
    await state.clear(); await _root(callback); await callback.answer()


async def _platform_card(callback: CallbackQuery, platform_id: int) -> None:
    async with SessionFactory() as session:
        p = await session.get(SetupPlatform, platform_id)
    if not p:
        await callback.answer("Не найдено", show_alert=True); return
    text = (
        f"🔗 <b>{escape(p.title)}</b>\n\n"
        f"Статус: {'✅ включено' if p.enabled else '⛔ выключено'}\n"
        f"Приложение: <b>{escape(p.app_name)}</b>\n"
        f"Ссылка: <code>{escape(p.download_url)}</code>\n\n"
        f"<b>Инструкция:</b>\n<blockquote>{escape(p.instruction_text)}</blockquote>"
    )
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="✏️ Приложение", callback_data=f"admin_setup_edit:{p.id}:app")],
        [InlineKeyboardButton(text="🔗 Ссылка загрузки", callback_data=f"admin_setup_edit:{p.id}:url")],
        [InlineKeyboardButton(text="📝 Инструкция", callback_data=f"admin_setup_edit:{p.id}:instruction")],
        [InlineKeyboardButton(text="✅/⛔ Вкл./выкл.", callback_data=f"admin_setup_toggle:{p.id}")],
        [InlineKeyboardButton(text="⬅️ Платформы", callback_data="admin_setup")],
    ])
    await callback.message.edit_text(text, reply_markup=kb)


@router.callback_query(F.data.startswith("admin_setup_platform:"))
async def admin_setup_platform(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    await _platform_card(callback, int(callback.data.split(":", 1)[1])); await callback.answer()


@router.callback_query(F.data.startswith("admin_setup_toggle:"))
async def admin_setup_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    pid = int(callback.data.split(":", 1)[1])
    async with SessionFactory() as session:
        p = await session.get(SetupPlatform, pid)
        if not p: return
        p.enabled = not p.enabled
        await audit_admin_action(session, admin_telegram_id=callback.from_user.id, action="setup_platform_toggle", details={"platform": p.platform_key, "enabled": p.enabled})
    await _platform_card(callback, pid); await callback.answer("Сохранено")


@router.callback_query(F.data.startswith("admin_setup_edit:"))
async def admin_setup_edit(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data: return
    _, raw_id, field = callback.data.split(":", 2); pid = int(raw_id)
    await state.update_data(platform_id=pid)
    if field == "app":
        await state.set_state(SetupAdminEdit.app_name); prompt = "Введите название рекомендуемого приложения."
    elif field == "url":
        await state.set_state(SetupAdminEdit.download_url); prompt = "Введите полный HTTPS URL страницы загрузки приложения."
    else:
        await state.set_state(SetupAdminEdit.instruction); prompt = "Введите новую пошаговую инструкцию. Можно использовать несколько строк."
    await callback.message.edit_text(prompt + "\n\n/cancel — отмена"); await callback.answer()


async def _save(message: Message, state: FSMContext, field: str) -> None:
    if not message.from_user or not _is_admin(message.from_user.id): return
    raw = (message.text or "").strip()
    if raw.lower() == "/cancel": await state.clear(); await message.answer("Отменено."); return
    data = await state.get_data(); pid = int(data["platform_id"])
    if field == "app_name" and not 1 <= len(raw) <= 96:
        await message.answer("Название должно быть от 1 до 96 символов."); return
    if field == "download_url" and not raw.startswith("https://"):
        await message.answer("Используйте HTTPS-ссылку."); return
    if field == "instruction_text" and not 10 <= len(raw) <= 3000:
        await message.answer("Инструкция должна быть от 10 до 3000 символов."); return
    async with SessionFactory() as session:
        p = await session.get(SetupPlatform, pid)
        if not p: return
        setattr(p, field, raw)
        await audit_admin_action(session, admin_telegram_id=message.from_user.id, action="setup_platform_edit", details={"platform": p.platform_key, "field": field})
    await state.clear()
    await message.answer("✅ Сохранено.", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🔗 К платформе", callback_data=f"admin_setup_platform:{pid}")]]))


@router.message(SetupAdminEdit.app_name)
async def app_name(message: Message, state: FSMContext): await _save(message, state, "app_name")

@router.message(SetupAdminEdit.download_url)
async def download_url(message: Message, state: FSMContext): await _save(message, state, "download_url")

@router.message(SetupAdminEdit.instruction)
async def instruction(message: Message, state: FSMContext): await _save(message, state, "instruction_text")
