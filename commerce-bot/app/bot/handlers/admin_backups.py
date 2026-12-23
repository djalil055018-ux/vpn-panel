from __future__ import annotations

from datetime import UTC
from html import escape
from zoneinfo import ZoneInfo

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, FSInputFile, InlineKeyboardButton, InlineKeyboardMarkup, Message

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.services.audit import audit_admin_action
from app.services.backups import (
    backup_disk_info,
    create_backup,
    ensure_backup_settings,
    latest_backup,
    list_backups,
    restore_backup,
)
from app.services.system_control import ensure_system_settings

router = Router()
settings = get_settings()


class BackupEdit(StatesGroup):
    interval = State()
    retention = State()
    restore_confirm = State()


def _is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


def _fmt_size(value: int) -> str:
    units = ["Б", "КБ", "МБ", "ГБ", "ТБ"]
    size = float(max(0, value))
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.0f} {unit}" if unit == "Б" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} ТБ"


def _fmt_dt(dt) -> str:
    if not dt:
        return "—"
    try:
        zone = ZoneInfo(settings.admin_timezone)
    except Exception:
        zone = UTC
    return dt.astimezone(zone).strftime("%d.%m.%Y %H:%M")


async def _render(callback: CallbackQuery) -> None:
    async with SessionFactory() as session:
        cfg = await ensure_backup_settings(session)
    latest = latest_backup()
    disk = backup_disk_info()
    text = (
        "💾 <b>Резервные копии</b> · v1.1.0\n\n"
        f"🤖 Автобэкап: {'✅ включён' if cfg.auto_backup_enabled else '⛔ выключен'}\n"
        f"⏱ Интервал: <b>{cfg.interval_hours} ч.</b>\n"
        f"🗂 Хранить последних: <b>{cfg.retention_count}</b>\n"
        f"📌 Последний статус: <b>{escape(cfg.last_status or 'NEVER')}</b>\n"
        f"🕓 Последний backup: <b>{_fmt_dt(cfg.last_backup_at)}</b>\n\n"
        f"📦 Последний файл: <code>{escape(latest.name) if latest else '—'}</code>\n"
        f"📏 Размер: <b>{_fmt_size(latest.size) if latest else '—'}</b>\n"
        f"💽 Свободно на диске: <b>{_fmt_size(disk.free)}</b>\n"
    )
    if cfg.last_error:
        text += f"\n⚠️ Последняя ошибка:\n<code>{escape(cfg.last_error[:1200])}</code>\n"
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="💾 Создать backup сейчас", callback_data="admin_backup_create")],
        [InlineKeyboardButton(text="⬇️ Скачать последний", callback_data="admin_backup_download")],
        [InlineKeyboardButton(text="📚 Архив backup-файлов", callback_data="admin_backup_list")],
        [
            InlineKeyboardButton(text="🤖 Автобэкап", callback_data="admin_backup_toggle"),
            InlineKeyboardButton(text="⏱ Интервал", callback_data="admin_backup_interval"),
        ],
        [InlineKeyboardButton(text="🗂 Срок хранения", callback_data="admin_backup_retention")],
        [InlineKeyboardButton(text="⚠️ Восстановить последний", callback_data="admin_backup_restore_prepare")],
        [InlineKeyboardButton(text="⬅️ Система", callback_data="admin_system")],
    ])
    await callback.message.edit_text(text, reply_markup=kb)


@router.callback_query(F.data == "admin_backups")
async def admin_backups(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    await _render(callback)
    await callback.answer()


@router.callback_query(F.data == "admin_backup_create")
async def backup_create(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.answer("Создаю backup…")
    try:
        info = await create_backup()
        async with SessionFactory() as session:
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="backup_created",
                details={"file": info.name, "size": info.size, "sha256": info.sha256},
            )
        await callback.message.edit_text(
            "✅ <b>Резервная копия создана</b>\n\n"
            f"Файл: <code>{escape(info.name)}</code>\n"
            f"Размер: <b>{_fmt_size(info.size)}</b>\n"
            f"SHA-256: <code>{info.sha256}</code>",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="⬇️ Скачать", callback_data="admin_backup_download")],
                [InlineKeyboardButton(text="⬅️ Резервные копии", callback_data="admin_backups")],
            ]),
        )
    except Exception as exc:
        await callback.message.edit_text(
            "❌ <b>Не удалось создать backup</b>\n\n"
            f"<code>{escape(str(exc)[:1800])}</code>",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="⬅️ Резервные копии", callback_data="admin_backups")]
            ]),
        )


@router.callback_query(F.data == "admin_backup_download")
async def backup_download(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    info = latest_backup()
    if not info:
        await callback.answer("Backup-файлов пока нет", show_alert=True)
        return
    await callback.answer("Отправляю файл…")
    try:
        await callback.message.answer_document(
            FSInputFile(info.path, filename=info.name),
            caption=(
                "💾 <b>WPS VPN database backup</b>\n"
                f"Файл: <code>{escape(info.name)}</code>\n"
                f"Размер: <b>{_fmt_size(info.size)}</b>"
            ),
        )
    except Exception as exc:
        await callback.message.answer(
            "❌ Telegram не смог принять файл. Он остаётся сохранён на VPS.\n\n"
            f"<code>{escape(str(exc)[:1000])}</code>"
        )


@router.callback_query(F.data == "admin_backup_list")
async def backup_list(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    rows = list_backups(limit=15)
    text = "📚 <b>Последние резервные копии</b>\n\n"
    if not rows:
        text += "Backup-файлов пока нет."
    else:
        for index, item in enumerate(rows, 1):
            text += (
                f"{index}. <code>{escape(item.name)}</code>\n"
                f"   {_fmt_size(item.size)} · {_fmt_dt(item.created_at)}\n"
            )
    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⬇️ Скачать последний", callback_data="admin_backup_download")],
            [InlineKeyboardButton(text="⬅️ Резервные копии", callback_data="admin_backups")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_backup_toggle")
async def backup_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await ensure_backup_settings(session)
        cfg.auto_backup_enabled = not cfg.auto_backup_enabled
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="backup_auto_toggle",
            details={"enabled": cfg.auto_backup_enabled},
            commit=False,
        )
        await session.commit()
    await _render(callback)
    await callback.answer("Сохранено")


@router.callback_query(F.data == "admin_backup_interval")
async def backup_interval(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(BackupEdit.interval)
    await callback.message.edit_text(
        "⏱ <b>Интервал автоматического backup</b>\n\n"
        "Введите количество часов от 1 до 168.\n"
        "Рекомендую: <code>24</code>.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(BackupEdit.interval)
async def backup_interval_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear(); await message.answer("Отменено."); return
    try:
        hours = int(raw)
        if not 1 <= hours <= 168:
            raise ValueError
    except ValueError:
        await message.answer("Введите целое число от 1 до 168.")
        return
    async with SessionFactory() as session:
        cfg = await ensure_backup_settings(session)
        cfg.interval_hours = hours
        await session.commit()
    await state.clear()
    await message.answer(
        f"✅ Интервал установлен: {hours} ч.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="💾 Резервные копии", callback_data="admin_backups")]
        ]),
    )


@router.callback_query(F.data == "admin_backup_retention")
async def backup_retention(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.set_state(BackupEdit.retention)
    await callback.message.edit_text(
        "🗂 <b>Сколько backup хранить</b>\n\n"
        "Введите число от 1 до 60. Старые файлы будут удаляться после создания нового backup.\n"
        "Рекомендую: <code>7</code>.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(BackupEdit.retention)
async def backup_retention_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear(); await message.answer("Отменено."); return
    try:
        count = int(raw)
        if not 1 <= count <= 60:
            raise ValueError
    except ValueError:
        await message.answer("Введите целое число от 1 до 60.")
        return
    async with SessionFactory() as session:
        cfg = await ensure_backup_settings(session)
        cfg.retention_count = count
        await session.commit()
    await state.clear()
    await message.answer(
        f"✅ Теперь хранится последних backup: {count}.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="💾 Резервные копии", callback_data="admin_backups")]
        ]),
    )


@router.callback_query(F.data == "admin_backup_restore_prepare")
async def backup_restore_prepare(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    info = latest_backup()
    if not info:
        await callback.answer("Backup-файлов пока нет", show_alert=True)
        return
    await state.set_state(BackupEdit.restore_confirm)
    await state.update_data(restore_name=info.name)
    await callback.message.edit_text(
        "⚠️ <b>ВОССТАНОВЛЕНИЕ БАЗЫ ДАННЫХ</b>\n\n"
        f"Будет восстановлен:\n<code>{escape(info.name)}</code>\n\n"
        "Перед восстановлением бот автоматически создаст дополнительный <code>pre_restore</code> backup. "
        "Во время операции продажи временно переводятся в режим техработ.\n\n"
        "Чтобы продолжить, отправьте одним сообщением:\n"
        "<code>ВОССТАНОВИТЬ</code>\n\n"
        "/cancel — отмена"
    )
    await callback.answer()


@router.message(BackupEdit.restore_confirm)
async def backup_restore_confirm(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear(); await message.answer("Восстановление отменено."); return
    if raw != "ВОССТАНОВИТЬ":
        await message.answer("Для подтверждения отправьте точно: <code>ВОССТАНОВИТЬ</code>")
        return
    data = await state.get_data()
    name = str(data.get("restore_name") or "")
    await state.clear()
    await message.answer("⏳ Восстанавливаю базу. Не перезапускайте контейнер…")

    prev_maintenance = False
    prev_sales = True
    try:
        async with SessionFactory() as session:
            sys_cfg = await ensure_system_settings(session)
            prev_maintenance = bool(sys_cfg.maintenance_enabled)
            prev_sales = bool(sys_cfg.sales_enabled)
            sys_cfg.maintenance_enabled = True
            sys_cfg.sales_enabled = False
            await session.commit()

        restored, safety = await restore_backup(name)

        async with SessionFactory() as session:
            sys_cfg = await ensure_system_settings(session)
            sys_cfg.maintenance_enabled = prev_maintenance
            sys_cfg.sales_enabled = prev_sales
            await audit_admin_action(
                session,
                admin_telegram_id=message.from_user.id,
                action="backup_restored",
                details={"restored": restored.name, "safety_backup": safety.name},
                commit=False,
            )
            await session.commit()

        await message.answer(
            "✅ <b>База восстановлена</b>\n\n"
            f"Восстановлен: <code>{escape(restored.name)}</code>\n"
            f"Страховочный backup: <code>{escape(safety.name)}</code>\n\n"
            "Рекомендую после восстановления выполнить <code>/start</code> и проверить подписку/заказы.",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="💾 Резервные копии", callback_data="admin_backups")],
                [InlineKeyboardButton(text="🩺 Проверить сервисы", callback_data="admin_system_health")],
            ]),
        )
    except Exception as exc:
        try:
            async with SessionFactory() as session:
                sys_cfg = await ensure_system_settings(session)
                sys_cfg.maintenance_enabled = prev_maintenance
                sys_cfg.sales_enabled = prev_sales
                await session.commit()
        except Exception:
            pass
        await message.answer(
            "❌ <b>Восстановление не завершено</b>\n\n"
            f"<code>{escape(str(exc)[:1800])}</code>\n\n"
            "Страховочный pre_restore backup, если успел создаться, остаётся на VPS.",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[
                [InlineKeyboardButton(text="💾 Резервные копии", callback_data="admin_backups")]
            ]),
        )
