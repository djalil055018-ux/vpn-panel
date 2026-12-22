from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

from io import BytesIO
from html import escape
import json

from aiogram import Bot, F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, Message
from sqlalchemy import select

from app.bot.keyboards.main import migration_confirm_menu, migration_menu, migration_run_menu
from app.core.config import get_settings
from app.db.session import SessionFactory
from app.migration.readers import read_customer_file
from app.migration.service import analyze_run, apply_run, stage_import
from app.models.migration import MigrationRun
from app.services.remnawave import RemnawaveClient

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)

MAX_IMPORT_BYTES = 19 * 1024 * 1024


class MigrationStates(StatesGroup):
    waiting_file = State()


def _is_admin(telegram_id: int) -> bool:
    return telegram_id in settings.admin_ids


def _run_text(run: MigrationRun) -> str:
    text = (
        f"🔄 <b>Миграция #{run.id}</b>\n\n"
        f"Источник: <code>{escape(run.source_name)}</code>\n"
        f"Статус: <b>{run.status}</b>\n\n"
        f"Всего клиентов: <b>{run.total_records}</b>\n"
        f"✅ Сопоставлено с Remnawave: <b>{run.matched_records}</b>\n"
        f"📥 Без совпадения в Remnawave: <b>{run.unmatched_records}</b>\n"
        f"⚠️ Конфликты: <b>{run.conflict_records}</b>\n"
        f"❌ Некорректные: <b>{run.invalid_records}</b>\n"
        f"💾 Уже импортировано: <b>{run.imported_records}</b>"
    )
    if run.source_type == "remnashop_sql" and run.notes:
        try:
            summary = json.loads(run.notes)
        except (TypeError, json.JSONDecodeError):
            summary = {}
        kinds = summary.get("identifier_kinds") or {}
        statuses = summary.get("subscription_statuses") or {}
        text += (
            "\n\n<b>RemnaShop:</b>"
            f"\n📱 Подтверждённые Telegram ID: <b>{kinds.get('confirmed_telegram', 0)}</b>"
            f"\n🟢 Вероятные Telegram ID: <b>{kinds.get('probable_telegram', 0)}</b>"
            f"\n📞 Похожие на номера телефона: <b>{kinds.get('phone_like', 0)}</b>"
            f"\n📦 Подписок в дампе: <b>{summary.get('subscriptions', 0)}</b>"
            f"\n✅ ACTIVE: <b>{statuses.get('ACTIVE', 0)}</b>"
            f"\n💳 Транзакций: <b>{summary.get('transactions', 0)}</b>"
            f"\n🤝 Рефералов: <b>{summary.get('referrals', 0)}</b>"
            f"\n🎟 Активаций промокодов: <b>{summary.get('promocode_activations', 0)}</b>"
        )
        if summary.get("shared_claim_groups"):
            text += (
                f"\n🔗 Авто-объединено legacy-записей: "
                f"<b>{summary.get('shared_claim_records', 0)}</b> "
                f"({summary.get('shared_claim_groups', 0)} пары)"
            )
    return text


@router.callback_query(F.data == "admin_migration")
async def admin_migration(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    await state.clear()
    await callback.message.edit_text(
        "🔄 <b>Миграция клиентов</b>\n\n"
        "Импорт выполняется в два этапа:\n"
        "1. Загрузка и безопасная проверка данных.\n"
        "2. Применение после просмотра результата.\n\n"
        "Поддерживаются RemnaShop SQL/SQL.GZ, CSV и JSON. Повторный запуск не создаёт дубли Remnawave-связей.",
        reply_markup=migration_menu(),
    )
    await callback.answer()


@router.callback_query(F.data == "migration_upload")
async def migration_upload(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    await state.set_state(MigrationStates.waiting_file)
    await callback.message.edit_text(
        "📥 <b>Загрузка базы</b>\n\n"
        "Отправьте документ <code>.sql</code>, <code>.sql.gz</code>, <code>.csv</code> или <code>.json</code>.\n\n"
        "Для вашего старого RemnaShop используйте PostgreSQL-дамп <code>db_backup_....sql</code> — "
        "бот сам извлечёт клиентов, подписки, транзакции, рефералов и промокоды.\n\n"
        "Сначала будет выполнен только dry-run — реальные клиентские данные нового бота не изменятся.",
        reply_markup=migration_menu(),
    )
    await callback.answer()


@router.message(MigrationStates.waiting_file, F.document)
async def migration_file(message: Message, state: FSMContext, bot: Bot):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    document = message.document
    if document.file_size and document.file_size > MAX_IMPORT_BYTES:
        await message.answer("❌ Файл больше 19 МБ. Для этой сборки используйте дамп меньшего размера или импорт с сервера.")
        return

    filename = document.file_name or "migration.csv"
    if not filename.lower().endswith((".sql", ".sql.gz", ".csv", ".json")):
        await message.answer("❌ Нужен файл SQL, SQL.GZ, CSV или JSON.")
        return

    buffer = BytesIO()
    await bot.download(document, destination=buffer)
    data = buffer.getvalue()

    try:
        source_type, customers, summary = read_customer_file(filename, data)
    except (UnicodeDecodeError, ValueError) as exc:
        await message.answer(f"❌ Не удалось прочитать файл:\n<code>{escape(str(exc)[:800])}</code>")
        return

    if not customers:
        await message.answer("❌ В файле нет клиентов.")
        return

    async with SessionFactory() as session:
        run = await stage_import(
            session,
            source_name=filename,
            source_type=source_type,
            created_by_telegram_id=message.from_user.id,
            customers=customers,
            summary=summary,
        )
        run = await analyze_run(session, run.id, remnawave)

    await state.clear()
    await message.answer(
        _run_text(run)
        + "\n\n<b>Это проверка.</b> До нажатия «Применить миграцию» пользователи нового бота не меняются.",
        reply_markup=migration_run_menu(run.id, allow_apply=True),
    )


@router.message(MigrationStates.waiting_file)
async def migration_file_required(message: Message):
    if message.from_user and _is_admin(message.from_user.id):
        await message.answer("Отправьте файл как документ в формате SQL, SQL.GZ, CSV или JSON.")


@router.callback_query(F.data == "migration_runs")
async def migration_runs(callback: CallbackQuery):
    if not callback.message or not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    async with SessionFactory() as session:
        runs = (
            await session.execute(select(MigrationRun).order_by(MigrationRun.id.desc()).limit(10))
        ).scalars().all()
    if not runs:
        text = "📊 Миграций пока нет."
    else:
        lines = ["📊 <b>Последние миграции</b>"]
        for run in runs:
            lines.append(
                f"#{run.id} · {run.status} · строк {run.total_records} · импортировано {run.imported_records}"
            )
        text = "\n".join(lines)
    await callback.message.edit_text(text, reply_markup=migration_menu())
    await callback.answer()


@router.callback_query(F.data.startswith("migration_apply:"))
async def migration_apply(callback: CallbackQuery):
    if not callback.message or not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    try:
        run_id = int(callback.data.split(":", 1)[1])
    except (ValueError, IndexError):
        await callback.answer("Некорректный ID миграции.", show_alert=True)
        return

    async with SessionFactory() as session:
        run = await session.get(MigrationRun, run_id)
    if run is None or run.status != "ANALYZED":
        await callback.answer("Эта миграция не готова к применению.", show_alert=True)
        return

    await callback.message.edit_text(
        _run_text(run)
        + "\n\n⚠️ <b>Подтвердите применение.</b> Будут созданы/обновлены локальные клиенты и связи с уже существующими пользователями Remnawave. Сами VPN-параметры в Remnawave эта операция не изменяет.",
        reply_markup=migration_confirm_menu(run_id),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("migration_confirm:"))
async def migration_confirm(callback: CallbackQuery):
    if not callback.message or not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    try:
        run_id = int(callback.data.split(":", 1)[1])
    except (ValueError, IndexError):
        await callback.answer("Некорректный ID миграции.", show_alert=True)
        return

    async with SessionFactory() as session:
        try:
            run = await apply_run(session, run_id, source=f"migration:{run_id}")
        except ValueError as exc:
            await callback.answer(str(exc), show_alert=True)
            return

    await callback.message.edit_text(
        _run_text(run)
        + "\n\n✅ Миграция применена. Повторное применение этой же миграции не создаст дубли связей.",
        reply_markup=migration_run_menu(run.id, allow_apply=False),
    )
    await callback.answer()
