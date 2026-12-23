from __future__ import annotations

from app.services.vpn_provider import create_vpn_client

from datetime import UTC, datetime
from html import escape
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.audit import AdminAuditLog
from app.models.engagement import PromoCode
from app.models.sales import (
    AutoPromoRule,
    CampaignQueueSettings,
    CampaignSchedule,
    MarketingPreference,
    SalesCampaign,
    SalesSettings,
)
from app.services.audit import audit_admin_action
from app.services.remnawave import RemnawaveClient
from app.services.sales import (
    SEGMENT_LABELS,
    cancel_campaign,
    ensure_campaign_queue_settings,
    ensure_sales_settings,
    is_quiet_hours,
    load_database_segment_stats,
    load_funnel_stats,
    load_subscription_segment_stats,
    prepare_campaign_dry_run,
    queue_campaign,
    validate_template,
)


router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


class SalesCampaignCompose(StatesGroup):
    message_template = State()


class SalesCampaignSchedule(StatesGroup):
    when = State()


class SalesSettingsEdit(StatesGroup):
    value = State()


def _is_admin(telegram_id: int) -> bool:
    return telegram_id in settings.admin_ids


def _back(callback_data: str = "admin_sales") -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[[InlineKeyboardButton(text="⬅️ Назад", callback_data=callback_data)]]
    )


def _segment_rows(prefix: str) -> list[list[InlineKeyboardButton]]:
    return [
        [InlineKeyboardButton(text=label, callback_data=f"{prefix}:{key}")]
        for key, label in SEGMENT_LABELS.items()
    ]


def _local_zone():
    try:
        return ZoneInfo(settings.admin_timezone)
    except ZoneInfoNotFoundError:
        return UTC


def _campaign_summary(
    campaign: SalesCampaign,
    promo: PromoCode | None,
    schedule: CampaignSchedule | None = None,
) -> str:
    segment = SEGMENT_LABELS.get(campaign.segment, campaign.segment)
    promo_line = "—"
    if promo is not None:
        suffix = " · автоматически" if campaign.auto_promo_applied else ""
        promo_line = f"<code>{escape(promo.code)}</code>{suffix}"
    schedule_line = ""
    if schedule is not None:
        run_at = schedule.scheduled_for
        if run_at.tzinfo is None:
            run_at = run_at.replace(tzinfo=UTC)
        schedule_line = (
            f"Запуск: <b>{run_at.astimezone(_local_zone()).strftime('%d.%m.%Y %H:%M')}</b> "
            f"({escape(settings.admin_timezone)})\n"
        )
    return (
        f"📣 <b>Кампания #{campaign.id}</b>\n\n"
        f"Статус: <b>{escape(campaign.status)}</b>\n"
        f"Сегмент: <b>{escape(segment)}</b>\n"
        f"Промокод: <b>{promo_line}</b>\n"
        f"{schedule_line}"
        f"Аудитория: <b>{campaign.audience_count}</b>\n"
        f"В snapshot: <b>{campaign.total_count}</b>\n"
        f"Успешно: <b>{campaign.success_count}</b>\n"
        f"Ошибок: <b>{campaign.failed_count}</b>\n"
        f"Пропущено/ограничено: <b>{campaign.skipped_count}</b>\n\n"
        f"<b>Шаблон</b>\n<pre>{escape(campaign.message_template[:2500])}</pre>"
    )


def _campaign_keyboard(campaign: SalesCampaign) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    if campaign.status in {"DRAFT", "DRY_RUN_READY"}:
        rows.append(
            [InlineKeyboardButton(text="🧪 Выполнить dry-run", callback_data=f"admin_sales_campaign_dry:{campaign.id}")]
        )
    if campaign.status == "DRY_RUN_READY" and campaign.total_count > 0:
        rows.append(
            [InlineKeyboardButton(text="🔐 Перейти к подтверждению", callback_data=f"admin_sales_campaign_confirm:{campaign.id}")]
        )
    if campaign.status in {"SCHEDULED", "QUEUED", "PROCESSING"}:
        rows.append(
            [InlineKeyboardButton(text="⛔ Остановить", callback_data=f"admin_sales_campaign_cancel:{campaign.id}")]
        )
    rows.append([InlineKeyboardButton(text="📚 Все кампании", callback_data="admin_sales_campaigns")])
    rows.append([InlineKeyboardButton(text="⬅️ Sales Center", callback_data="admin_sales")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def _show_campaign(callback: CallbackQuery, campaign_id: int) -> None:
    if not callback.message:
        return
    async with SessionFactory() as session:
        campaign = await session.get(SalesCampaign, campaign_id)
        if campaign is None:
            await callback.answer("Кампания не найдена.", show_alert=True)
            return
        promo = await session.get(PromoCode, campaign.promo_code_id) if campaign.promo_code_id else None
        schedule = await session.scalar(
            select(CampaignSchedule).where(CampaignSchedule.campaign_id == campaign.id)
        )
        text = _campaign_summary(campaign, promo, schedule)
        keyboard = _campaign_keyboard(campaign)
    await callback.message.edit_text(text, reply_markup=keyboard)
    await callback.answer()


@router.callback_query(F.data == "admin_sales")
async def admin_sales(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        cfg = await ensure_sales_settings(session)
        queue_cfg = await ensure_campaign_queue_settings(session)
        total = int(await session.scalar(select(func.count()).select_from(SalesCampaign)) or 0)
        completed = int(
            await session.scalar(
                select(func.count()).select_from(SalesCampaign).where(
                    SalesCampaign.status.in_({"COMPLETED", "PARTIAL"})
                )
            )
            or 0
        )
        sent = int(await session.scalar(select(func.sum(SalesCampaign.success_count))) or 0)
        queued = int(
            await session.scalar(
                select(func.count()).select_from(SalesCampaign).where(
                    SalesCampaign.status.in_({"SCHEDULED", "QUEUED", "PROCESSING"})
                )
            )
            or 0
        )
        opted_out = int(
            await session.scalar(
                select(func.count()).select_from(MarketingPreference).where(
                    MarketingPreference.marketing_enabled.is_(False)
                )
            )
            or 0
        )
    text = (
        "💠 <b>WPS Sales & Retention Center · v1.1.2.1</b>\n\n"
        f"Статус: {'✅ включён' if cfg.enabled else '⛔ выключен'}\n"
        f"Кампаний: <b>{total}</b> · завершено: <b>{completed}</b>\n"
        f"В очереди/работе: <b>{queued}</b>\n"
        f"Доставлено сообщений: <b>{sent}</b>\n\n"
        f"Отказались от акций: <b>{opted_out}</b>\n"
        f"Тихие часы: <b>{'сейчас действуют' if is_quiet_hours(queue_cfg) else 'сейчас не действуют'}</b>\n\n"
        "Кампании выполняются фоновой очередью с восстановлением после перезапуска. "
        "Dry-run, дневные лимиты, согласие клиентов и аудит обязательны."
    )
    rows = [
        [InlineKeyboardButton(text="👥 Сегменты клиентов", callback_data="admin_sales_segments")],
        [InlineKeyboardButton(text="📈 Воронка и конверсия", callback_data="admin_sales_funnel:30")],
        [InlineKeyboardButton(text="➕ Новая кампания", callback_data="admin_sales_campaign_segments")],
        [InlineKeyboardButton(text="📚 Кампании", callback_data="admin_sales_campaigns")],
        [InlineKeyboardButton(text="🎟 Автопромо", callback_data="admin_sales_autopromo")],
        [InlineKeyboardButton(text="🛡 Безопасные лимиты", callback_data="admin_sales_settings")],
        [InlineKeyboardButton(text="📜 Аудит Sales Center", callback_data="admin_sales_audit")],
        [InlineKeyboardButton(text="🎟 Управление промокодами", callback_data="admin_promos")],
        [InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")],
    ]
    await callback.message.edit_text(text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data == "admin_sales_segments")
async def admin_sales_segments(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await ensure_sales_settings(session)
        stats = await load_database_segment_stats(session, cfg)
    text = (
        "👥 <b>Сегменты клиентов</b>\n\n"
        f"Все доступные: <b>{stats.all_users}</b>\n"
        f"С VPN-связью: <b>{stats.linked}</b>\n"
        f"Без VPN-связи: <b>{stats.unlinked}</b>\n"
        f"Ни разу не покупали: <b>{stats.never_paid}</b>\n"
        f"Не покупали более {cfg.inactive_days} дней: <b>{stats.inactive}</b>\n\n"
        f"Истекающие и истёкшие определяются живой проверкой Remnawave. Горизонт: <b>{cfg.expiring_hours} ч.</b>"
    )
    rows = [
        [InlineKeyboardButton(text="🌐 Проверить Remnawave-сегменты", callback_data="admin_sales_segments_live")],
        [InlineKeyboardButton(text="➕ Кампания по сегменту", callback_data="admin_sales_campaign_segments")],
        [InlineKeyboardButton(text="⬅️ Sales Center", callback_data="admin_sales")],
    ]
    await callback.message.edit_text(text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data == "admin_sales_segments_live")
async def admin_sales_segments_live(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await callback.answer("Проверяю Remnawave…")
    async with SessionFactory() as session:
        cfg = await ensure_sales_settings(session)
        stats = await load_subscription_segment_stats(session, remnawave, cfg)
    await callback.message.edit_text(
        "🌐 <b>Сегменты Remnawave</b>\n\n"
        f"Истекают в ближайшие {cfg.expiring_hours} ч.: <b>{stats.expiring}</b>\n"
        f"Истекли: <b>{stats.expired}</b>\n"
        f"Без даты/не найдены: <b>{stats.unknown}</b>\n"
        f"Ошибок API: <b>{stats.errors}</b>\n\n"
        "Ошибки API не превращаются в получателей кампании.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🔄 Проверить снова", callback_data="admin_sales_segments_live")],
            [InlineKeyboardButton(text="⬅️ Сегменты", callback_data="admin_sales_segments")],
        ]),
    )


@router.callback_query(F.data.startswith("admin_sales_funnel:"))
async def admin_sales_funnel(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    raw = callback.data.rsplit(":", 1)[1]
    days = None if raw == "all" else int(raw)
    async with SessionFactory() as session:
        stats = await load_funnel_stats(session, days)
    period = "за всё время" if days is None else f"за {days} дней"
    text = (
        f"📈 <b>Воронка заказов · {period}</b>\n\n"
        f"1. Новые пользователи: <b>{stats.registered_users}</b>\n"
        f"2. Новые пользователи с заказом: <b>{stats.new_user_order_users}</b> ({stats.registration_to_order:.1f}%)\n"
        f"3. Оплаченные заказы: <b>{stats.paid_orders}</b> ({stats.order_to_paid:.1f}% от заказов)\n"
        f"4. Применены в Remnawave: <b>{stats.applied_orders}</b> ({stats.paid_to_applied:.1f}% от оплат)\n\n"
        f"Всего создано заказов: <b>{stats.created_orders}</b>\n"
        f"Всего клиентов с заказом: <b>{stats.unique_order_users}</b>\n"
        f"Уникальных покупателей: <b>{stats.paid_buyers}</b>\n"
        f"Повторных покупателей: <b>{stats.repeat_buyers}</b>\n"
        f"Без оплаты/не завершены: <b>{stats.abandoned_orders}</b>\n"
        f"Выручка: <b>{stats.rub_revenue} ₽</b> · <b>{stats.stars_revenue} ⭐</b>"
    )
    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [
                InlineKeyboardButton(text="7 дней", callback_data="admin_sales_funnel:7"),
                InlineKeyboardButton(text="30 дней", callback_data="admin_sales_funnel:30"),
                InlineKeyboardButton(text="90 дней", callback_data="admin_sales_funnel:90"),
            ],
            [InlineKeyboardButton(text="Всё время", callback_data="admin_sales_funnel:all")],
            [InlineKeyboardButton(text="⬅️ Sales Center", callback_data="admin_sales")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data == "admin_sales_campaign_segments")
async def admin_sales_campaign_segments(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    rows = _segment_rows("admin_sales_campaign_new")
    rows.append([InlineKeyboardButton(text="⬅️ Sales Center", callback_data="admin_sales")])
    await callback.message.edit_text(
        "➕ <b>Новая персонализированная кампания</b>\n\nВыберите сегмент получателей.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_sales_campaign_new:"))
async def admin_sales_campaign_new(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    segment = callback.data.rsplit(":", 1)[1]
    if segment not in SEGMENT_LABELS:
        return
    await state.set_state(SalesCampaignCompose.message_template)
    await state.update_data(segment=segment)
    await callback.message.edit_text(
        "✍️ <b>Шаблон кампании</b>\n\n"
        f"Сегмент: <b>{escape(SEGMENT_LABELS[segment])}</b>\n\n"
        "Отправьте текст до 3500 символов. Доступны переменные:\n"
        "<code>{first_name}</code>, <code>{last_name}</code>, <code>{username}</code>, "
        "<code>{telegram_id}</code>, <code>{promo}</code>, <code>{promo_reward}</code>, "
        "<code>{promo_expires}</code>.\n\n"
        "Персональные значения экранируются. Автопромо сегмента будет подставлено на dry-run.\n\n"
        "/cancel — отмена"
    )
    await callback.answer()


@router.message(SalesCampaignCompose.message_template)
async def admin_sales_campaign_template(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = message.text or ""
    if raw.strip() == "/cancel":
        await state.clear()
        await message.answer("Создание кампании отменено.", reply_markup=_back())
        return
    try:
        validate_template(raw)
    except ValueError as exc:
        await message.answer(f"❌ {escape(str(exc))}")
        return
    data = await state.get_data()
    segment = str(data.get("segment") or "")
    if segment not in SEGMENT_LABELS:
        await state.clear()
        await message.answer("Сегмент потерян. Создайте кампанию заново.", reply_markup=_back())
        return
    async with SessionFactory() as session:
        campaign = SalesCampaign(
            admin_telegram_id=message.from_user.id,
            segment=segment,
            message_template=raw,
            status="DRAFT",
        )
        session.add(campaign)
        await session.flush()
        await audit_admin_action(
            session,
            admin_telegram_id=message.from_user.id,
            action="sales_campaign_create",
            details={"campaign_id": campaign.id, "segment": segment},
            commit=False,
        )
        await session.commit()
        await session.refresh(campaign)
    await state.clear()
    await message.answer(
        _campaign_summary(campaign, None),
        reply_markup=_campaign_keyboard(campaign),
    )


@router.callback_query(F.data == "admin_sales_campaigns")
async def admin_sales_campaigns(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        campaigns = (
            await session.execute(select(SalesCampaign).order_by(SalesCampaign.id.desc()).limit(25))
        ).scalars().all()
    lines = ["📚 <b>Кампании Sales Center</b>", ""]
    rows: list[list[InlineKeyboardButton]] = []
    for item in campaigns:
        label = SEGMENT_LABELS.get(item.segment, item.segment)
        lines.append(f"#{item.id} · {escape(item.status)} · {item.success_count}/{item.total_count}")
        rows.append([
            InlineKeyboardButton(
                text=f"#{item.id} · {item.status} · {label}"[:64],
                callback_data=f"admin_sales_campaign:{item.id}",
            )
        ])
    if not campaigns:
        lines.append("Кампаний пока нет.")
    rows.append([InlineKeyboardButton(text="➕ Новая кампания", callback_data="admin_sales_campaign_segments")])
    rows.append([InlineKeyboardButton(text="⬅️ Sales Center", callback_data="admin_sales")])
    await callback.message.edit_text("\n".join(lines), reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data.startswith("admin_sales_campaign:"))
async def admin_sales_campaign(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    await _show_campaign(callback, int(callback.data.rsplit(":", 1)[1]))


@router.callback_query(F.data.startswith("admin_sales_campaign_dry:"))
async def admin_sales_campaign_dry(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    campaign_id = int(callback.data.rsplit(":", 1)[1])
    await callback.answer("Dry-run: формирую snapshot…")
    try:
        async with SessionFactory() as session:
            campaign = await session.get(SalesCampaign, campaign_id)
            if campaign is None or campaign.admin_telegram_id != callback.from_user.id:
                raise ValueError("Кампания не найдена.")
            result = await prepare_campaign_dry_run(session, campaign, remnawave)
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="sales_campaign_dry_run",
                details={
                    "campaign_id": campaign_id,
                    "segment": campaign.segment,
                    "audience": result.audience_count,
                    "selected": result.selected_count,
                    "truncated": result.truncated_count,
                    "api_errors": result.api_errors,
                },
            )
    except ValueError as exc:
        await callback.message.edit_text(
            f"❌ <b>Dry-run не выполнен</b>\n\n{escape(str(exc))}",
            reply_markup=_back(f"admin_sales_campaign:{campaign_id}"),
        )
        return
    sample_text = "Получателей нет."
    if result.sample:
        sample = result.sample[0]
        identity = f"@{sample['username']}" if sample.get("username") else str(sample["telegram_id"])
        sample_text = f"Получатель: <code>{escape(identity)}</code>\n<pre>{escape(sample['text'][:2500])}</pre>"
    promo_line = f"<code>{escape(result.promo.code)}</code>" if result.promo else "—"
    await callback.message.edit_text(
        "🧪 <b>Dry-run завершён — сообщения не отправлялись</b>\n\n"
        f"Полная аудитория: <b>{result.audience_count}</b>\n"
        f"В безопасном snapshot: <b>{result.selected_count}</b>\n"
        f"Ограничено лимитом: <b>{result.truncated_count}</b>\n"
        f"Ошибок Remnawave API: <b>{result.api_errors}</b>\n"
        f"Промокод: <b>{promo_line}</b>\n\n"
        f"<b>Персонализированный пример</b>\n{sample_text}",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🔐 Проверить подтверждение", callback_data=f"admin_sales_campaign_confirm:{campaign_id}")]
            if result.selected_count else [],
            [InlineKeyboardButton(text="🧪 Повторить dry-run", callback_data=f"admin_sales_campaign_dry:{campaign_id}")],
            [InlineKeyboardButton(text="⬅️ Кампания", callback_data=f"admin_sales_campaign:{campaign_id}")],
        ] if result.selected_count else [
            [InlineKeyboardButton(text="🧪 Повторить dry-run", callback_data=f"admin_sales_campaign_dry:{campaign_id}")],
            [InlineKeyboardButton(text="⬅️ Кампания", callback_data=f"admin_sales_campaign:{campaign_id}")],
        ]),
    )


@router.callback_query(F.data.startswith("admin_sales_campaign_confirm:"))
async def admin_sales_campaign_confirm(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    campaign_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        campaign = await session.get(SalesCampaign, campaign_id)
        if (
            campaign is None
            or campaign.admin_telegram_id != callback.from_user.id
            or campaign.status != "DRY_RUN_READY"
            or campaign.dry_run_at is None
            or campaign.total_count < 1
        ):
            await callback.answer("Нужен актуальный dry-run.", show_alert=True)
            return
        dry_run_time = campaign.dry_run_at
        if dry_run_time.tzinfo is None:
            dry_run_time = dry_run_time.replace(tzinfo=UTC)
    await callback.message.edit_text(
        "🔐 <b>Финальное подтверждение</b>\n\n"
        f"Кампания: <b>#{campaign_id}</b>\n"
        f"Получателей: <b>{campaign.total_count}</b>\n"
        f"Dry-run: <b>{dry_run_time.astimezone(UTC).strftime('%d.%m.%Y %H:%M UTC')}</b>\n\n"
        "Выберите запуск сейчас или укажите будущее время. Отправка пойдёт через фоновую очередь; "
        "в тихие часы она автоматически дождётся разрешённого времени.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="🚀 Поставить в очередь сейчас", callback_data=f"admin_sales_campaign_send:{campaign_id}")],
            [InlineKeyboardButton(text="🕓 Запланировать", callback_data=f"admin_sales_campaign_schedule:{campaign_id}")],
            [InlineKeyboardButton(text="❌ Отмена", callback_data=f"admin_sales_campaign:{campaign_id}")],
        ]),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_sales_campaign_send:"))
async def admin_sales_campaign_send(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    campaign_id = int(callback.data.rsplit(":", 1)[1])
    try:
        schedule = await queue_campaign(campaign_id, callback.from_user.id)
    except ValueError as exc:
        async with SessionFactory() as session:
            await audit_admin_action(
                session,
                admin_telegram_id=callback.from_user.id,
                action="sales_campaign_queue",
                status="FAILED",
                details={"campaign_id": campaign_id, "error": str(exc)[:300]},
            )
        await callback.message.edit_text(
            f"❌ <b>Кампания не добавлена в очередь</b>\n\n{escape(str(exc))}",
            reply_markup=_back(f"admin_sales_campaign:{campaign_id}"),
        )
        return
    async with SessionFactory() as session:
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="sales_campaign_queue",
            details={
                "campaign_id": campaign_id,
                "schedule_id": schedule.id,
                "scheduled_for": schedule.scheduled_for.isoformat(),
            },
        )
    await callback.answer("Кампания добавлена в очередь", show_alert=True)
    await callback.message.edit_text(
        f"✅ <b>Кампания #{campaign_id} поставлена в очередь</b>\n\n"
        "Фоновый обработчик запустит её с безопасными паузами. Если сейчас тихие часы, "
        "отправка автоматически подождёт. Итог придёт администратору отдельным сообщением.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⛔ Отменить", callback_data=f"admin_sales_campaign_cancel:{campaign_id}")],
            [InlineKeyboardButton(text="⬅️ Кампания", callback_data=f"admin_sales_campaign:{campaign_id}")],
        ]),
    )


@router.callback_query(F.data.startswith("admin_sales_campaign_schedule:"))
async def admin_sales_campaign_schedule(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    campaign_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        campaign = await session.get(SalesCampaign, campaign_id)
        if (
            campaign is None
            or campaign.admin_telegram_id != callback.from_user.id
            or campaign.status != "DRY_RUN_READY"
        ):
            await callback.answer("Нужен актуальный dry-run.", show_alert=True)
            return
    await state.set_state(SalesCampaignSchedule.when)
    await state.update_data(campaign_id=campaign_id)
    await callback.message.edit_text(
        "🕓 <b>Отложенный запуск</b>\n\n"
        f"Введите дату и время в часовом поясе <b>{escape(settings.admin_timezone)}</b>.\n"
        "Формат: <code>ДД.ММ.ГГГГ ЧЧ:ММ</code>\n\n"
        "Пример: <code>18.08.2026 12:30</code>\n"
        "/cancel — отмена"
    )
    await callback.answer()


@router.message(SalesCampaignSchedule.when)
async def admin_sales_campaign_schedule_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    data = await state.get_data()
    campaign_id = int(data.get("campaign_id") or 0)
    if raw == "/cancel":
        await state.clear()
        await message.answer("Планирование отменено.", reply_markup=_back(f"admin_sales_campaign:{campaign_id}"))
        return
    try:
        local_time = datetime.strptime(raw, "%d.%m.%Y %H:%M").replace(tzinfo=_local_zone())
        run_at = local_time.astimezone(UTC)
        if run_at <= datetime.now(UTC):
            raise ValueError("Укажите будущее время.")
        schedule = await queue_campaign(
            campaign_id,
            message.from_user.id,
            scheduled_for=run_at,
        )
    except ValueError as exc:
        await message.answer(
            f"Не удалось запланировать: {escape(str(exc))}\n\n"
            "Введите дату как <code>ДД.ММ.ГГГГ ЧЧ:ММ</code> или /cancel."
        )
        return
    async with SessionFactory() as session:
        await audit_admin_action(
            session,
            admin_telegram_id=message.from_user.id,
            action="sales_campaign_schedule",
            details={
                "campaign_id": campaign_id,
                "schedule_id": schedule.id,
                "scheduled_for": run_at.isoformat(),
                "timezone": settings.admin_timezone,
            },
        )
    await state.clear()
    await message.answer(
        f"✅ <b>Кампания #{campaign_id} запланирована</b>\n\n"
        f"Запуск: <b>{local_time.strftime('%d.%m.%Y %H:%M')}</b> ({escape(settings.admin_timezone)}).\n"
        "Тихие часы имеют приоритет: при необходимости очередь дождётся их окончания.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="⛔ Отменить", callback_data=f"admin_sales_campaign_cancel:{campaign_id}")],
            [InlineKeyboardButton(text="⬅️ Кампания", callback_data=f"admin_sales_campaign:{campaign_id}")],
        ]),
    )


@router.callback_query(F.data.startswith("admin_sales_campaign_cancel:"))
async def admin_sales_campaign_cancel(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    campaign_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        try:
            previous_status = await cancel_campaign(session, campaign_id, callback.from_user.id)
        except ValueError as exc:
            await callback.answer(str(exc), show_alert=True)
            return
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="sales_campaign_cancel",
            details={"campaign_id": campaign_id},
        )
    await callback.answer("Кампания отменена", show_alert=True)
    suffix = " после текущего сообщения" if previous_status == "PROCESSING" else ""
    await callback.message.edit_text(
        f"⛔ Кампания #{campaign_id} остановлена{suffix}.",
        reply_markup=_back(f"admin_sales_campaign:{campaign_id}"),
    )


@router.callback_query(F.data == "admin_sales_autopromo")
async def admin_sales_autopromo(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        rules = (
            await session.execute(
                select(AutoPromoRule, PromoCode)
                .join(PromoCode, PromoCode.id == AutoPromoRule.promo_code_id)
                .order_by(AutoPromoRule.segment)
            )
        ).all()
    by_segment = {rule.segment: (rule, promo) for rule, promo in rules}
    lines = [
        "🎟 <b>Автопромо</b>",
        "",
        "Активное правило автоматически прикрепляет существующий промокод к новой кампании выбранного сегмента. Отправка всё равно требует dry-run и подтверждения.",
        "",
    ]
    for key, label in SEGMENT_LABELS.items():
        pair = by_segment.get(key)
        if pair and pair[0].is_active:
            lines.append(f"✅ {escape(label)} → <code>{escape(pair[1].code)}</code>")
        else:
            lines.append(f"— {escape(label)}")
    rows = _segment_rows("admin_sales_autopromo_segment")
    rows.append([InlineKeyboardButton(text="🎟 Управление промокодами", callback_data="admin_promos")])
    rows.append([InlineKeyboardButton(text="⬅️ Sales Center", callback_data="admin_sales")])
    await callback.message.edit_text("\n".join(lines), reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data.startswith("admin_sales_autopromo_segment:"))
async def admin_sales_autopromo_segment(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    segment = callback.data.rsplit(":", 1)[1]
    if segment not in SEGMENT_LABELS:
        return
    now = datetime.now(UTC)
    async with SessionFactory() as session:
        promos = (
            await session.execute(
                select(PromoCode)
                .where(PromoCode.is_active.is_(True))
                .order_by(PromoCode.id.desc())
                .limit(30)
            )
        ).scalars().all()
    valid_promos = []
    for promo in promos:
        expires_at = promo.expires_at
        if expires_at is not None:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            if expires_at <= now:
                continue
        valid_promos.append(promo)
    rows = [
        [InlineKeyboardButton(text=f"🎟 {p.code}"[:64], callback_data=f"admin_sales_autopromo_set:{segment}:{p.id}")]
        for p in valid_promos
    ]
    rows.append([InlineKeyboardButton(text="⛔ Выключить для сегмента", callback_data=f"admin_sales_autopromo_off:{segment}")])
    rows.append([InlineKeyboardButton(text="⬅️ Автопромо", callback_data="admin_sales_autopromo")])
    await callback.message.edit_text(
        f"🎟 <b>Автопромо · {escape(SEGMENT_LABELS[segment])}</b>\n\n"
        "Выберите активный промокод. Лимит активаций дополнительно проверяется перед dry-run."
        + ("" if valid_promos else "\n\nАктивных промокодов сейчас нет."),
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_sales_autopromo_set:"))
async def admin_sales_autopromo_set(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    _, segment, promo_id_raw = callback.data.rsplit(":", 2)
    promo_id = int(promo_id_raw)
    if segment not in SEGMENT_LABELS:
        return
    async with SessionFactory() as session:
        promo = await session.get(PromoCode, promo_id)
        if promo is None or not promo.is_active:
            await callback.answer("Промокод недоступен.", show_alert=True)
            return
        rule = await session.scalar(select(AutoPromoRule).where(AutoPromoRule.segment == segment))
        if rule is None:
            rule = AutoPromoRule(segment=segment, promo_code_id=promo.id, is_active=True)
            session.add(rule)
        else:
            rule.promo_code_id = promo.id
            rule.is_active = True
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="sales_autopromo_set",
            details={"segment": segment, "promo_id": promo.id, "promo_code": promo.code},
            commit=False,
        )
        await session.commit()
    await callback.answer("Автопромо сохранено", show_alert=True)
    await callback.message.edit_text(
        f"✅ Для сегмента <b>{escape(SEGMENT_LABELS[segment])}</b> выбран <code>{escape(promo.code)}</code>.",
        reply_markup=_back("admin_sales_autopromo"),
    )


@router.callback_query(F.data.startswith("admin_sales_autopromo_off:"))
async def admin_sales_autopromo_off(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    segment = callback.data.rsplit(":", 1)[1]
    if segment not in SEGMENT_LABELS:
        return
    async with SessionFactory() as session:
        rule = await session.scalar(select(AutoPromoRule).where(AutoPromoRule.segment == segment))
        if rule is not None:
            rule.is_active = False
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="sales_autopromo_disable",
            details={"segment": segment},
            commit=False,
        )
        await session.commit()
    await callback.answer("Автопромо выключено", show_alert=True)
    await callback.message.edit_text(
        f"⛔ Автопромо для сегмента <b>{escape(SEGMENT_LABELS[segment])}</b> выключено.",
        reply_markup=_back("admin_sales_autopromo"),
    )


SETTING_FIELDS: dict[str, tuple[str, int, int]] = {
    "expiring_hours": ("Горизонт истечения, часов", 1, 720),
    "inactive_days": ("Период неактивности, дней", 1, 730),
    "max_recipients_per_campaign": ("Получателей на кампанию", 1, 5000),
    "max_campaigns_per_day": ("Кампаний в сутки", 1, 20),
    "batch_size": ("Размер пакета", 1, 50),
    "delay_between_messages_ms": ("Пауза между сообщениями, мс", 50, 5000),
    "delay_between_batches_seconds": ("Пауза между пакетами, секунд", 0, 60),
}

QUEUE_SETTING_FIELDS: dict[str, tuple[str, int, int]] = {
    "quiet_start_hour": ("Начало тихих часов", 0, 23),
    "quiet_end_hour": ("Окончание тихих часов", 0, 23),
}


@router.callback_query(F.data == "admin_sales_settings")
async def admin_sales_settings(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        cfg = await ensure_sales_settings(session)
        queue_cfg = await ensure_campaign_queue_settings(session)
    text = (
        "🛡 <b>Безопасные лимиты кампаний</b>\n\n"
        f"Центр: {'✅ включён' if cfg.enabled else '⛔ выключен'}\n"
        f"Dry-run: <b>обязателен</b>\n"
        f"Получателей на кампанию: <b>{cfg.max_recipients_per_campaign}</b>\n"
        f"Кампаний в сутки: <b>{cfg.max_campaigns_per_day}</b>\n"
        f"Размер пакета: <b>{cfg.batch_size}</b>\n"
        f"Пауза между сообщениями: <b>{cfg.delay_between_messages_ms} мс</b>\n"
        f"Пауза между пакетами: <b>{cfg.delay_between_batches_seconds} с.</b>\n"
        f"Истекающие: <b>{cfg.expiring_hours} ч.</b>\n"
        f"Неактивные: <b>{cfg.inactive_days} дней</b>\n\n"
        f"Тихие часы: <b>{'включены' if queue_cfg.quiet_hours_enabled else 'выключены'}</b>\n"
        f"Интервал: <b>{queue_cfg.quiet_start_hour:02d}:00–{queue_cfg.quiet_end_hour:02d}:00</b> "
        f"({escape(settings.admin_timezone)})\n"
        f"Состояние сейчас: <b>{'пауза рассылок' if is_quiet_hours(queue_cfg) else 'отправка разрешена'}</b>\n"
        f"Восстановление зависшей отправки: <b>{queue_cfg.recovery_after_minutes} мин.</b>"
    )
    rows = [
        [InlineKeyboardButton(text="✅/⛔ Включить или выключить", callback_data="admin_sales_settings_toggle")],
        [InlineKeyboardButton(text="👥 Лимит получателей", callback_data="admin_sales_settings_edit:max_recipients_per_campaign")],
        [InlineKeyboardButton(text="📅 Дневной лимит", callback_data="admin_sales_settings_edit:max_campaigns_per_day")],
        [InlineKeyboardButton(text="📦 Размер пакета", callback_data="admin_sales_settings_edit:batch_size")],
        [InlineKeyboardButton(text="⏱ Пауза сообщений", callback_data="admin_sales_settings_edit:delay_between_messages_ms")],
        [InlineKeyboardButton(text="⏸ Пауза пакетов", callback_data="admin_sales_settings_edit:delay_between_batches_seconds")],
        [InlineKeyboardButton(text="⚠️ Горизонт истечения", callback_data="admin_sales_settings_edit:expiring_hours")],
        [InlineKeyboardButton(text="🕓 Период неактивности", callback_data="admin_sales_settings_edit:inactive_days")],
        [InlineKeyboardButton(text="🌙 Включить/выключить тихие часы", callback_data="admin_sales_quiet_toggle")],
        [InlineKeyboardButton(text="🌙 Начало тихих часов", callback_data="admin_sales_queue_settings_edit:quiet_start_hour")],
        [InlineKeyboardButton(text="☀️ Окончание тихих часов", callback_data="admin_sales_queue_settings_edit:quiet_end_hour")],
        [InlineKeyboardButton(text="⬅️ Sales Center", callback_data="admin_sales")],
    ]
    await callback.message.edit_text(text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data == "admin_sales_settings_toggle")
async def admin_sales_settings_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await ensure_sales_settings(session)
        cfg.enabled = not cfg.enabled
        value = cfg.enabled
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="sales_settings_toggle",
            details={"enabled": value},
            commit=False,
        )
        await session.commit()
    await callback.answer("Включено" if value else "Выключено", show_alert=True)
    await callback.message.edit_text(
        f"Sales & Retention Center: {'✅ включён' if value else '⛔ выключен'}.",
        reply_markup=_back("admin_sales_settings"),
    )


@router.callback_query(F.data == "admin_sales_quiet_toggle")
async def admin_sales_quiet_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        cfg = await ensure_campaign_queue_settings(session)
        cfg.quiet_hours_enabled = not cfg.quiet_hours_enabled
        value = cfg.quiet_hours_enabled
        await audit_admin_action(
            session,
            admin_telegram_id=callback.from_user.id,
            action="sales_quiet_hours_toggle",
            details={"enabled": value},
            commit=False,
        )
        await session.commit()
    await callback.answer("Тихие часы включены" if value else "Тихие часы выключены", show_alert=True)
    await callback.message.edit_text(
        f"Тихие часы: {'✅ включены' if value else '⛔ выключены'}.",
        reply_markup=_back("admin_sales_settings"),
    )


@router.callback_query(F.data.startswith("admin_sales_settings_edit:"))
async def admin_sales_settings_edit(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    field = callback.data.rsplit(":", 1)[1]
    spec = SETTING_FIELDS.get(field)
    if spec is None:
        return
    label, minimum, maximum = spec
    await state.set_state(SalesSettingsEdit.value)
    await state.update_data(field=field, settings_target="sales")
    await callback.message.edit_text(
        f"✏️ <b>{escape(label)}</b>\n\nВведите целое число от {minimum} до {maximum}.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_sales_queue_settings_edit:"))
async def admin_sales_queue_settings_edit(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id) or not callback.data:
        return
    field = callback.data.rsplit(":", 1)[1]
    spec = QUEUE_SETTING_FIELDS.get(field)
    if spec is None:
        return
    label, minimum, maximum = spec
    await state.set_state(SalesSettingsEdit.value)
    await state.update_data(field=field, settings_target="queue")
    await callback.message.edit_text(
        f"✏️ <b>{escape(label)}</b>\n\nВведите целый час от {minimum} до {maximum}.\n\n/cancel — отмена"
    )
    await callback.answer()


@router.message(SalesSettingsEdit.value)
async def admin_sales_settings_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear()
        await message.answer("Изменение отменено.", reply_markup=_back("admin_sales_settings"))
        return
    data = await state.get_data()
    field = str(data.get("field") or "")
    target = str(data.get("settings_target") or "sales")
    specs = QUEUE_SETTING_FIELDS if target == "queue" else SETTING_FIELDS
    spec = specs.get(field)
    if spec is None:
        await state.clear()
        await message.answer("Настройка не найдена.", reply_markup=_back("admin_sales_settings"))
        return
    label, minimum, maximum = spec
    try:
        value = int(raw)
        if not minimum <= value <= maximum:
            raise ValueError
    except ValueError:
        await message.answer(f"Введите целое число от {minimum} до {maximum}.")
        return
    async with SessionFactory() as session:
        cfg = (
            await ensure_campaign_queue_settings(session)
            if target == "queue"
            else await ensure_sales_settings(session)
        )
        setattr(cfg, field, value)
        await audit_admin_action(
            session,
            admin_telegram_id=message.from_user.id,
            action="sales_queue_settings_update" if target == "queue" else "sales_settings_update",
            details={"field": field, "value": value, "target": target},
            commit=False,
        )
        await session.commit()
    await state.clear()
    await message.answer(
        f"✅ {escape(label)}: <b>{value}</b>",
        reply_markup=_back("admin_sales_settings"),
    )


@router.callback_query(F.data == "admin_sales_audit")
async def admin_sales_audit(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        rows = (
            await session.execute(
                select(AdminAuditLog)
                .where(AdminAuditLog.action.like("sales_%"))
                .order_by(AdminAuditLog.id.desc())
                .limit(20)
            )
        ).scalars().all()
    lines = ["📜 <b>Аудит Sales & Retention Center</b>", ""]
    for row in rows:
        when = row.created_at
        if when and when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        stamp = when.astimezone(UTC).strftime("%d.%m %H:%M") if when else "—"
        icon = "✅" if row.status == "SUCCESS" else "⚠️" if row.status in {"PARTIAL", "CANCELED"} else "❌"
        lines.append(
            f"{icon} #{row.id} · {stamp} · <code>{escape(row.action)}</code> · admin {row.admin_telegram_id}"
        )
    if not rows:
        lines.append("Событий пока нет.")
    await callback.message.edit_text("\n".join(lines), reply_markup=_back())
    await callback.answer()
