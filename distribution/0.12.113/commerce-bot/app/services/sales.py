from __future__ import annotations

import asyncio
import logging
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from html import escape
from string import Formatter
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramRetryAfter
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.commerce import Order
from app.models.engagement import PromoActivation, PromoCode
from app.models.sales import (
    AutoPromoRule,
    CampaignQueueSettings,
    CampaignSchedule,
    MarketingPreference,
    SalesCampaign,
    SalesCampaignDelivery,
    SalesSettings,
)
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.audit import audit_admin_action
from app.services.automation import parse_expire_at
from app.services.remnawave import RemnawaveClient, RemnawaveError


PAID_STATUSES = {"PAID", "APPLIED", "APPLY_FAILED"}
SEGMENT_LABELS: dict[str, str] = {
    "ALL": "Все клиенты",
    "LINKED": "С VPN-связью",
    "UNLINKED": "Без VPN-связи",
    "NEVER_PAID": "Ни разу не покупали",
    "INACTIVE": "Давно не покупали",
    "EXPIRING": "Подписка скоро закончится",
    "EXPIRED": "Подписка истекла",
}
ALLOWED_TEMPLATE_FIELDS = {
    "first_name",
    "last_name",
    "username",
    "telegram_id",
    "promo",
    "promo_reward",
    "promo_expires",
}
logger = logging.getLogger(__name__)


@dataclass(slots=True)
class SegmentSelection:
    users: list[TelegramUser]
    api_errors: int = 0


@dataclass(slots=True)
class DatabaseSegmentStats:
    all_users: int
    linked: int
    unlinked: int
    never_paid: int
    inactive: int


@dataclass(slots=True)
class SubscriptionSegmentStats:
    expiring: int = 0
    expired: int = 0
    unknown: int = 0
    errors: int = 0


@dataclass(slots=True)
class FunnelStats:
    days: int | None
    registered_users: int
    new_user_order_users: int
    created_orders: int
    unique_order_users: int
    paid_orders: int
    paid_buyers: int
    applied_orders: int
    abandoned_orders: int
    repeat_buyers: int
    rub_revenue: int
    stars_revenue: int

    @property
    def registration_to_order(self) -> float:
        return 0.0 if not self.registered_users else self.new_user_order_users * 100 / self.registered_users

    @property
    def order_to_paid(self) -> float:
        return 0.0 if not self.created_orders else self.paid_orders * 100 / self.created_orders

    @property
    def paid_to_applied(self) -> float:
        return 0.0 if not self.paid_orders else self.applied_orders * 100 / self.paid_orders


@dataclass(slots=True)
class DryRunResult:
    audience_count: int
    selected_count: int
    truncated_count: int
    api_errors: int
    sample: list[dict]
    promo: PromoCode | None


@dataclass(slots=True)
class CampaignRunResult:
    status: str
    success: int
    failed: int
    skipped: int


@dataclass(slots=True)
class QueueProcessResult:
    processed: int = 0
    recovered: int = 0
    deferred_quiet_hours: bool = False


async def ensure_sales_settings(session: AsyncSession) -> SalesSettings:
    cfg = await session.get(SalesSettings, 1)
    if cfg is None:
        cfg = SalesSettings(
            id=1,
            enabled=True,
            expiring_hours=168,
            inactive_days=60,
            max_recipients_per_campaign=500,
            max_campaigns_per_day=5,
            batch_size=20,
            delay_between_messages_ms=100,
            delay_between_batches_seconds=2,
            require_dry_run=True,
        )
        session.add(cfg)
        await session.commit()
        await session.refresh(cfg)
    elif not cfg.require_dry_run:
        # v1.1.1 intentionally keeps dry-run mandatory. This protects against
        # accidental sends even if the flag was manually changed in the DB.
        cfg.require_dry_run = True
        await session.commit()
        await session.refresh(cfg)
    return cfg


async def ensure_campaign_queue_settings(session: AsyncSession) -> CampaignQueueSettings:
    cfg = await session.get(CampaignQueueSettings, 1)
    if cfg is None:
        cfg = CampaignQueueSettings(
            id=1,
            quiet_hours_enabled=True,
            quiet_start_hour=22,
            quiet_end_hour=9,
            check_interval_seconds=15,
            recovery_after_minutes=15,
        )
        session.add(cfg)
        await session.commit()
        await session.refresh(cfg)
    return cfg


async def set_marketing_preference(
    session: AsyncSession,
    telegram_user_id: int,
    *,
    enabled: bool,
    source: str = "CAMPAIGN",
) -> MarketingPreference:
    preference = await session.get(MarketingPreference, telegram_user_id)
    if preference is None:
        preference = MarketingPreference(
            telegram_user_id=telegram_user_id,
            marketing_enabled=enabled,
            source=source[:32],
        )
        session.add(preference)
    else:
        preference.marketing_enabled = enabled
        preference.source = source[:32]
    await session.commit()
    await session.refresh(preference)
    return preference


def _opted_out_user_ids():
    return select(MarketingPreference.telegram_user_id).where(
        MarketingPreference.marketing_enabled.is_(False)
    )


async def _marketing_enabled(telegram_user_id: int) -> bool:
    async with SessionFactory() as session:
        disabled = await session.scalar(
            select(func.count())
            .select_from(MarketingPreference)
            .where(
                MarketingPreference.telegram_user_id == telegram_user_id,
                MarketingPreference.marketing_enabled.is_(False),
            )
        )
        return not bool(disabled)


def validate_template(template: str) -> None:
    if not template.strip():
        raise ValueError("Сообщение не может быть пустым.")
    if len(template) > 3500:
        raise ValueError("Шаблон должен быть не длиннее 3500 символов.")
    try:
        fields = list(Formatter().parse(template))
    except ValueError as exc:
        raise ValueError("Проверьте парные фигурные скобки в шаблоне.") from exc
    for _, field_name, format_spec, conversion in fields:
        if field_name is None:
            continue
        if field_name not in ALLOWED_TEMPLATE_FIELDS or format_spec or conversion:
            raise ValueError(f"Недопустимая переменная: {{{field_name}}}")


def _promo_reward(promo: PromoCode | None) -> str:
    if promo is None:
        return ""
    if promo.reward_type == "DAYS":
        return f"+{promo.reward_value} дней"
    return f"скидка {promo.reward_value}%"


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def render_personalized_text(template: str, user: TelegramUser, promo: PromoCode | None) -> str:
    validate_template(template)
    expires_at = _aware(promo.expires_at) if promo else None
    values = {
        "first_name": escape((user.first_name or "друг").strip() or "друг"),
        "last_name": escape((user.last_name or "").strip()),
        "username": escape(f"@{user.username}" if user.username else ""),
        "telegram_id": str(user.telegram_id),
        "promo": escape(promo.code) if promo else "",
        "promo_reward": escape(_promo_reward(promo)),
        "promo_expires": expires_at.strftime("%d.%m.%Y %H:%M") if expires_at else "без срока",
    }
    rendered = template.format_map(values)
    if promo is not None and "{promo}" not in template:
        rendered += (
            "\n\n🎟 Промокод: "
            f"<code>{escape(promo.code)}</code> · {escape(_promo_reward(promo))}"
        )
    if len(rendered) > 4096:
        raise ValueError("После персонализации сообщение превышает лимит Telegram 4096 символов.")
    return rendered


async def _active_promo(session: AsyncSession, promo_id: int | None) -> PromoCode | None:
    if promo_id is None:
        return None
    promo = await session.get(PromoCode, promo_id)
    if promo is None or not promo.is_active:
        return None
    now = datetime.now(UTC)
    expires_at = _aware(promo.expires_at)
    if expires_at is not None and expires_at <= now:
        return None
    if promo.max_activations is not None:
        activations = int(
            await session.scalar(
                select(func.count())
                .select_from(PromoActivation)
                .where(PromoActivation.promo_code_id == promo.id)
            )
            or 0
        )
        if activations >= promo.max_activations:
            return None
    return promo


async def resolve_campaign_promo(
    session: AsyncSession,
    campaign: SalesCampaign,
) -> tuple[PromoCode | None, bool]:
    if campaign.promo_code_id is not None:
        promo = await _active_promo(session, campaign.promo_code_id)
        if promo is None:
            raise ValueError("Промокод кампании выключен, истёк или исчерпал лимит.")
        return promo, bool(campaign.auto_promo_applied)
    rule = await session.scalar(
        select(AutoPromoRule).where(
            AutoPromoRule.segment == campaign.segment,
            AutoPromoRule.is_active.is_(True),
        )
    )
    if rule is None:
        return None, False
    promo = await _active_promo(session, rule.promo_code_id)
    if promo is None:
        return None, False
    return promo, True


async def _base_users(session: AsyncSession) -> list[TelegramUser]:
    return list(
        (
            await session.execute(
                select(TelegramUser)
                .where(
                    TelegramUser.is_blocked.is_(False),
                    TelegramUser.id.not_in(_opted_out_user_ids()),
                )
                .order_by(TelegramUser.id)
            )
        )
        .scalars()
        .all()
    )


async def select_segment_users(
    session: AsyncSession,
    remnawave: RemnawaveClient,
    segment: str,
    settings: SalesSettings,
) -> SegmentSelection:
    if segment not in SEGMENT_LABELS:
        raise ValueError("Неизвестный сегмент кампании.")
    base_filters = (
        TelegramUser.is_blocked.is_(False),
        TelegramUser.id.not_in(_opted_out_user_ids()),
    )
    if segment == "ALL":
        return SegmentSelection(await _base_users(session))
    if segment == "LINKED":
        users = (
            await session.execute(
                select(TelegramUser)
                .join(VpnAccount, VpnAccount.telegram_user_id == TelegramUser.id)
                .where(*base_filters)
                .distinct()
                .order_by(TelegramUser.id)
            )
        ).scalars().all()
        return SegmentSelection(list(users))
    if segment == "UNLINKED":
        linked = select(VpnAccount.telegram_user_id)
        users = (
            await session.execute(
                select(TelegramUser)
                .where(*base_filters, TelegramUser.id.not_in(linked))
                .order_by(TelegramUser.id)
            )
        ).scalars().all()
        return SegmentSelection(list(users))
    if segment == "NEVER_PAID":
        buyers = select(Order.telegram_user_id).where(
            Order.status.in_(PAID_STATUSES), Order.paid_at.is_not(None)
        )
        users = (
            await session.execute(
                select(TelegramUser)
                .where(*base_filters, TelegramUser.id.not_in(buyers))
                .order_by(TelegramUser.id)
            )
        ).scalars().all()
        return SegmentSelection(list(users))
    if segment == "INACTIVE":
        cutoff = datetime.now(UTC) - timedelta(days=max(1, int(settings.inactive_days)))
        inactive_buyers = (
            select(Order.telegram_user_id)
            .where(Order.status.in_(PAID_STATUSES), Order.paid_at.is_not(None))
            .group_by(Order.telegram_user_id)
            .having(func.max(Order.paid_at) < cutoff)
        )
        users = (
            await session.execute(
                select(TelegramUser)
                .where(*base_filters, TelegramUser.id.in_(inactive_buyers))
                .order_by(TelegramUser.id)
            )
        ).scalars().all()
        return SegmentSelection(list(users))

    links = (
        await session.execute(
            select(VpnAccount, TelegramUser)
            .join(TelegramUser, TelegramUser.id == VpnAccount.telegram_user_id)
            .where(*base_filters)
            .order_by(VpnAccount.id)
        )
    ).all()
    now = datetime.now(UTC)
    horizon = now + timedelta(hours=max(1, int(settings.expiring_hours)))
    selected: dict[int, TelegramUser] = {}
    api_errors = 0
    for account, user in links:
        try:
            remote = await remnawave.get_user(account.remnawave_user_id)
        except RemnawaveError:
            api_errors += 1
            continue
        if not remote:
            continue
        expires_at = parse_expire_at(remote.get("expireAt"))
        if expires_at is None:
            continue
        matches = expires_at < now if segment == "EXPIRED" else now <= expires_at <= horizon
        if matches:
            selected[user.id] = user
    return SegmentSelection(list(selected.values()), api_errors=api_errors)


async def load_database_segment_stats(session: AsyncSession, settings: SalesSettings) -> DatabaseSegmentStats:
    eligible_filters = (
        TelegramUser.is_blocked.is_(False),
        TelegramUser.id.not_in(_opted_out_user_ids()),
    )
    all_users = int(
        await session.scalar(
            select(func.count()).select_from(TelegramUser).where(*eligible_filters)
        )
        or 0
    )
    linked_ids = select(VpnAccount.telegram_user_id).distinct()
    linked = int(
        await session.scalar(
            select(func.count()).select_from(TelegramUser).where(
                *eligible_filters, TelegramUser.id.in_(linked_ids)
            )
        )
        or 0
    )
    buyers = select(Order.telegram_user_id).where(
        Order.status.in_(PAID_STATUSES), Order.paid_at.is_not(None)
    )
    never_paid = int(
        await session.scalar(
            select(func.count()).select_from(TelegramUser).where(
                *eligible_filters, TelegramUser.id.not_in(buyers)
            )
        )
        or 0
    )
    cutoff = datetime.now(UTC) - timedelta(days=max(1, int(settings.inactive_days)))
    inactive_buyers = (
        select(Order.telegram_user_id)
        .where(Order.status.in_(PAID_STATUSES), Order.paid_at.is_not(None))
        .group_by(Order.telegram_user_id)
        .having(func.max(Order.paid_at) < cutoff)
    )
    inactive = int(
        await session.scalar(
            select(func.count()).select_from(TelegramUser).where(
                *eligible_filters, TelegramUser.id.in_(inactive_buyers)
            )
        )
        or 0
    )
    return DatabaseSegmentStats(
        all_users=all_users,
        linked=linked,
        unlinked=max(0, all_users - linked),
        never_paid=never_paid,
        inactive=inactive,
    )


async def load_subscription_segment_stats(
    session: AsyncSession,
    remnawave: RemnawaveClient,
    settings: SalesSettings,
) -> SubscriptionSegmentStats:
    links = (
        await session.execute(
            select(VpnAccount)
            .join(TelegramUser, TelegramUser.id == VpnAccount.telegram_user_id)
            .where(
                TelegramUser.is_blocked.is_(False),
                TelegramUser.id.not_in(_opted_out_user_ids()),
            )
            .order_by(VpnAccount.id)
        )
    ).scalars().all()
    now = datetime.now(UTC)
    horizon = now + timedelta(hours=max(1, int(settings.expiring_hours)))
    expiring_users: set[int] = set()
    expired_users: set[int] = set()
    unknown_users: set[int] = set()
    errors = 0
    for account in links:
        try:
            remote = await remnawave.get_user(account.remnawave_user_id)
        except RemnawaveError:
            errors += 1
            continue
        if not remote:
            unknown_users.add(account.telegram_user_id)
            continue
        expires_at = parse_expire_at(remote.get("expireAt"))
        if expires_at is None:
            unknown_users.add(account.telegram_user_id)
        elif expires_at < now:
            expired_users.add(account.telegram_user_id)
        elif expires_at <= horizon:
            expiring_users.add(account.telegram_user_id)
    return SubscriptionSegmentStats(
        expiring=len(expiring_users),
        expired=len(expired_users),
        unknown=len(unknown_users),
        errors=errors,
    )


async def prepare_campaign_dry_run(
    session: AsyncSession,
    campaign: SalesCampaign,
    remnawave: RemnawaveClient,
) -> DryRunResult:
    if campaign.status not in {"DRAFT", "DRY_RUN_READY"}:
        raise ValueError("Dry-run доступен только для черновика кампании.")
    settings = await ensure_sales_settings(session)
    selection = await select_segment_users(session, remnawave, campaign.segment, settings)
    promo, auto_applied = await resolve_campaign_promo(session, campaign)
    limit = max(1, min(5000, int(settings.max_recipients_per_campaign)))
    selected = selection.users[:limit]

    await session.execute(
        delete(SalesCampaignDelivery).where(SalesCampaignDelivery.campaign_id == campaign.id)
    )
    sample: list[dict] = []
    for user in selected:
        rendered = render_personalized_text(campaign.message_template, user, promo)
        session.add(
            SalesCampaignDelivery(
                campaign_id=campaign.id,
                telegram_user_id=user.id,
                rendered_text=rendered,
                status="PENDING",
            )
        )
        if len(sample) < 3:
            sample.append(
                {
                    "telegram_id": user.telegram_id,
                    "username": user.username,
                    "text": rendered,
                }
            )

    now = datetime.now(UTC)
    campaign.promo_code_id = promo.id if promo else None
    campaign.auto_promo_applied = auto_applied
    campaign.status = "DRY_RUN_READY"
    campaign.audience_count = len(selection.users)
    campaign.total_count = len(selected)
    campaign.success_count = 0
    campaign.failed_count = 0
    campaign.skipped_count = max(0, len(selection.users) - len(selected))
    campaign.dry_run_sample = sample
    campaign.settings_snapshot = {
        "expiring_hours": int(settings.expiring_hours),
        "inactive_days": int(settings.inactive_days),
        "max_recipients_per_campaign": limit,
        "max_campaigns_per_day": int(settings.max_campaigns_per_day),
        "batch_size": int(settings.batch_size),
        "delay_between_messages_ms": int(settings.delay_between_messages_ms),
        "delay_between_batches_seconds": int(settings.delay_between_batches_seconds),
        "require_dry_run": True,
        "api_errors": selection.api_errors,
    }
    campaign.error_message = None
    campaign.dry_run_at = now
    await session.commit()
    await session.refresh(campaign)
    return DryRunResult(
        audience_count=len(selection.users),
        selected_count=len(selected),
        truncated_count=max(0, len(selection.users) - len(selected)),
        api_errors=selection.api_errors,
        sample=sample,
        promo=promo,
    )


def campaign_keyboard(promo: PromoCode | None) -> InlineKeyboardMarkup:
    rows = [[InlineKeyboardButton(text="💳 Купить / продлить VPN", callback_data="buy")]]
    if promo is not None:
        rows.append([InlineKeyboardButton(text="🎟 Ввести промокод", callback_data="promo_enter")])
    rows.append([InlineKeyboardButton(text="🚫 Не получать акции", callback_data="sales_optout")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def _set_delivery_result(
    delivery_id: int,
    *,
    status: str,
    error_message: str | None,
) -> None:
    async with SessionFactory() as session:
        delivery = await session.get(SalesCampaignDelivery, delivery_id)
        if delivery is None:
            return
        delivery.status = status
        delivery.attempts = int(delivery.attempts or 0) + 1
        delivery.error_message = error_message
        delivery.sent_at = datetime.now(UTC) if status == "SENT" else None
        await session.commit()


async def _campaign_status(campaign_id: int) -> str | None:
    async with SessionFactory() as session:
        return await session.scalar(
            select(SalesCampaign.status).where(SalesCampaign.id == campaign_id)
        )


async def _finalize_campaign(campaign_id: int, status: str) -> CampaignRunResult:
    async with SessionFactory() as session:
        counts = dict(
            (
                await session.execute(
                    select(SalesCampaignDelivery.status, func.count())
                    .where(SalesCampaignDelivery.campaign_id == campaign_id)
                    .group_by(SalesCampaignDelivery.status)
                )
            ).all()
        )
        campaign = await session.get(SalesCampaign, campaign_id)
        if campaign is None:
            return CampaignRunResult(status="FAILED", success=0, failed=0, skipped=0)
        success = int(counts.get("SENT", 0))
        failed = int(counts.get("FAILED", 0))
        skipped = int(counts.get("SKIPPED", 0)) + int(counts.get("PENDING", 0))
        campaign.status = status
        campaign.success_count = success
        campaign.failed_count = failed
        campaign.skipped_count = skipped + max(0, campaign.audience_count - campaign.total_count)
        campaign.completed_at = datetime.now(UTC)
        await session.commit()
        return CampaignRunResult(status=status, success=success, failed=failed, skipped=campaign.skipped_count)


async def run_campaign(bot: Bot, campaign_id: int, admin_telegram_id: int) -> CampaignRunResult:
    async with SessionFactory() as session:
        await ensure_sales_settings(session)
        settings = await session.scalar(
            select(SalesSettings).where(SalesSettings.id == 1).with_for_update()
        )
        campaign = await session.scalar(
            select(SalesCampaign).where(SalesCampaign.id == campaign_id).with_for_update()
        )
        if settings is None:
            raise ValueError("Настройки Sales Center не найдены.")
        if campaign is None or campaign.admin_telegram_id != admin_telegram_id:
            raise ValueError("Кампания не найдена.")
        if not settings.enabled:
            raise ValueError("Sales & Retention Center выключен.")
        resumable = campaign.status == "PROCESSING" and campaign.started_at is not None
        if campaign.status not in {"DRY_RUN_READY", "QUEUED", "PROCESSING"} or campaign.dry_run_at is None:
            raise ValueError("Сначала обязательно выполните dry-run.")
        if campaign.total_count < 1:
            raise ValueError("В dry-run нет получателей.")
        if campaign.total_count > min(5000, max(1, int(settings.max_recipients_per_campaign))):
            raise ValueError("Число получателей превышает текущий безопасный лимит.")

        if not resumable:
            today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
            started_today = int(
                await session.scalar(
                    select(func.count())
                    .select_from(SalesCampaign)
                    .where(
                        SalesCampaign.id != campaign.id,
                        SalesCampaign.started_at.is_not(None),
                        SalesCampaign.started_at >= today,
                    )
                )
                or 0
            )
            if started_today >= max(1, min(20, int(settings.max_campaigns_per_day))):
                raise ValueError("Достигнут дневной лимит кампаний.")

        promo = await _active_promo(session, campaign.promo_code_id)
        if campaign.promo_code_id is not None and promo is None:
            raise ValueError("Промокод стал недоступен после dry-run. Создайте новый черновик.")

        snapshot = dict(campaign.settings_snapshot or {})
        batch_size = max(1, min(50, int(snapshot.get("batch_size") or settings.batch_size)))
        delay_ms = max(50, min(5000, int(snapshot.get("delay_between_messages_ms") or settings.delay_between_messages_ms)))
        batch_pause = max(0, min(60, int(snapshot.get("delay_between_batches_seconds") or settings.delay_between_batches_seconds)))
        deliveries = (
            await session.execute(
                select(
                    SalesCampaignDelivery.id,
                    SalesCampaignDelivery.telegram_user_id,
                    SalesCampaignDelivery.rendered_text,
                    TelegramUser.telegram_id,
                )
                .join(TelegramUser, TelegramUser.id == SalesCampaignDelivery.telegram_user_id)
                .where(
                    SalesCampaignDelivery.campaign_id == campaign.id,
                    SalesCampaignDelivery.status == "PENDING",
                )
                .order_by(SalesCampaignDelivery.id)
            )
        ).all()
        campaign.status = "PROCESSING"
        if campaign.started_at is None:
            campaign.started_at = datetime.now(UTC)
        campaign.error_message = None
        await session.commit()

    markup = campaign_keyboard(promo)
    canceled = False
    for index, (delivery_id, telegram_user_id, rendered_text, telegram_id) in enumerate(deliveries, start=1):
        if await _campaign_status(campaign_id) == "CANCELED":
            canceled = True
            break
        if not await _marketing_enabled(telegram_user_id):
            await _set_delivery_result(
                delivery_id,
                status="SKIPPED",
                error_message="Клиент отказался от маркетинговых сообщений",
            )
            continue
        status = "SENT"
        error_message = None
        try:
            await bot.send_message(
                telegram_id,
                rendered_text,
                reply_markup=markup,
                parse_mode="HTML",
            )
        except TelegramRetryAfter as exc:
            await asyncio.sleep(min(60.0, max(0.0, float(exc.retry_after))))
            try:
                await bot.send_message(
                    telegram_id,
                    rendered_text,
                    reply_markup=markup,
                    parse_mode="HTML",
                )
            except Exception as retry_exc:  # Telegram/network error is recorded per recipient.
                status = "FAILED"
                error_message = str(retry_exc)[:500]
        except (TelegramForbiddenError, TelegramBadRequest) as exc:
            status = "FAILED"
            error_message = str(exc)[:500]
        except Exception as exc:  # Keep one recipient failure from aborting the campaign.
            status = "FAILED"
            error_message = str(exc)[:500]
        await _set_delivery_result(
            delivery_id,
            status=status,
            error_message=error_message,
        )
        await asyncio.sleep(delay_ms / 1000)
        if index % batch_size == 0 and index < len(deliveries) and batch_pause:
            await asyncio.sleep(batch_pause)

    if not canceled and await _campaign_status(campaign_id) == "CANCELED":
        canceled = True
    if canceled:
        async with SessionFactory() as session:
            await session.execute(
                update(SalesCampaignDelivery)
                .where(
                    SalesCampaignDelivery.campaign_id == campaign_id,
                    SalesCampaignDelivery.status == "PENDING",
                )
                .values(status="SKIPPED", error_message="Кампания остановлена администратором")
            )
            await session.commit()
        return await _finalize_campaign(campaign_id, "CANCELED")

    interim = await _finalize_campaign(campaign_id, "COMPLETED")
    final_status = "PARTIAL" if interim.failed else "COMPLETED"
    if final_status != interim.status:
        return await _finalize_campaign(campaign_id, final_status)
    return interim


def is_quiet_hours(
    queue_settings: CampaignQueueSettings,
    now: datetime | None = None,
) -> bool:
    if not queue_settings.quiet_hours_enabled:
        return False
    now_utc = _aware(now) or datetime.now(UTC)
    try:
        local_zone = ZoneInfo(get_settings().admin_timezone)
    except ZoneInfoNotFoundError:
        local_zone = UTC
    hour = now_utc.astimezone(local_zone).hour
    start = max(0, min(23, int(queue_settings.quiet_start_hour)))
    end = max(0, min(23, int(queue_settings.quiet_end_hour)))
    if start == end:
        return False
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


async def queue_campaign(
    campaign_id: int,
    admin_telegram_id: int,
    *,
    scheduled_for: datetime | None = None,
) -> CampaignSchedule:
    now = datetime.now(UTC)
    run_at = _aware(scheduled_for) or now
    if run_at > now + timedelta(days=365):
        raise ValueError("Кампанию можно запланировать не более чем на год вперёд.")
    async with SessionFactory() as session:
        settings = await ensure_sales_settings(session)
        campaign = await session.scalar(
            select(SalesCampaign).where(SalesCampaign.id == campaign_id).with_for_update()
        )
        if campaign is None or campaign.admin_telegram_id != admin_telegram_id:
            raise ValueError("Кампания не найдена.")
        if not settings.enabled:
            raise ValueError("Sales & Retention Center выключен.")
        if campaign.status != "DRY_RUN_READY" or campaign.dry_run_at is None:
            raise ValueError("Сначала обязательно выполните актуальный dry-run.")
        if campaign.total_count < 1:
            raise ValueError("В dry-run нет получателей.")
        if campaign.total_count > min(5000, max(1, int(settings.max_recipients_per_campaign))):
            raise ValueError("Число получателей превышает текущий безопасный лимит.")
        existing = await session.scalar(
            select(CampaignSchedule).where(CampaignSchedule.campaign_id == campaign.id)
        )
        if existing is not None:
            raise ValueError("Эта кампания уже была добавлена в очередь.")

        today = now.replace(hour=0, minute=0, second=0, microsecond=0)
        scheduled_today = select(CampaignSchedule.campaign_id).where(
            CampaignSchedule.created_at >= today,
            CampaignSchedule.status.not_in({"CANCELED", "FAILED"}),
        )
        used_today = int(
            await session.scalar(
                select(func.count())
                .select_from(SalesCampaign)
                .where(
                    SalesCampaign.id != campaign.id,
                    or_(
                        SalesCampaign.started_at >= today,
                        SalesCampaign.id.in_(scheduled_today),
                    ),
                )
            )
            or 0
        )
        if used_today >= max(1, min(20, int(settings.max_campaigns_per_day))):
            raise ValueError("Достигнут дневной лимит кампаний.")

        promo = await _active_promo(session, campaign.promo_code_id)
        if campaign.promo_code_id is not None and promo is None:
            raise ValueError("Промокод стал недоступен после dry-run. Создайте новый черновик.")

        status = "SCHEDULED" if run_at > now + timedelta(seconds=1) else "QUEUED"
        schedule = CampaignSchedule(
            campaign_id=campaign.id,
            scheduled_for=run_at,
            status=status,
        )
        session.add(schedule)
        campaign.status = status
        campaign.error_message = None
        await session.commit()
        await session.refresh(schedule)
        return schedule


async def cancel_campaign(
    session: AsyncSession,
    campaign_id: int,
    admin_telegram_id: int,
) -> str:
    campaign = await session.scalar(
        select(SalesCampaign).where(SalesCampaign.id == campaign_id).with_for_update()
    )
    if campaign is None or campaign.admin_telegram_id != admin_telegram_id:
        raise ValueError("Кампания не найдена.")
    previous_status = campaign.status
    if previous_status not in {"SCHEDULED", "QUEUED", "PROCESSING"}:
        raise ValueError("Кампания уже не выполняется и не ожидает запуска.")
    campaign.status = "CANCELED"
    campaign.completed_at = datetime.now(UTC)
    schedule = await session.scalar(
        select(CampaignSchedule).where(CampaignSchedule.campaign_id == campaign.id)
    )
    if schedule is not None:
        schedule.status = "CANCELED"
        schedule.completed_at = datetime.now(UTC)
    if previous_status != "PROCESSING":
        pending = int(
            await session.scalar(
                select(func.count())
                .select_from(SalesCampaignDelivery)
                .where(
                    SalesCampaignDelivery.campaign_id == campaign.id,
                    SalesCampaignDelivery.status == "PENDING",
                )
            )
            or 0
        )
        await session.execute(
            update(SalesCampaignDelivery)
            .where(
                SalesCampaignDelivery.campaign_id == campaign.id,
                SalesCampaignDelivery.status == "PENDING",
            )
            .values(status="SKIPPED", error_message="Кампания остановлена администратором")
        )
        campaign.skipped_count = max(0, campaign.audience_count - campaign.total_count) + pending
    await session.commit()
    return previous_status


async def recover_campaign_queue(
    session: AsyncSession,
    *,
    force: bool = False,
    now: datetime | None = None,
) -> int:
    cfg = await ensure_campaign_queue_settings(session)
    now_utc = _aware(now) or datetime.now(UTC)
    statement = select(CampaignSchedule, SalesCampaign).join(
        SalesCampaign, SalesCampaign.id == CampaignSchedule.campaign_id
    ).where(CampaignSchedule.status == "RUNNING")
    if not force:
        cutoff = now_utc - timedelta(minutes=max(1, int(cfg.recovery_after_minutes)))
        statement = statement.where(
            or_(CampaignSchedule.claimed_at.is_(None), CampaignSchedule.claimed_at < cutoff)
        )
    rows = (await session.execute(statement)).all()
    recovered = 0
    for schedule, campaign in rows:
        if campaign.status in {"COMPLETED", "PARTIAL", "CANCELED", "FAILED"}:
            schedule.status = campaign.status
            schedule.completed_at = campaign.completed_at or now_utc
        else:
            schedule.status = "QUEUED"
            schedule.claimed_at = None
            campaign.status = "QUEUED"
            campaign.error_message = None
            recovered += 1
    if rows:
        await session.commit()
    return recovered


async def _notify_campaign_result(
    bot: Bot,
    admin_telegram_id: int,
    campaign_id: int,
    result: CampaignRunResult | None,
    error: str | None = None,
) -> None:
    try:
        if result is not None:
            icon = "✅" if result.status == "COMPLETED" else "⚠️" if result.status == "PARTIAL" else "⛔"
            await bot.send_message(
                admin_telegram_id,
                f"{icon} <b>Кампания #{campaign_id}: {escape(result.status)}</b>\n\n"
                f"Доставлено: <b>{result.success}</b>\n"
                f"Ошибок: <b>{result.failed}</b>\n"
                f"Пропущено/ограничено: <b>{result.skipped}</b>",
                parse_mode="HTML",
            )
        else:
            await bot.send_message(
                admin_telegram_id,
                f"❌ <b>Кампания #{campaign_id} не выполнена</b>\n\n{escape(error or 'Неизвестная ошибка')}",
                parse_mode="HTML",
            )
    except Exception:
        logger.exception("Could not notify admin about sales campaign %s", campaign_id)


async def process_campaign_queue_once(
    bot: Bot,
    *,
    now: datetime | None = None,
) -> QueueProcessResult:
    now_utc = _aware(now) or datetime.now(UTC)
    async with SessionFactory() as session:
        cfg = await ensure_campaign_queue_settings(session)
        recovered = await recover_campaign_queue(session, now=now_utc)
        due_statement = (
            select(CampaignSchedule)
            .where(
                CampaignSchedule.status.in_({"SCHEDULED", "QUEUED"}),
                CampaignSchedule.scheduled_for <= now_utc,
            )
            .order_by(CampaignSchedule.scheduled_for, CampaignSchedule.id)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        schedule = await session.scalar(due_statement)
        if schedule is None:
            return QueueProcessResult(recovered=recovered)
        if is_quiet_hours(cfg, now_utc):
            return QueueProcessResult(recovered=recovered, deferred_quiet_hours=True)
        campaign = await session.get(SalesCampaign, schedule.campaign_id)
        if campaign is None:
            schedule.status = "FAILED"
            schedule.last_error = "Кампания не найдена"
            schedule.completed_at = now_utc
            await session.commit()
            return QueueProcessResult(processed=1, recovered=recovered)
        schedule.status = "RUNNING"
        schedule.claimed_at = now_utc
        schedule.last_error = None
        campaign.status = "QUEUED"
        campaign_id = campaign.id
        admin_telegram_id = campaign.admin_telegram_id
        await session.commit()

    try:
        result = await run_campaign(bot, campaign_id, admin_telegram_id)
    except Exception as exc:
        error = str(exc)[:500]
        async with SessionFactory() as session:
            schedule = await session.scalar(
                select(CampaignSchedule).where(CampaignSchedule.campaign_id == campaign_id)
            )
            campaign = await session.get(SalesCampaign, campaign_id)
            if schedule is not None and schedule.status != "CANCELED":
                schedule.status = "FAILED"
                schedule.last_error = error
                schedule.completed_at = datetime.now(UTC)
            if campaign is not None and campaign.status != "CANCELED":
                campaign.status = "FAILED"
                campaign.error_message = error
                campaign.completed_at = datetime.now(UTC)
            await audit_admin_action(
                session,
                admin_telegram_id=admin_telegram_id,
                action="sales_campaign_queue_run",
                status="FAILED",
                details={"campaign_id": campaign_id, "error": error},
                commit=False,
            )
            await session.commit()
        await _notify_campaign_result(bot, admin_telegram_id, campaign_id, None, error)
        return QueueProcessResult(processed=1, recovered=recovered)

    async with SessionFactory() as session:
        schedule = await session.scalar(
            select(CampaignSchedule).where(CampaignSchedule.campaign_id == campaign_id)
        )
        if schedule is not None:
            schedule.status = result.status
            schedule.completed_at = datetime.now(UTC)
            schedule.last_error = None
        await audit_admin_action(
            session,
            admin_telegram_id=admin_telegram_id,
            action="sales_campaign_queue_run",
            status="SUCCESS" if result.status == "COMPLETED" else result.status,
            details={
                "campaign_id": campaign_id,
                "campaign_status": result.status,
                "success": result.success,
                "failed": result.failed,
                "skipped": result.skipped,
            },
            commit=False,
        )
        await session.commit()
    await _notify_campaign_result(bot, admin_telegram_id, campaign_id, result)
    return QueueProcessResult(processed=1, recovered=recovered)


async def campaign_worker_loop(bot: Bot, check_interval_seconds: int | None = None) -> None:
    while True:
        try:
            result = await process_campaign_queue_once(bot)
            if result.processed:
                await asyncio.sleep(0)
                continue
            async with SessionFactory() as session:
                cfg = await ensure_campaign_queue_settings(session)
                interval = check_interval_seconds or max(5, min(300, int(cfg.check_interval_seconds)))
            await asyncio.sleep(interval)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Campaign queue iteration failed")
            await asyncio.sleep(max(5, check_interval_seconds or 15))


async def load_funnel_stats(session: AsyncSession, days: int | None = 30) -> FunnelStats:
    since = None if days is None else datetime.now(UTC) - timedelta(days=max(1, int(days)))
    users_stmt = select(func.count()).select_from(TelegramUser)
    user_ids_stmt = select(TelegramUser.id)
    orders_stmt = select(Order)
    if since is not None:
        users_stmt = users_stmt.where(TelegramUser.created_at >= since)
        user_ids_stmt = user_ids_stmt.where(TelegramUser.created_at >= since)
        orders_stmt = orders_stmt.where(Order.created_at >= since)
    registered_users = int(await session.scalar(users_stmt) or 0)
    registered_user_ids = set((await session.execute(user_ids_stmt)).scalars().all())
    orders = list((await session.execute(orders_stmt.order_by(Order.id))).scalars().all())
    paid = [o for o in orders if o.status in PAID_STATUSES and o.paid_at is not None]
    paid_ids = {o.id for o in paid}
    order_users = {o.telegram_user_id for o in orders}
    paid_buyers = {o.telegram_user_id for o in paid}
    buyer_counts = Counter(o.telegram_user_id for o in paid)
    return FunnelStats(
        days=days,
        registered_users=registered_users,
        new_user_order_users=len(order_users & registered_user_ids),
        created_orders=len(orders),
        unique_order_users=len(order_users),
        paid_orders=len(paid),
        paid_buyers=len(paid_buyers),
        applied_orders=sum(1 for o in paid if o.status == "APPLIED"),
        abandoned_orders=sum(1 for o in orders if o.id not in paid_ids),
        repeat_buyers=sum(1 for count in buyer_counts.values() if count >= 2),
        rub_revenue=sum(int(o.amount or 0) for o in paid if o.currency == "RUB"),
        stars_revenue=sum(int(o.amount or 0) for o in paid if o.currency == "XTR"),
    )
