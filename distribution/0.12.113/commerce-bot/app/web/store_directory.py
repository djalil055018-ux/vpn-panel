import asyncio
import hmac
import os
from typing import Literal
from uuid import UUID

from aiogram import Bot
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field

from app.db.session import SessionFactory
from app.core.config import get_settings
from app.models.affiliate import ResellerProfile
from app.services.seller_lifecycle import ARCHIVED, ArchiveConflict, archive_store
from app.services import affiliate_report
from app.services.broadcast_report import broadcast_report
from app.services.subscription_activity import read_activity
from app.services.subscription_reminders import queue_reminders, ReminderUnavailable
from app.services.affiliate import ManualPayoutError, record_manual_payout
from app.services.payout_notices import deliver_payout_notice
from app.services.store_directory import account_summary, client_details, client_page, shop_page


def require_directory_key(supplied: str):
    secret = os.environ.get("PAUK_STORE_DIRECTORY_KEY", "").encode()
    if len(secret) < 32 or not hmac.compare_digest(secret, supplied.encode()):
        raise HTTPException(status_code=404)


class ManualPayoutInput(BaseModel):
    partner_id: int = Field(gt=0, le=2_147_483_647, strict=True)
    currency: Literal["RUB", "XTR"]
    amount_minor: int = Field(gt=0, le=999_999_999_999, strict=True)
    request_id: UUID
    owner_account_id: UUID


class SubscriptionReminderInput(BaseModel):
    request_id: UUID
    owner_account_id: UUID


class ArchiveShopInput(BaseModel):
    owner_account_id: UUID
    expected_name: str = Field(min_length=1, max_length=64)
    expected_slug: str = Field(min_length=1, max_length=40)
    expected_status: str = Field(min_length=1, max_length=24)
    confirmation: str = Field(min_length=1, max_length=32)


def register_store_directory(app: FastAPI, provider, bot: Bot):
    @app.post("/api/internal/pauk/seller-admin/{profile_id}/archive", include_in_schema=False)
    async def archive_shop(
        profile_id: int,
        payload: ArchiveShopInput,
        response: Response,
        x_pauk_store_directory_key: str = Header(default=""),
    ):
        require_directory_key(x_pauk_store_directory_key)
        response.headers["Cache-Control"] = "private, no-store"
        if not 0 < profile_id <= 2_147_483_647:
            raise HTTPException(status_code=404)
        async with SessionFactory() as session:
            try:
                changed = await archive_store(session, profile_id=profile_id, **payload.model_dump())
            except ArchiveConflict as error:
                raise HTTPException(status_code=409, detail=str(error)) from None
        return {"id": profile_id, "status": ARCHIVED, "changed": changed}

    @app.post("/api/internal/pauk/subscription-reminders", include_in_schema=False)
    async def subscription_reminder(
        payload: SubscriptionReminderInput,
        response: Response,
        x_pauk_store_directory_key: str = Header(default=""),
    ):
        require_directory_key(x_pauk_store_directory_key)
        response.headers['Cache-Control']='private, no-store'
        parent_id=get_settings().start_notice_broadcast_id
        if not parent_id:
            raise HTTPException(status_code=409,detail='broadcast_missing')
        try:
            return await queue_reminders(parent_id,str(payload.request_id),str(payload.owner_account_id))
        except ReminderUnavailable as error:
            raise HTTPException(status_code=409,detail=str(error)) from None

    @app.get("/api/internal/pauk/subscription-notice", include_in_schema=False)
    async def subscription_notice(
        response: Response,
        x_pauk_store_directory_key: str = Header(default=""),
        status: Literal["all", "sent", "waiting"] = "all",
        migration: Literal["all", "current", "legacy", "both", "unknown"] = "all",
        page: int = Query(default=0, ge=0, le=10_000),
    ):
        require_directory_key(x_pauk_store_directory_key)
        response.headers["Cache-Control"] = "private, no-store"
        broadcast_id = get_settings().start_notice_broadcast_id
        if not broadcast_id:
            raise HTTPException(status_code=503, detail="Уведомление при запуске бота не настроено")
        activity = await read_activity()
        async with SessionFactory() as session:
            result = await broadcast_report(session, broadcast_id, status, page, activity, migration)
        if result is None:
            raise HTTPException(status_code=404, detail="Рассылка не найдена")
        return result

    @app.post("/api/internal/pauk/referral-payouts", include_in_schema=False)
    async def referral_payout(
        payload: ManualPayoutInput,
        response: Response,
        background: BackgroundTasks,
        x_pauk_store_directory_key: str = Header(default=""),
    ):
        require_directory_key(x_pauk_store_directory_key)
        response.headers["Cache-Control"] = "private, no-store"
        async with SessionFactory() as session:
            try:
                payout_id = await record_manual_payout(
                    session, partner_id=payload.partner_id, currency=payload.currency,
                    amount_minor=payload.amount_minor, request_id=str(payload.request_id),
                    owner_account_id=str(payload.owner_account_id),
                )
            except ManualPayoutError as error:
                raise HTTPException(status_code=409, detail=str(error)) from None
        background.add_task(deliver_payout_notice, bot, payout_id)
        return {"id": payout_id}

    @app.get("/api/internal/pauk/referrals", include_in_schema=False)
    async def referrals(
        response: Response,
        x_pauk_store_directory_key: str = Header(default=""),
        view: Literal["balances", "payments", "payouts"] = "balances",
        partner: int | None = Query(default=None, ge=1, le=2_147_483_647),
        page: int = Query(default=0, ge=0, le=10_000),
    ):
        require_directory_key(x_pauk_store_directory_key)
        response.headers["Cache-Control"] = "private, no-store"
        query = {"balances": affiliate_report.balances, "payments": affiliate_report.payments,
                 "payouts": affiliate_report.payouts}[view]
        size = 20
        async with SessionFactory() as session:
            records, total = await query(session, page, size, partner)
        return {"rows": records, "total": total, "size": size}

    @app.get("/api/internal/pauk/store-directory", include_in_schema=False)
    async def directory(
        response: Response,
        x_pauk_store_directory_key: str = Header(default=""),
        store: int | None = Query(default=None, ge=1, le=2_147_483_647),
        archived: bool = False,
        page: int = Query(default=0, ge=0, le=100_000),
    ):
        require_directory_key(x_pauk_store_directory_key)
        response.headers["Cache-Control"] = "private, no-store"
        size = 12
        async with SessionFactory() as session:
            if store is None:
                records, total = await shop_page(session, page, size, archived=archived)
                return {"shops": records, "total": total, "page": page, "size": size}
            profile = await session.get(ResellerProfile, store)
            if profile is None:
                raise HTTPException(status_code=404)
            records, total = await client_page(session, profile, page, size, include_web=True)
            accounts, dates = await client_details(session, profile, customer_ids_on_page=[row.id for row in records])
            shop = {"id": profile.id, "name": profile.store_name, "slug": profile.slug, "status": profile.status}
        concurrency = asyncio.Semaphore(8)

        async def lookup(account):
            async with concurrency:
                try:
                    return await asyncio.wait_for(account_summary(provider, account), timeout=2)
                except TimeoutError:
                    return {"account_id": str(account.remnawave_user_id), "name": account.remnawave_username,
                            "source": account.source, "status": None, "expires_at": None, "device_limit": None}

        async def serialize(row):
            return {
                "id": row.id, "telegram_id": str(row.telegram_id) if row.telegram_id else None,
                "email": getattr(row, "email", None), "username": row.username,
                "name": " ".join(part for part in (row.first_name, row.last_name) if part),
                "referred_at": dates.get(row.id),
                "subscriptions": await asyncio.gather(*(lookup(account) for account in accounts.get(row.id, ()))),
            }

        return {
            "shop": shop, "clients": await asyncio.gather(*(serialize(row) for row in records)),
            "total": total, "page": page, "size": size,
        }
