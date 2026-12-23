from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from aiogram import Bot
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from app.db.session import SessionFactory
from app.models.affiliate import AffiliateCommission, AffiliateManualPayout, AffiliateWithdrawal, ResellerProfile
from app.services.seller_lifecycle import ARCHIVED, locked_profile
from app.services.affiliate import lock_affiliate_settings
from app.models.audit import AdminAuditLog
from app.models.commerce import Order, Plan
from app.models.sales import SalesCampaign
from app.models.store import StoreActionAudit, StoreIssuance, StorePolicy
from app.models.support import SupportTicket
from app.models.system import SystemSettings
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.models.web_portal import WebCustomer, WebIdentity, WebOrder, WebSupportMessage, WebSupportTicket
from app.services.audit import audit_admin_action
from app.services.backups import create_backup, latest_backup
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.vpn_provider import web_vpn_operation
from app.services.sales import cancel_campaign, prepare_campaign_dry_run, queue_campaign
from app.services.system_control import ensure_system_settings
from app.web.auth import authorized_admin


class ClientStateRequest(BaseModel):
    blocked: bool


class SubscriptionActionRequest(BaseModel):
    action: Literal["ENABLE", "DISABLE", "EXTEND", "RESET_TRAFFIC", "REVOKE"]
    days: int = Field(default=30, ge=1, le=3650)


class PlanRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    duration_days: int = Field(ge=1, le=3650)
    price_rub: int = Field(ge=0, le=10_000_000)
    price_stars: int = Field(default=0, ge=0, le=10_000_000)
    device_limit: int = Field(default=2, ge=0, le=100)
    traffic_limit_gb: int = Field(default=0, ge=0, le=1_000_000)
    squad_uuids: list[str] = Field(default_factory=list)
    is_active: bool = True
    sort_order: int = Field(default=100, ge=-10000, le=10000)


class TicketActionRequest(BaseModel):
    message: str | None = Field(default=None, max_length=4000)
    close: bool = False


class CampaignRequest(BaseModel):
    segment: str = Field(min_length=2, max_length=32)
    message_template: str = Field(min_length=2, max_length=4000)
    promo_code_id: int | None = None


class ResellerStateRequest(BaseModel):
    status: Literal["PENDING", "APPROVED", "REJECTED", "SUSPENDED"]


class WithdrawalStateRequest(BaseModel):
    status: Literal["APPROVED", "REJECTED", "PAID"]
    note: str | None = Field(default=None, max_length=1000)


class SystemRequest(BaseModel):
    maintenance_enabled: bool | None = None
    sales_enabled: bool | None = None
    maintenance_message: str | None = Field(default=None, max_length=4000)
    auto_cancel_unpaid_enabled: bool | None = None
    unpaid_order_ttl_hours: int | None = Field(default=None, ge=1, le=720)


def _iso(value) -> str | None:
    return value.isoformat() if value else None


def _plan(row: Plan) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "description": row.description,
        "duration_days": row.duration_days,
        "price_rub": row.price_rub,
        "price_stars": row.price_stars,
        "device_limit": row.device_limit,
        "traffic_limit_gb": row.traffic_limit_gb,
        "squad_uuids": row.squad_uuids,
        "is_active": row.is_active,
        "sort_order": row.sort_order,
    }


def register_admin_routes(app: FastAPI, bot: Bot, remnawave: RemnawaveClient) -> None:
    @app.get("/api/admin/dashboard")
    async def dashboard(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            counts = {}
            for key, model in {
                "telegram_clients": TelegramUser,
                "web_clients": WebCustomer,
                "subscriptions": VpnAccount,
                "bot_orders": Order,
                "web_orders": WebOrder,
                "campaigns": SalesCampaign,
                "resellers": ResellerProfile,
            }.items():
                counts[key] = int(await session.scalar(select(func.count()).select_from(model)) or 0)
            counts["open_support"] = int(
                (await session.scalar(select(func.count()).select_from(SupportTicket).where(SupportTicket.status != "CLOSED")) or 0)
                + (await session.scalar(select(func.count()).select_from(WebSupportTicket).where(WebSupportTicket.status != "CLOSED")) or 0)
            )
            system = await ensure_system_settings(session)
            try:
                backup = latest_backup()
            except Exception:
                backup = None
            return {
                "admin": {"telegram_id": admin.telegram_id, "username": admin.username},
                "counts": counts,
                "system": {
                    "sales_enabled": system.sales_enabled,
                    "maintenance_enabled": system.maintenance_enabled,
                },
                "last_backup": {"name": backup.name, "created_at": _iso(backup.created_at)} if backup else None,
            }

    @app.get("/api/admin/clients")
    async def clients(q: str = "", limit: int = 100, authorization: str | None = Header(default=None)):
        limit = max(1, min(limit, 250))
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            stmt = select(TelegramUser).order_by(TelegramUser.id.desc()).limit(limit)
            if q.strip():
                needle = f"%{q.strip()}%"
                conditions = [TelegramUser.username.ilike(needle), TelegramUser.first_name.ilike(needle)]
                if q.strip().lstrip("-").isdigit():
                    conditions.append(TelegramUser.telegram_id == int(q.strip()))
                stmt = stmt.where(or_(*conditions))
            rows = (await session.execute(stmt)).scalars().all()
            result = []
            for row in rows:
                subscriptions = int(await session.scalar(select(func.count()).select_from(VpnAccount).where(VpnAccount.telegram_user_id == row.id)) or 0)
                identity = await session.scalar(select(WebIdentity).where(WebIdentity.telegram_user_id == row.id))
                result.append({
                    "id": row.id,
                    "telegram_id": row.telegram_id,
                    "username": row.username,
                    "name": " ".join(filter(None, [row.first_name, row.last_name])),
                    "email": identity.email if identity else None,
                    "subscriptions": subscriptions,
                    "trial_used": row.trial_used,
                    "blocked": row.is_blocked,
                    "created_at": _iso(row.created_at),
                })
            return result

    @app.get("/api/admin/clients/{client_id}")
    async def client_detail(client_id: int, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            user = await session.get(TelegramUser, client_id)
            if user is None:
                raise HTTPException(status_code=404, detail="Клиент не найден")
            accounts = (await session.execute(select(VpnAccount).where(VpnAccount.telegram_user_id == user.id))).scalars().all()
            remote_accounts = []
            for account in accounts:
                try:
                    remote = await remnawave.get_user(account.remnawave_user_id) or {}
                except Exception:
                    remote = {}
                remote_accounts.append({
                    "id": account.id,
                    "remnawave_user_id": account.remnawave_user_id,
                    "username": remote.get("username") or account.remnawave_username,
                    "status": remote.get("status") or "UNKNOWN",
                    "expire_at": remote.get("expireAt"),
                    "source": account.source,
                })
            identity = await session.scalar(select(WebIdentity).where(WebIdentity.telegram_user_id == user.id))
            orders = int(await session.scalar(select(func.count()).select_from(Order).where(Order.telegram_user_id == user.id)) or 0)
            return {
                "id": user.id,
                "telegram_id": user.telegram_id,
                "username": user.username,
                "name": " ".join(filter(None, [user.first_name, user.last_name])),
                "email": identity.email if identity else None,
                "blocked": user.is_blocked,
                "trial_used": user.trial_used,
                "orders": orders,
                "subscriptions": remote_accounts,
            }

    @app.patch("/api/admin/clients/{client_id}")
    async def client_state(client_id: int, payload: ClientStateRequest, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            user = await session.get(TelegramUser, client_id)
            if user is None:
                raise HTTPException(status_code=404, detail="Клиент не найден")
            if user.telegram_id == admin.telegram_id and payload.blocked:
                raise HTTPException(status_code=409, detail="Нельзя заблокировать собственный профиль администратора")
            user.is_blocked = payload.blocked
            identity = await session.scalar(select(WebIdentity).where(WebIdentity.telegram_user_id == user.id))
            if identity is not None:
                web_customer = await session.get(WebCustomer, identity.web_customer_id)
                if web_customer is not None:
                    web_customer.is_blocked = payload.blocked
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_CLIENT_BLOCK" if payload.blocked else "WEB_CLIENT_UNBLOCK", telegram_user_id=user.id)
            return {"ok": True, "blocked": user.is_blocked}

    @app.post("/api/admin/subscriptions/{account_id}/action")
    async def subscription_action(account_id: int, payload: SubscriptionActionRequest, authorization: str | None = Header(default=None), idempotency_key: str | None = Header(default=None, alias="Idempotency-Key", max_length=36)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            account = await session.get(VpnAccount, account_id)
            if account is None:
                raise HTTPException(status_code=404, detail="Подписка не найдена")
            try:
                operation = web_vpn_operation(remnawave, f"admin:{admin.id}", idempotency_key)
            except RemnawaveError as exc:
                raise HTTPException(status_code=400, detail="Обновите страницу перед выполнением операции") from exc
            action_map = {
                "ENABLE": lambda: operation.enable_user(account.remnawave_user_id),
                "DISABLE": lambda: operation.disable_user(account.remnawave_user_id),
                "EXTEND": lambda: operation.extend_user(account.remnawave_user_id, payload.days),
                "RESET_TRAFFIC": lambda: operation.reset_traffic(account.remnawave_user_id),
                "REVOKE": lambda: operation.revoke_subscription(account.remnawave_user_id),
            }
            try:
                result = await action_map[payload.action]()
            except Exception as exc:
                await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action=f"WEB_SUBSCRIPTION_{payload.action}", status="FAILED", telegram_user_id=account.telegram_user_id, vpn_account_id=account.id, remnawave_user_id=account.remnawave_user_id, details={"error": str(exc)[:500]})
                raise HTTPException(status_code=502, detail=f"Ошибка Remnawave: {str(exc)[:300]}") from exc
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action=f"WEB_SUBSCRIPTION_{payload.action}", telegram_user_id=account.telegram_user_id, vpn_account_id=account.id, remnawave_user_id=account.remnawave_user_id, details={"days": payload.days if payload.action == "EXTEND" else None})
            return {"ok": True, "result": result}

    @app.get("/api/admin/plans")
    async def plans(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            rows = (await session.execute(select(Plan).order_by(Plan.sort_order, Plan.id))).scalars().all()
            return [_plan(row) for row in rows]

    @app.post("/api/admin/plans")
    async def plan_create(payload: PlanRequest, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            row = Plan(**payload.model_dump())
            session.add(row)
            await session.flush()
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_PLAN_CREATE", details={"plan_id": row.id, "name": row.name})
            return _plan(row)

    @app.put("/api/admin/plans/{plan_id}")
    async def plan_update(plan_id: int, payload: PlanRequest, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            row = await session.get(Plan, plan_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Тариф не найден")
            for key, value in payload.model_dump().items():
                setattr(row, key, value)
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_PLAN_UPDATE", details={"plan_id": row.id})
            return _plan(row)

    @app.get("/api/admin/orders")
    async def orders(limit: int = 100, authorization: str | None = Header(default=None)):
        limit = max(1, min(limit, 250))
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            bot_rows = (await session.execute(select(Order).order_by(Order.id.desc()).limit(limit))).scalars().all()
            web_rows = (await session.execute(select(WebOrder).order_by(WebOrder.id.desc()).limit(limit))).scalars().all()
            combined = [
                {"source": "TELEGRAM", "id": row.public_id, "customer_id": row.telegram_user_id, "amount": row.amount, "currency": row.currency, "status": row.status, "created_at": _iso(row.created_at)} for row in bot_rows
            ] + [
                {"source": "WEB", "id": row.public_id, "customer_id": row.web_customer_id, "amount": row.amount, "currency": row.currency, "status": row.status, "created_at": _iso(row.created_at)} for row in web_rows
            ]
            return sorted(combined, key=lambda row: row["created_at"] or "", reverse=True)[:limit]

    @app.get("/api/admin/support")
    async def support(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            bot_rows = (await session.execute(select(SupportTicket).order_by(SupportTicket.updated_at.desc()).limit(100))).scalars().all()
            web_rows = (await session.execute(select(WebSupportTicket).order_by(WebSupportTicket.updated_at.desc()).limit(100))).scalars().all()
            return ([{"source": "TELEGRAM", "id": row.public_id, "status": row.status, "category": row.category, "preview": row.last_message_preview, "updated_at": _iso(row.updated_at)} for row in bot_rows] +
                    [{"source": "WEB", "id": row.public_id, "status": row.status, "category": row.category, "subject": row.subject, "preview": row.last_message_preview, "updated_at": _iso(row.updated_at)} for row in web_rows])

    @app.post("/api/admin/support/web/{public_id}")
    async def support_action(public_id: str, payload: TicketActionRequest, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            ticket = await session.scalar(select(WebSupportTicket).where(WebSupportTicket.public_id == public_id))
            if ticket is None:
                raise HTTPException(status_code=404, detail="Обращение не найдено")
            if payload.message:
                session.add(WebSupportMessage(ticket_id=ticket.id, sender_type="ADMIN", sender_admin_telegram_id=admin.telegram_id, text=payload.message))
                ticket.last_message_preview = payload.message[:240]
            if payload.close:
                ticket.status = "CLOSED"
                ticket.closed_at = datetime.now(UTC)
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_SUPPORT_REPLY", details={"ticket": public_id, "closed": payload.close})
            return {"ok": True}

    @app.get("/api/admin/campaigns")
    async def campaigns(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            rows = (await session.execute(select(SalesCampaign).order_by(SalesCampaign.id.desc()).limit(100))).scalars().all()
            return [{"id": row.id, "segment": row.segment, "status": row.status, "audience_count": row.audience_count, "total_count": row.total_count, "success_count": row.success_count, "failed_count": row.failed_count, "sample": row.dry_run_sample, "created_at": _iso(row.created_at)} for row in rows]

    @app.post("/api/admin/campaigns")
    async def campaign_create(payload: CampaignRequest, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            row = SalesCampaign(admin_telegram_id=admin.telegram_id, segment=payload.segment.upper(), message_template=payload.message_template, promo_code_id=payload.promo_code_id, status="DRAFT")
            session.add(row)
            await session.flush()
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_CAMPAIGN_CREATE", details={"campaign_id": row.id})
            return {"id": row.id, "status": row.status}

    @app.post("/api/admin/campaigns/{campaign_id}/dry-run")
    async def campaign_dry_run(campaign_id: int, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            row = await session.get(SalesCampaign, campaign_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Кампания не найдена")
            try:
                result = await prepare_campaign_dry_run(session, row, remnawave)
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_CAMPAIGN_DRY_RUN", details={"campaign_id": row.id, "selected": result.selected_count})
            return {"audience_count": result.audience_count, "selected_count": result.selected_count, "truncated_count": result.truncated_count, "api_errors": result.api_errors, "sample": result.sample}

    @app.post("/api/admin/campaigns/{campaign_id}/queue")
    async def campaign_queue(campaign_id: int, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
        try:
            schedule = await queue_campaign(campaign_id, admin.telegram_id)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        async with SessionFactory() as session:
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_CAMPAIGN_QUEUE", details={"campaign_id": campaign_id})
        return {"ok": True, "status": schedule.status, "scheduled_for": _iso(schedule.scheduled_for)}

    @app.post("/api/admin/campaigns/{campaign_id}/cancel")
    async def campaign_cancel(campaign_id: int, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            try:
                status = await cancel_campaign(session, campaign_id, admin.telegram_id)
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_CAMPAIGN_CANCEL", details={"campaign_id": campaign_id})
            return {"ok": True, "status": status}

    @app.get("/api/admin/partners")
    async def partners(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            resellers = (await session.execute(select(ResellerProfile).order_by(ResellerProfile.id.desc()).limit(100))).scalars().all()
            withdrawals = (await session.execute(select(AffiliateWithdrawal).order_by(AffiliateWithdrawal.id.desc()).limit(100))).scalars().all()
            totals = (await session.execute(select(AffiliateCommission.currency, func.sum(AffiliateCommission.commission_minor)).group_by(AffiliateCommission.currency))).all()
            return {
                "commission_totals": [{"currency": currency, "amount_minor": int(amount or 0)} for currency, amount in totals],
                "resellers": [{"id": row.id, "owner_user_id": row.owner_user_id, "store_name": row.store_name, "slug": row.slug, "status": row.status} for row in resellers],
                "withdrawals": [{"id": row.id, "user_id": row.referrer_user_id, "currency": row.currency, "amount_minor": row.amount_minor, "status": row.status, "requested_at": _iso(row.requested_at)} for row in withdrawals],
            }

    @app.patch("/api/admin/resellers/{profile_id}")
    async def reseller_state(profile_id: int, payload: ResellerStateRequest, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            row = await locked_profile(session, profile_id, write=True)
            if row is None:
                raise HTTPException(status_code=404, detail="Магазин не найден")
            if row.status == ARCHIVED:
                raise HTTPException(status_code=409, detail="Магазин в архиве")
            row.status = payload.status
            row.reviewed_by_telegram_id = admin.telegram_id
            row.reviewed_at = datetime.now(UTC)
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_RESELLER_STATUS", details={"profile_id": row.id, "status": row.status})
            return {"ok": True, "status": row.status}

    @app.patch("/api/admin/withdrawals/{withdrawal_id}")
    async def withdrawal_state(withdrawal_id: int, payload: WithdrawalStateRequest, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            await lock_affiliate_settings(session)
            row = await session.get(AffiliateWithdrawal, withdrawal_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Заявка не найдена")
            manual = await session.scalar(select(AffiliateManualPayout.withdrawal_id).where(
                AffiliateManualPayout.withdrawal_id == row.id,
            ))
            if manual is not None:
                raise HTTPException(status_code=409, detail="Ручная выплата уже зафиксирована")
            row.status = payload.status
            row.admin_telegram_id = admin.telegram_id
            row.admin_note = payload.note
            row.reviewed_at = datetime.now(UTC)
            if payload.status == "PAID":
                row.paid_at = datetime.now(UTC)
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_WITHDRAWAL_STATUS", details={"withdrawal_id": row.id, "status": row.status})
            return {"ok": True, "status": row.status}

    @app.get("/api/admin/stores")
    async def stores(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            policies = (await session.execute(select(StorePolicy).order_by(StorePolicy.id.desc()).limit(100))).scalars().all()
            issuances = (await session.execute(select(StoreIssuance).order_by(StoreIssuance.id.desc()).limit(100))).scalars().all()
            return {
                "policies": [{"id": row.id, "reseller_profile_id": row.reseller_profile_id, "allowed_duration_days": row.allowed_duration_days, "max_devices": row.max_devices, "monthly_issue_limit": row.monthly_issue_limit, "can_issue": row.can_issue} for row in policies],
                "issuances": [{"id": row.public_id, "reseller_profile_id": row.reseller_profile_id, "customer_user_id": row.customer_user_id, "days": row.requested_days, "devices": row.requested_device_limit, "status": row.status, "created_at": _iso(row.created_at)} for row in issuances],
            }

    @app.get("/api/admin/system")
    async def system(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            row = await ensure_system_settings(session)
            try:
                nodes = await remnawave.get_nodes()
                remnawave_ok = True
            except Exception:
                nodes, remnawave_ok = [], False
            try:
                backup = latest_backup()
            except Exception:
                backup = None
            return {"maintenance_enabled": row.maintenance_enabled, "sales_enabled": row.sales_enabled, "maintenance_message": row.maintenance_message, "auto_cancel_unpaid_enabled": row.auto_cancel_unpaid_enabled, "unpaid_order_ttl_hours": row.unpaid_order_ttl_hours, "remnawave_ok": remnawave_ok, "nodes": nodes, "last_backup": {"name": backup.name, "created_at": _iso(backup.created_at)} if backup else None}

    @app.patch("/api/admin/system")
    async def system_update(payload: SystemRequest, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
            row = await ensure_system_settings(session)
            for key, value in payload.model_dump(exclude_none=True).items():
                setattr(row, key, value)
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_SYSTEM_UPDATE", details=payload.model_dump(exclude_none=True))
            return {"ok": True}

    @app.post("/api/admin/backups")
    async def backup_create(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            _, _, admin = await authorized_admin(session, authorization)
        try:
            backup = await create_backup(prefix="wps_vpn_web_admin")
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Backup не создан: {str(exc)[:300]}") from exc
        async with SessionFactory() as session:
            await audit_admin_action(session, admin_telegram_id=admin.telegram_id, action="WEB_BACKUP_CREATE", details={"name": backup.name})
        return {"ok": True, "name": backup.name, "created_at": _iso(backup.created_at), "size": backup.size}

    @app.get("/api/admin/audit")
    async def audit(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            await authorized_admin(session, authorization)
            rows = (await session.execute(select(AdminAuditLog).order_by(AdminAuditLog.id.desc()).limit(200))).scalars().all()
            return [{"id": row.id, "admin_telegram_id": row.admin_telegram_id, "action": row.action, "status": row.status, "telegram_user_id": row.telegram_user_id, "remnawave_user_id": row.remnawave_user_id, "details": row.details, "created_at": _iso(row.created_at)} for row in rows]
