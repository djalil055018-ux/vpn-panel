from __future__ import annotations
from app.services.payment_preflight import check_order_target, check_subscription_target, checked_payment_state, payment_block_message

import hashlib
import hmac
import logging
import base64
import time
import secrets
from collections import defaultdict, deque
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from html import escape
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlparse

import httpx
from aiogram import Bot
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.commerce import Order, PaymentGateway, Plan, YooMoneyPaymentEvent
from app.models.devices import DevicePurchase
from app.models.customer_portal import CustomerDevicePurchase
from app.models.setup import SetupPlatform
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.models.web_portal import WebCustomer, WebOrder, WebSupportMessage, WebSupportTicket, WebVpnAccount
from app.services.commerce import apply_paid_order
from app.services.affiliate import branded_link_context, customer_subscription_url
from app.services.devices import apply_device_purchase, apply_native_device_purchase, ensure_device_settings
from app.services.engagement import finalize_engagement_after_order
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.vpn_provider import web_vpn_operation
from app.services.sales_notifications import notify_admins_sale
from app.services.message_ui import get_message_icons
from app.services.ui import get_ui_text
from app.services.panel_links import customer_panel_url
from app.services.subscription_activity import branded_origin, is_profile_request, record_brand_update, relay_headers
from app.services.system_control import ensure_system_settings
from app.services.trials import resolve_trial_squad_uuids
from app.services.web_portal import (
    apply_web_order,
    create_web_customer,
    create_web_order,
    get_web_customer_by_token,
    issue_web_trial,
)
from app.web.admin import register_admin_routes
from app.web.auth import register_auth_routes
from app.web.customer import register_customer_routes
from app.web.telegram_miniapp import register_telegram_miniapp_routes

log = logging.getLogger(__name__)
settings = get_settings()
WEB_STATIC_DIR = Path(__file__).resolve().parent / "static"
WEB_MINIAPP_DIR = WEB_STATIC_DIR / "miniapp"


class WebOrderRequest(BaseModel):
    plan_id: int
    target_account_id: int | None = None


class WebTicketRequest(BaseModel):
    category: str = Field(default="OTHER", max_length=32)
    subject: str = Field(min_length=3, max_length=160)
    message: str = Field(min_length=2, max_length=4000)


class WebMessageRequest(BaseModel):
    message: str = Field(min_length=2, max_length=4000)


_request_windows: dict[str, deque[float]] = defaultdict(deque)


def _check_rate_limit(key: str, *, limit: int, seconds: int) -> None:
    now = time.monotonic()
    window = _request_windows[key]
    while window and window[0] <= now - seconds:
        window.popleft()
    if len(window) >= limit:
        raise HTTPException(status_code=429, detail="Слишком много запросов. Попробуйте немного позже.")
    window.append(now)


def _remote_key(request: Request, scope: str) -> str:
    from app.services.request_identity import rate_limit_identity
    config = get_settings()
    return rate_limit_identity(request, scope, bridge_secret=config.customer_portal_bridge_secret,
                               proxy_secret=config.web_proxy_secret)


async def _authorized_customer(session, authorization: str | None) -> WebCustomer:
    scheme, _, token = str(authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Требуется веб-сессия")
    customer = await get_web_customer_by_token(session, token.strip())
    if customer is None:
        raise HTTPException(status_code=401, detail="Веб-сессия недействительна")
    return customer


def _plan_json(plan: Plan) -> dict:
    return {
        "id": plan.id,
        "name": plan.name,
        "description": plan.description,
        "duration_days": plan.duration_days,
        "price_rub": plan.price_rub,
        "device_limit": plan.device_limit,
        "traffic_limit_gb": plan.traffic_limit_gb,
    }


def _customer_json(customer: WebCustomer) -> dict:
    return {
        "id": customer.public_id,
        "display_name": customer.display_name,
        "trial_used": customer.trial_used,
        "created_at": customer.created_at,
    }


async def _account_json(account: WebVpnAccount, remnawave: RemnawaveClient) -> dict:
    try:
        remote = await remnawave.get_user(account.remnawave_user_id) or {}
    except Exception:
        remote = {}
    return {
        "id": account.id,
        "username": remote.get("username") or account.remnawave_username,
        "status": remote.get("status") or "UNKNOWN",
        "expire_at": remote.get("expireAt"),
        "subscription_url": remote.get("subscriptionUrl"),
        "device_limit": remote.get("hwidDeviceLimit"),
        "traffic_limit_bytes": remote.get("trafficLimitBytes"),
        "source": account.source,
    }


def _order_json(order: WebOrder, plan: Plan | None, payment_url: str) -> dict:
    return {
        "id": order.public_id,
        "plan": _plan_json(plan) if plan else None,
        "account_id": order.target_web_vpn_account_id,
        "amount": order.amount,
        "currency": order.currency,
        "status": order.status,
        "payment_url": payment_url,
        "error": order.error_message if order.status == "APPLY_FAILED" else None,
        "created_at": order.created_at,
        "paid_at": order.paid_at,
        "applied_at": order.applied_at,
    }


def _app_version() -> str:
    try:
        return (Path(__file__).resolve().parents[2] / "VERSION").read_text(encoding="utf-8").strip() or "unknown"
    except Exception:
        return "unknown"


def _canonical_signature_string(params: dict[str, str]) -> str:
    items = sorted((k, v) for k, v in params.items() if k != "sign")
    return urlencode(items, doseq=False, quote_via=quote, safe="~")


def verify_yoomoney_signature(params: dict[str, str], secret: str) -> bool:
    provided = (params.get("sign") or "").strip().lower()
    if not secret or not provided:
        return False
    canonical = _canonical_signature_string(params)
    expected = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided)


def _bool_text(value: str | None) -> bool:
    return str(value or "").strip().lower() == "true"


def _payment_label(public_id: str) -> str:
    return f"vpn_{public_id}"


def _checkout_html(*, order: Order, plan: Plan, wallet: str, base_url: str) -> str:
    amount = f"{Decimal(order.amount):.2f}"
    label = _payment_label(order.public_id)
    success_url = f"{base_url.rstrip('/')}/payment/success?order={quote(order.public_id)}"
    safe_name = escape(plan.name)
    return f"""<!doctype html>
<html lang=\"ru\"><head>
<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover,interactive-widget=resizes-content\">
<title>Оплата VPN</title>
<style>
*{{box-sizing:border-box}} body{{font-family:system-ui,-apple-system,sans-serif;background:#f5f5f5;margin:0;padding:clamp(12px,4vw,24px);color:#111;overflow-wrap:anywhere}}
.card{{width:100%;max-width:520px;margin:clamp(18px,8vh,72px) auto;background:#fff;border-radius:20px;padding:clamp(20px,6vw,24px);box-shadow:0 8px 32px #0001}}
.amount{{font-size:32px;font-weight:750;margin:12px 0 20px}} .muted{{color:#666}}
button{{width:100%;border:0;border-radius:14px;padding:15px;margin-top:12px;font-size:16px;font-weight:650;cursor:pointer}}
.primary{{background:#7a34ff;color:white}} .secondary{{background:#eee;color:#111}}
small{{display:block;margin-top:18px;color:#777;line-height:1.45}}
</style></head><body><div class=\"card\">
<h2>VPN · {safe_name}</h2>
<div class=\"muted\">Заказ #{order.id} · {plan.duration_days} дней</div>
<div class=\"amount\">{amount} ₽</div>
<form method=\"POST\" action=\"https://yoomoney.ru/quickpay/confirm\">
<input type=\"hidden\" name=\"receiver\" value=\"{escape(wallet)}\">
<input type=\"hidden\" name=\"label\" value=\"{escape(label)}\">
<input type=\"hidden\" name=\"quickpay-form\" value=\"button\">
<input type=\"hidden\" name=\"sum\" value=\"{amount}\">
<input type=\"hidden\" name=\"successURL\" value=\"{escape(success_url)}\">
<button class=\"primary\" name=\"paymentType\" value=\"PC\">Оплатить кошельком ЮMoney</button>
<button class=\"secondary\" name=\"paymentType\" value=\"AC\">Оплатить банковской картой</button>
</form>
<small>После подтверждения перевода ЮMoney отправит защищённое уведомление нашему серверу. Подписка будет активирована автоматически. Не закрывайте Telegram — уведомление придёт туда.</small>
</div></body></html>"""


def _web_checkout_html(*, order: WebOrder, plan: Plan, wallet: str, portal_url: str) -> str:
    amount = f"{Decimal(order.amount):.2f}"
    label = f"web_{order.public_id}"
    success_url = customer_panel_url() or portal_url
    safe_name = escape(plan.name)
    return f"""<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover,interactive-widget=resizes-content">
<title>Оплата PAUK VPN</title>
<style>
*{{box-sizing:border-box}} body{{font-family:system-ui,-apple-system,sans-serif;background:#07131f;margin:0;padding:clamp(12px,4vw,24px);color:#f3fbff;overflow-wrap:anywhere}}
.card{{width:100%;max-width:520px;margin:clamp(18px,8vh,72px) auto;background:#0e2233;border:1px solid #1a4058;border-radius:24px;padding:clamp(20px,6vw,28px);box-shadow:0 20px 70px #0008}}
.brand{{color:#c2ff3a;font-weight:800;letter-spacing:.08em}} .amount{{font-size:36px;font-weight:800;margin:14px 0 22px}} .muted{{color:#a8ada3}}
button{{width:100%;border:0;border-radius:14px;padding:15px;margin-top:12px;font-size:16px;font-weight:750;cursor:pointer}}
.primary{{background:#c2ff3a;color:#11150a}} .secondary{{background:#e8f3f6;color:#07131f}}
small{{display:block;margin-top:20px;color:#9bb6c7;line-height:1.5}}
</style></head><body><div class="card">
<div class="brand">PAUK VPN</div><h2>{safe_name}</h2>
<div class="muted">{plan.duration_days} дней · до {plan.device_limit} устройств</div>
<div class="amount">{amount} ₽</div>
<form method="POST" action="https://yoomoney.ru/quickpay/confirm">
<input type="hidden" name="receiver" value="{escape(wallet)}">
<input type="hidden" name="label" value="{escape(label)}">
<input type="hidden" name="quickpay-form" value="button">
<input type="hidden" name="sum" value="{amount}">
<input type="hidden" name="successURL" value="{escape(success_url)}">
<button class="primary" name="paymentType" value="PC">Оплатить кошельком ЮMoney</button>
<button class="secondary" name="paymentType" value="AC">Оплатить банковской картой</button>
</form>
<small>ЮMoney подтвердит перевод защищённым уведомлением. После оплаты вы вернётесь в личный кабинет, где появится ссылка подписки. Повторно платить не нужно.</small>
</div></body></html>"""


def _device_checkout_html(*, purchase: DevicePurchase, wallet: str, base_url: str) -> str:
    amount = f"{Decimal(purchase.amount_rub):.2f}"
    label = f"device_{purchase.public_id}"
    success_url = f"{base_url.rstrip('/')}/payment/success?device={quote(purchase.public_id)}"
    return f"""<!doctype html>
<html lang=\"ru\"><head>
<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover,interactive-widget=resizes-content\">
<title>Дополнительное устройство</title>
<style>
*{{box-sizing:border-box}} body{{font-family:system-ui,-apple-system,sans-serif;background:#f5f5f5;margin:0;padding:clamp(12px,4vw,24px);color:#111;overflow-wrap:anywhere}}
.card{{width:100%;max-width:520px;margin:clamp(18px,8vh,72px) auto;background:#fff;border-radius:20px;padding:clamp(20px,6vw,24px);box-shadow:0 8px 32px #0001}}
.amount{{font-size:32px;font-weight:750;margin:12px 0 20px}} .muted{{color:#666}}
button{{width:100%;border:0;border-radius:14px;padding:15px;margin-top:12px;font-size:16px;font-weight:650;cursor:pointer}}
.primary{{background:#7a34ff;color:white}} .secondary{{background:#eee;color:#111}}
small{{display:block;margin-top:18px;color:#777;line-height:1.45}}
</style></head><body><div class=\"card\">
<h2>VPN · +1 устройство</h2>
<div class=\"muted\">Лимит {purchase.old_limit} → {purchase.new_limit}</div>
<div class=\"amount\">{amount} ₽</div>
<form method=\"POST\" action=\"https://yoomoney.ru/quickpay/confirm\">
<input type=\"hidden\" name=\"receiver\" value=\"{escape(wallet)}\">
<input type=\"hidden\" name=\"label\" value=\"{escape(label)}\">
<input type=\"hidden\" name=\"quickpay-form\" value=\"button\">
<input type=\"hidden\" name=\"sum\" value=\"{amount}\">
<input type=\"hidden\" name=\"successURL\" value=\"{escape(success_url)}\">
<button class=\"primary\" name=\"paymentType\" value=\"PC\">Оплатить кошельком ЮMoney</button>
<button class=\"secondary\" name=\"paymentType\" value=\"AC\">Оплатить банковской картой</button>
</form>
<small>После подтверждения платежа лимит устройств увеличится автоматически на один слот. Повторно платить не нужно.</small>
</div></body></html>"""


def _payment_status_html(title: str, body: str, suffix: str) -> str:
    destination = customer_panel_url()
    panel_link = (
        f'<a href="{escape(destination, quote=True)}">Открыть панель PAUK →</a>'
        if destination else ""
    )
    return f"""<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>{escape(title)} · PAUK VPN</title><style>
*{{box-sizing:border-box}}body{{font-family:system-ui;background:#10120f;color:#f5f7f1;margin:0;padding:clamp(20px,6vw,48px)}}
main{{max-width:560px;margin:8vh auto;padding:28px;border:1px solid #333a2a;border-radius:22px;background:#1b1f18}}
.brand{{color:#c2ff3a;font-weight:800;letter-spacing:.12em}}p{{line-height:1.6}}small{{color:#a8ada3}}
a{{display:block;margin:24px 0;padding:15px;background:#c2ff3a;color:#11150a;border-radius:14px;text-align:center;font-weight:700;text-decoration:none}}
</style></head><body><main><div class="brand">PAUK VPN</div><h1>{escape(title)}</h1>
<p>{escape(body)}</p>{panel_link}<small>PAUK VPN{escape(suffix)}</small></main></body></html>"""


def _device_success_html(status: str, purchase_id: int | None) -> str:
    if status == "APPLIED":
        title = "Дополнительное устройство оплачено"
        body = "Лимит устройств уже увеличен. Управляйте подключениями в панели PAUK."
    elif status in {"PAID", "APPLY_FAILED"}:
        title = "Оплата получена"
        body = "Платёж получен. Если применение задержалось, повторно платить не нужно."
    else:
        title = "Платёж обрабатывается"
        body = "ЮMoney ещё подтверждает перевод. Проверьте статус в панели PAUK через несколько секунд."
    suffix = f" · покупка #{purchase_id}" if purchase_id else ""
    return _payment_status_html(title, body, suffix)


def _success_html(status: str, order_id: int | None) -> str:
    if status == "APPLIED":
        title = "Оплата подтверждена"
        body = "VPN-подписка уже активирована или продлена. Управляйте доступом в панели PAUK."
    elif status in {"PAID", "APPLY_FAILED"}:
        title = "Оплата получена"
        body = "Платёж получен. Если автоматическое применение задержалось, повторно платить не нужно."
    else:
        title = "Платёж обрабатывается"
        body = "ЮMoney ещё подтверждает перевод. Обычно это занимает несколько секунд. Проверьте статус в панели PAUK."
    suffix = f" · заказ #{order_id}" if order_id else ""
    return _payment_status_html(title, body, suffix)


def create_web_app(bot: Bot, remnawave: RemnawaveClient) -> FastAPI:
    app = FastAPI(title="PAUK VPN payment backend", docs_url=None, redoc_url=None)
    from app.web.store_directory import register_store_directory

    register_store_directory(app, remnawave, bot)
    app.mount("/miniapp", StaticFiles(directory=WEB_MINIAPP_DIR, html=True), name="pauk-miniapp")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.web_portal_allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        max_age=86400,
    )

    @app.middleware("http")
    async def web_security_headers(request: Request, call_next):
        if request.url.path.startswith("/miniapp") and not settings.web_portal_enabled:
            return PlainTextResponse("Not found", status_code=404)
        response = await call_next(request)
        if request.url.path.startswith(("/api/web/", "/api/telegram-miniapp/")):
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.path.startswith("/miniapp"):
            if "X-Frame-Options" in response.headers:
                del response.headers["X-Frame-Options"]
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self' https://telegram.org; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
                "frame-ancestors https://web.telegram.org https://*.telegram.org; "
                "base-uri 'self'; form-action 'self'"
            )
        else:
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
                "base-uri 'self'; form-action 'self' https://yoomoney.ru",
            )
        return response

    def require_portal() -> None:
        if not settings.web_portal_enabled:
            raise HTTPException(status_code=404, detail="Веб-магазин отключён")

    from app.web.seller import register_seller_routes
    register_seller_routes(app, bot, remnawave)
    register_customer_routes(app, bot, remnawave)
    from app.web.email_customer import register_email_customer_routes
    register_email_customer_routes(app, remnawave)
    register_telegram_miniapp_routes(app, remnawave, bot)

    def panel_redirect(*, admin: bool = False) -> RedirectResponse:
        destination = customer_panel_url()
        if not destination:
            raise HTTPException(status_code=503, detail="Кабинет PAUK временно недоступен")
        if admin:
            parsed = urlparse(destination)
            destination = f"{parsed.scheme}://{parsed.netloc}/login"
        return RedirectResponse(destination, status_code=302, headers={"Cache-Control": "no-store"})

    @app.get("/")
    async def web_storefront():
        return panel_redirect()

    @app.get("/account")
    async def web_account():
        return panel_redirect()

    @app.get("/support")
    async def web_support():
        return panel_redirect()

    @app.get("/profile")
    async def web_profile():
        return panel_redirect()

    @app.get("/admin")
    async def web_admin():
        return panel_redirect(admin=True)

    async def owned_account(session, customer: WebCustomer, account_id: int) -> WebVpnAccount:
        account = await session.get(WebVpnAccount, int(account_id))
        if account is None or account.web_customer_id != customer.id:
            raise HTTPException(status_code=404, detail="Подписка не найдена")
        return account

    @app.post("/api/web/session")
    async def web_create_session(request: Request):
        require_portal()
        _check_rate_limit(_remote_key(request, "session"), limit=20, seconds=3600)
        async with SessionFactory() as session:
            customer, access_token = await create_web_customer(session)
            return {"access_token": access_token, "customer": _customer_json(customer)}

    @app.get("/api/web/config")
    async def web_config():
        require_portal()
        async with SessionFactory() as session:
            system = await ensure_system_settings(session)
            gateway = await session.scalar(
                select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB")
            )
            device_cfg = await ensure_device_settings(session)
            return {
                "brand": "PAUK VPN",
                "version": _app_version(),
                "sales_enabled": bool(system.sales_enabled and not system.maintenance_enabled),
                "maintenance_message": system.maintenance_message if system.maintenance_enabled else None,
                "trial_enabled": settings.trial_enabled,
                "trial_days": settings.trial_days,
                "trial_traffic_gb": settings.trial_traffic_gb,
                "payment_enabled": bool(
                    gateway and gateway.is_active and (gateway.requisites or "").strip()
                ),
                "device_management_enabled": device_cfg.user_device_management_enabled,
                "revoke_enabled": device_cfg.user_revoke_enabled,
                "support_url": settings.support_url,
            }

    @app.get("/api/web/plans")
    async def web_plans():
        require_portal()
        async with SessionFactory() as session:
            plans = (
                await session.execute(
                    select(Plan)
                    .where(Plan.is_active.is_(True), Plan.price_rub > 0)
                    .order_by(Plan.sort_order, Plan.id)
                )
            ).scalars().all()
            return {"plans": [_plan_json(plan) for plan in plans]}

    @app.get("/api/web/me")
    async def web_me(authorization: str | None = Header(default=None)):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            return {"customer": _customer_json(customer)}

    @app.get("/api/web/subscriptions")
    async def web_subscriptions(authorization: str | None = Header(default=None)):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            accounts = (
                await session.execute(
                    select(WebVpnAccount)
                    .where(WebVpnAccount.web_customer_id == customer.id)
                    .order_by(WebVpnAccount.id)
                )
            ).scalars().all()
            return {"subscriptions": [await _account_json(row, remnawave) for row in accounts]}

    @app.post("/api/web/trial")
    async def web_trial(request: Request, authorization: str | None = Header(default=None)):
        require_portal()
        if not settings.trial_enabled:
            raise HTTPException(status_code=409, detail="Пробный период временно отключён")
        _check_rate_limit(_remote_key(request, "trial"), limit=1, seconds=86400)
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            locked = await session.scalar(
                select(WebCustomer).where(WebCustomer.id == customer.id).with_for_update()
            )
            if locked is None:
                raise HTTPException(status_code=401, detail="Веб-сессия недействительна")
            block_reason = await ensure_system_settings(session)
            if block_reason.maintenance_enabled or not block_reason.sales_enabled:
                raise HTTPException(
                    status_code=409,
                    detail=block_reason.maintenance_message or "Выдача подписок временно приостановлена",
                )
            try:
                squads = await resolve_trial_squad_uuids(session, settings.trial_squad_uuids)
                account, rw_user = await issue_web_trial(
                    session,
                    customer=locked,
                    remnawave=remnawave,
                    days=settings.trial_days,
                    traffic_gb=settings.trial_traffic_gb,
                    device_limit=settings.trial_device_limit,
                    squad_uuids=squads,
                )
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except Exception as exc:
                log.exception("Web trial provisioning failed")
                raise HTTPException(status_code=502, detail=f"Не удалось выдать пробную подписку: {exc}") from exc
            return {"subscription": await _account_json(account, remnawave), "issued": bool(rw_user)}

    @app.post("/api/web/orders")
    async def web_create_order(
        payload: WebOrderRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ):
        require_portal()
        _check_rate_limit(_remote_key(request, "order"), limit=12, seconds=3600)
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            system = await ensure_system_settings(session)
            if system.maintenance_enabled or not system.sales_enabled:
                raise HTTPException(
                    status_code=409,
                    detail=system.maintenance_message or "Продажи временно приостановлены",
                )
            gateway = await session.scalar(
                select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB")
            )
            if gateway is None or not gateway.is_active or not (gateway.requisites or "").strip():
                raise HTTPException(status_code=409, detail="Оплата ЮMoney временно недоступна")
            from app.services.reseller_pricing import email_checkout_shop
            from types import SimpleNamespace
            shop,_=await email_checkout_shop(session,customer,SimpleNamespace(account_id=payload.target_account_id,subscription_token=None),remnawave)
            if shop:raise HTTPException(409,"Для покупки в магазине откройте актуальный личный кабинет /sub на сайте VPN")
            plan = await session.get(Plan, int(payload.plan_id))
            if plan is None or not plan.is_active or plan.price_rub <= 0:
                raise HTTPException(status_code=404, detail="Тариф не найден")
            try:
                order = await create_web_order(
                    session,
                    customer=customer,
                    plan=plan,
                    target_account_id=payload.target_account_id,
                )
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            payment_url = f"{settings.public_base_url.rstrip('/')}/pay/yoomoney/web/{order.public_id}"
            return {"order": _order_json(order, plan, payment_url)}

    @app.get("/api/web/orders")
    async def web_orders(authorization: str | None = Header(default=None)):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            orders = (
                await session.execute(
                    select(WebOrder)
                    .where(WebOrder.web_customer_id == customer.id)
                    .order_by(WebOrder.id.desc())
                    .limit(50)
                )
            ).scalars().all()
            plans = {p.id: p for p in (
                await session.execute(select(Plan).where(Plan.id.in_([o.plan_id for o in orders] or [-1])))
            ).scalars().all()}
            base = settings.public_base_url.rstrip("/")
            return {
                "orders": [
                    _order_json(o, plans.get(o.plan_id), f"{base}/pay/yoomoney/web/{o.public_id}")
                    for o in orders
                ]
            }

    @app.get("/api/web/orders/{public_id}")
    async def web_order(public_id: str, authorization: str | None = Header(default=None)):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            order = await session.scalar(
                select(WebOrder).where(
                    WebOrder.public_id == public_id,
                    WebOrder.web_customer_id == customer.id,
                )
            )
            if order is None:
                raise HTTPException(status_code=404, detail="Заказ не найден")
            plan = await session.get(Plan, order.plan_id)
            result = _order_json(
                order,
                plan,
                f"{settings.public_base_url.rstrip('/')}/pay/yoomoney/web/{order.public_id}",
            )
            if order.target_web_vpn_account_id:
                account = await session.get(WebVpnAccount, order.target_web_vpn_account_id)
                if account and account.web_customer_id == customer.id:
                    result["subscription"] = await _account_json(account, remnawave)
            return {"order": result}

    @app.get("/api/web/setup")
    async def web_setup():
        require_portal()
        async with SessionFactory() as session:
            rows = (
                await session.execute(
                    select(SetupPlatform)
                    .where(SetupPlatform.enabled.is_(True))
                    .order_by(SetupPlatform.sort_order, SetupPlatform.id)
                )
            ).scalars().all()
            return {
                "platforms": [
                    {
                        "key": row.platform_key,
                        "title": row.title,
                        "app_name": row.app_name,
                        "download_url": row.download_url,
                        "instruction": row.instruction_text,
                    }
                    for row in rows
                ]
            }

    @app.get("/api/web/accounts/{account_id}/devices")
    async def web_devices(account_id: int, authorization: str | None = Header(default=None)):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            account = await owned_account(session, customer, account_id)
            cfg = await ensure_device_settings(session)
            if not cfg.user_device_management_enabled:
                raise HTTPException(status_code=409, detail="Управление устройствами отключено")
            devices = await remnawave.get_hwid_devices(account.remnawave_user_id)
            return {"devices": devices}

    @app.delete("/api/web/accounts/{account_id}/devices/{hwid}")
    async def web_delete_device(
        account_id: int,
        hwid: str,
        authorization: str | None = Header(default=None),
    ):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            account = await owned_account(session, customer, account_id)
            cfg = await ensure_device_settings(session)
            if not cfg.user_device_management_enabled:
                raise HTTPException(status_code=409, detail="Управление устройствами отключено")
            return {"devices": await remnawave.delete_hwid_device(account.remnawave_user_id, hwid)}

    @app.delete("/api/web/accounts/{account_id}/devices")
    async def web_delete_all_devices(
        account_id: int,
        authorization: str | None = Header(default=None),
    ):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            account = await owned_account(session, customer, account_id)
            cfg = await ensure_device_settings(session)
            if not cfg.user_device_management_enabled:
                raise HTTPException(status_code=409, detail="Управление устройствами отключено")
            return {"devices": await remnawave.delete_all_hwid_devices(account.remnawave_user_id)}

    @app.post("/api/web/accounts/{account_id}/revoke")
    async def web_revoke_subscription(
        account_id: int,
        authorization: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key", max_length=36),
    ):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            account = await owned_account(session, customer, account_id)
            cfg = await ensure_device_settings(session)
            if not cfg.user_revoke_enabled:
                raise HTTPException(status_code=409, detail="Перевыпуск ключа отключён")
            try:
                operation = web_vpn_operation(remnawave, f"customer:{customer.id}", idempotency_key)
            except RemnawaveError as exc:
                raise HTTPException(status_code=400, detail="Обновите страницу перед выполнением операции") from exc
            await operation.delete_all_hwid_devices(account.remnawave_user_id)
            updated = await operation.revoke_subscription(account.remnawave_user_id)
            return {"subscription": await _account_json(account, remnawave), "updated": bool(updated)}

    @app.get("/api/web/support/tickets")
    async def web_support_tickets(authorization: str | None = Header(default=None)):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            tickets = (
                await session.execute(
                    select(WebSupportTicket)
                    .where(WebSupportTicket.web_customer_id == customer.id)
                    .order_by(WebSupportTicket.updated_at.desc())
                )
            ).scalars().all()
            return {
                "tickets": [
                    {
                        "id": row.public_id,
                        "category": row.category,
                        "subject": row.subject,
                        "status": row.status,
                        "preview": row.last_message_preview,
                        "created_at": row.created_at,
                        "updated_at": row.updated_at,
                    }
                    for row in tickets
                ]
            }

    @app.post("/api/web/support/tickets")
    async def web_create_ticket(
        payload: WebTicketRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ):
        require_portal()
        _check_rate_limit(_remote_key(request, "support"), limit=8, seconds=3600)
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            open_count = len((
                await session.execute(
                    select(WebSupportTicket.id).where(
                        WebSupportTicket.web_customer_id == customer.id,
                        WebSupportTicket.status.in_(["OPEN", "IN_PROGRESS"]),
                    )
                )
            ).scalars().all())
            if open_count >= 3:
                raise HTTPException(status_code=409, detail="Можно открыть не более трёх обращений")
            category = payload.category.strip().upper()
            if category not in {"TECHNICAL", "PAYMENT", "CONNECTION", "OTHER"}:
                category = "OTHER"
            ticket = WebSupportTicket(
                public_id=secrets.token_urlsafe(16),
                web_customer_id=customer.id,
                category=category,
                subject=payload.subject.strip(),
                status="OPEN",
                last_message_preview=payload.message.strip()[:240],
            )
            session.add(ticket)
            await session.flush()
            session.add(
                WebSupportMessage(
                    ticket_id=ticket.id,
                    sender_type="USER",
                    text=payload.message.strip(),
                )
            )
            await session.commit()
            for admin_id in settings.admin_ids:
                try:
                    await bot.send_message(
                        admin_id,
                        f"🌐 <b>Новое обращение с сайта</b>\n\n"
                        f"Тема: {escape(ticket.subject)}\n"
                        f"Категория: {escape(ticket.category)}\n"
                        f"Клиент: <code>{escape(customer.public_id)}</code>\n\n"
                        f"{escape(payload.message[:1200])}",
                    )
                except Exception:
                    pass
            return {"ticket": {"id": ticket.public_id, "status": ticket.status}}

    @app.get("/api/web/support/tickets/{public_id}")
    async def web_ticket(public_id: str, authorization: str | None = Header(default=None)):
        require_portal()
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            ticket = await session.scalar(
                select(WebSupportTicket).where(
                    WebSupportTicket.public_id == public_id,
                    WebSupportTicket.web_customer_id == customer.id,
                )
            )
            if ticket is None:
                raise HTTPException(status_code=404, detail="Обращение не найдено")
            messages = (
                await session.execute(
                    select(WebSupportMessage)
                    .where(WebSupportMessage.ticket_id == ticket.id)
                    .order_by(WebSupportMessage.id)
                )
            ).scalars().all()
            return {
                "ticket": {
                    "id": ticket.public_id,
                    "category": ticket.category,
                    "subject": ticket.subject,
                    "status": ticket.status,
                    "messages": [
                        {"sender": row.sender_type, "text": row.text, "created_at": row.created_at}
                        for row in messages
                    ],
                }
            }

    @app.post("/api/web/support/tickets/{public_id}/messages")
    async def web_ticket_message(
        public_id: str,
        payload: WebMessageRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ):
        require_portal()
        _check_rate_limit(_remote_key(request, "support-message"), limit=20, seconds=3600)
        async with SessionFactory() as session:
            customer = await _authorized_customer(session, authorization)
            ticket = await session.scalar(
                select(WebSupportTicket).where(
                    WebSupportTicket.public_id == public_id,
                    WebSupportTicket.web_customer_id == customer.id,
                )
            )
            if ticket is None:
                raise HTTPException(status_code=404, detail="Обращение не найдено")
            if ticket.status == "CLOSED":
                raise HTTPException(status_code=409, detail="Обращение уже закрыто")
            text = payload.message.strip()
            session.add(WebSupportMessage(ticket_id=ticket.id, sender_type="USER", text=text))
            ticket.status = "OPEN"
            ticket.last_message_preview = text[:240]
            ticket.updated_at = datetime.now(UTC)
            await session.commit()
            return {"ok": True}

    @app.get("/health")
    async def health():
        try:
            async with SessionFactory() as session:
                cfg = await ensure_system_settings(session)
            return {
                "status": "ok",
                "service": "vpn-bot",
                "version": _app_version(),
                "payments": "yoomoney",
                "telegram_proxy": bool(settings.telegram_proxy_url.strip()),
                "message_cleanup": settings.message_cleanup_enabled,
                "maintenance": cfg.maintenance_enabled,
                "sales": cfg.sales_enabled,
            }
        except Exception:
            return JSONResponse(
                {"status": "degraded", "service": "vpn-bot", "version": _app_version(), "database": "error"},
                status_code=503,
            )

    @app.get("/s/{token}")
    async def branded_subscription(token: str, request: Request, background_tasks: BackgroundTasks):
        if len(token) < 32 or len(token) > 80:
            return PlainTextResponse("Subscription not found", status_code=404)
        async with SessionFactory() as session:
            context = await branded_link_context(session, token=token)
            if context is None:
                return PlainTextResponse("Subscription not found", status_code=404)
            link, account, reseller = context
            upstream_url = str(link.upstream_url or "").strip()
            try:
                rw_user = await remnawave.get_user(account.remnawave_user_id)
                fresh_url = str((rw_user or {}).get("subscriptionUrl") or "").strip()
                if fresh_url.startswith(("https://", "http://")):
                    upstream_url = fresh_url
                    if link.upstream_url != fresh_url:
                        link.upstream_url = fresh_url
                        await session.commit()
            except Exception as exc:
                log.warning(
                    "Could not refresh branded subscription upstream (%s)",
                    type(exc).__name__,
                )

        parsed = urlparse(upstream_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return PlainTextResponse("Subscription is temporarily unavailable", status_code=502)

        allowed_request_headers = {
            "accept",
            "accept-language",
            "user-agent",
            "x-hwid",
            "x-device-os",
            "x-device-model",
            "x-device-name",
            "x-client-version",
        }
        upstream_headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() in allowed_request_headers
        }
        upstream_headers.update(relay_headers(upstream_url))
        try:
            async with httpx.AsyncClient(
                verify=settings.remnawave_verify_ssl,
                follow_redirects=False,
                timeout=httpx.Timeout(20.0),
            ) as client:
                upstream = await client.get(upstream_url, headers=upstream_headers)
        except httpx.HTTPError as exc:
            log.warning(
                "Branded subscription upstream request failed (%s)",
                type(exc).__name__,
            )
            return PlainTextResponse("Subscription is temporarily unavailable", status_code=502)
        if 300 <= upstream.status_code < 400:
            return PlainTextResponse("Subscription upstream redirect is not allowed", status_code=502)

        safe_response_headers: dict[str, str] = {}
        for key in (
            "content-type",
            "subscription-userinfo",
            "profile-update-interval",
            "support-url",
            "profile-web-page-url",
            "announce",
        ):
            value = upstream.headers.get(key)
            if value:
                safe_response_headers[key] = value
        profile_name = reseller.store_name if reseller.status in {"ACTIVE","APPROVED"} else settings.bot_name
        encoded_title = base64.b64encode(profile_name.encode("utf-8")).decode("ascii")
        safe_response_headers["profile-title"] = f"base64:{encoded_title}"
        safe_response_headers["content-disposition"] = (
            f"attachment; filename*=UTF-8''{quote(profile_name, safe='')}.txt"
        )
        safe_response_headers["cache-control"] = "private, no-store"
        if upstream.status_code == 200 and is_profile_request(request.headers, upstream.headers.get('content-type',''), request.query_params.get('format','')):
            background_tasks.add_task(record_brand_update, account.remnawave_user_id, branded_origin(request.headers))
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=safe_response_headers,
        )

    @app.get("/pay/yoomoney/{public_id}", response_class=HTMLResponse)
    async def yoomoney_checkout(public_id: str):
        async with SessionFactory() as session:
            order = await session.scalar(select(Order).where(Order.public_id == public_id))
            gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB"))
            if not order or not gateway or not gateway.is_active:
                return HTMLResponse("Оплата ЮMoney сейчас недоступна.", status_code=404)
            if order.payment_method != "YOOMONEY_RUB" or order.currency != "RUB":
                return HTMLResponse("Для заказа выбран другой способ оплаты.", status_code=400)
            if order.status == "APPLIED":
                return HTMLResponse(_success_html("APPLIED", order.id))
            if order.status not in {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT"}:
                return HTMLResponse(f"Заказ имеет статус {escape(order.status)}.", status_code=409)
            try:
                await check_order_target(session, order, remnawave)
            except HTTPException as error:
                return HTMLResponse(escape(payment_block_message(error)), status_code=error.status_code)
            plan = await session.get(Plan, order.plan_id)
            wallet = (gateway.requisites or "").strip()
            if not plan or not wallet.isdigit() or not wallet.startswith("41001"):
                return HTMLResponse("Кошелёк ЮMoney не настроен.", status_code=503)
            return HTMLResponse(
                _checkout_html(order=order, plan=plan, wallet=wallet, base_url=settings.public_base_url)
            )

    @app.get("/pay/yoomoney/web/{public_id}", response_class=HTMLResponse)
    async def yoomoney_web_checkout(public_id: str):
        require_portal()
        async with SessionFactory() as session:
            order = await session.scalar(select(WebOrder).where(WebOrder.public_id == public_id))
            gateway = await session.scalar(
                select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB")
            )
            if not order or not gateway or not gateway.is_active:
                return HTMLResponse("Оплата ЮMoney сейчас недоступна.", status_code=404)
            if order.currency != "RUB":
                return HTMLResponse("Для заказа выбрана другая валюта.", status_code=400)
            if order.status == "APPLIED":
                return HTMLResponse("Подписка по этому заказу уже активирована.", status_code=200)
            if order.status not in {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT"}:
                return HTMLResponse(f"Заказ имеет статус {escape(order.status)}.", status_code=409)
            try:
                await check_order_target(session, order, remnawave)
            except HTTPException as error:
                return HTMLResponse(escape(payment_block_message(error)), status_code=error.status_code)
            plan = await session.get(Plan, order.plan_id)
            wallet = (gateway.requisites or "").strip()
            if not plan or not wallet.isdigit() or not wallet.startswith("41001"):
                return HTMLResponse("Кошелёк ЮMoney не настроен.", status_code=503)
            return HTMLResponse(
                _web_checkout_html(
                    order=order,
                    plan=plan,
                    wallet=wallet,
                    portal_url=settings.web_portal_public_url,
                )
            )

    @app.get("/pay/yoomoney/device/{public_id}", response_class=HTMLResponse)
    async def yoomoney_device_checkout(public_id: str):
        async with SessionFactory() as session:
            purchase = await session.scalar(select(DevicePurchase).where(DevicePurchase.public_id == public_id))
            gateway = await session.scalar(select(PaymentGateway).where(PaymentGateway.code == "YOOMONEY_RUB"))
            if not purchase or not gateway or not gateway.is_active:
                return HTMLResponse("Оплата ЮMoney сейчас недоступна.", status_code=404)
            if purchase.status == "APPLIED":
                return HTMLResponse(_device_success_html("APPLIED", purchase.id))
            if purchase.status not in {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT"}:
                return HTMLResponse(f"Покупка имеет статус {escape(purchase.status)}.", status_code=409)
            try:
                await check_order_target(session, purchase, remnawave)
            except HTTPException as error:
                return HTMLResponse(escape(payment_block_message(error)), status_code=error.status_code)
            wallet = (gateway.requisites or "").strip()
            if not wallet.isdigit() or not wallet.startswith("41001"):
                return HTMLResponse("Кошелёк ЮMoney не настроен.", status_code=503)
            return HTMLResponse(
                _device_checkout_html(purchase=purchase, wallet=wallet, base_url=settings.public_base_url)
            )

    @app.get("/payment/success", response_class=HTMLResponse)
    async def payment_success(order: str | None = None, device: str | None = None):
        if not order and not device:
            return HTMLResponse(_payment_status_html(
                "Платежи PAUK",
                "Тарифы, оплата и продление доступны в личном кабинете PAUK. Войдите через Telegram, чтобы выбрать подписку и посмотреть историю платежей.",
                "",
            ))
        if device:
            async with SessionFactory() as session:
                purchase = await session.scalar(select(DevicePurchase).where(DevicePurchase.public_id == device))
            return HTMLResponse(_device_success_html(purchase.status if purchase else "PENDING", purchase.id if purchase else None))
        order_obj = None
        if order:
            async with SessionFactory() as session:
                order_obj = await session.scalar(select(Order).where(Order.public_id == order))
        return HTMLResponse(_success_html(order_obj.status if order_obj else "PENDING", order_obj.id if order_obj else None))

    @app.post("/yoomoney/webhook")
    async def yoomoney_webhook(request: Request):
        raw = (await request.body()).decode("utf-8", errors="replace")
        params = {k: v for k, v in parse_qsl(raw, keep_blank_values=True, encoding="utf-8")}

        if not verify_yoomoney_signature(params, settings.yoomoney_notification_secret):
            log.warning("Rejected YooMoney webhook: bad signature")
            return PlainTextResponse("invalid signature", status_code=403)

        operation_id = (params.get("operation_id") or "").strip()
        label = (params.get("label") or "").strip()
        is_test = _bool_text(params.get("test_notification"))
        if not operation_id:
            return PlainTextResponse("missing operation_id", status_code=400)

        from app.services.payment_locks import locked_session
        async with locked_session("yoomoney:"+label) as session:
            existing = await session.scalar(
                select(YooMoneyPaymentEvent).where(YooMoneyPaymentEvent.operation_id == operation_id)
            )
            if existing:
                return PlainTextResponse("OK", status_code=200)

            event = YooMoneyPaymentEvent(
                operation_id=operation_id,
                notification_type=params.get("notification_type"),
                label=label or None,
                amount=params.get("amount"),
                withdraw_amount=params.get("withdraw_amount"),
                currency=params.get("currency"),
                is_test=is_test,
                raw_payload=params,
                status="TEST" if is_test else "RECEIVED",
            )
            session.add(event)
            try:
                await session.flush()
            except IntegrityError:
                await session.rollback()
                return PlainTextResponse("OK", status_code=200)

            if is_test:
                event.processed_at = datetime.now(UTC)
                await session.commit()
                return PlainTextResponse("OK", status_code=200)

            if label.startswith("web_"):
                public_id = label[4:]
                order = await session.scalar(
                    select(WebOrder).where(WebOrder.public_id == public_id)
                )
                if order is None:
                    event.status = "WEB_ORDER_NOT_FOUND"
                    event.error_message = f"Web order not found for label {label}"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    return PlainTextResponse("OK", status_code=200)

                if order.provider_operation_id and order.provider_operation_id != operation_id:
                    event.status = "DUPLICATE_WEB_PAYMENT"
                    event.error_message = "Second payment for the same order; manual refund review required"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    return PlainTextResponse("OK",status_code=200)

                try:
                    paid = Decimal(params.get("withdraw_amount") or "")
                except InvalidOperation:
                    paid = Decimal("-1")
                expected = Decimal(order.amount).quantize(Decimal("0.01"))
                valid = (
                    params.get("currency") == "643"
                    and params.get("notification_type") in {"p2p-incoming", "card-incoming"}
                    and not _bool_text(params.get("unaccepted"))
                    and not _bool_text(params.get("codepro"))
                    and paid.quantize(Decimal("0.01")) == expected
                )
                if not valid:
                    event.status = "MISMATCH_WEB"
                    event.error_message = (
                        f"Expected {expected} RUB for web order, "
                        f"withdraw_amount={params.get('withdraw_amount')}, currency={params.get('currency')}"
                    )
                    event.processed_at = datetime.now(UTC)
                    if not order.paid_at and order.status != "APPLIED":
                        order.status = "PAYMENT_MISMATCH"
                        order.error_message = event.error_message
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(
                                admin_id,
                                f"⚠️ ЮMoney: несоответствие оплаты веб-заказа #{order.id}.",
                            )
                        except Exception:
                            pass
                    return PlainTextResponse("OK", status_code=200)

                if order.status == "APPLIED":
                    event.status = "DUPLICATE_APPLIED_WEB"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    return PlainTextResponse("OK", status_code=200)
                if order.status == "CANCELED":
                    order.provider_operation_id = operation_id
                    order.paid_at = datetime.now(UTC)
                    order.status = "PAID_AFTER_CANCEL"
                    order.error_message = "YooMoney payment received after web order cancellation"
                    event.status = "PAID_AFTER_CANCEL_WEB"
                    event.error_message = order.error_message
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(
                                admin_id,
                                f"⚠️ Оплачен отменённый веб-заказ #{order.id} на {order.amount} ₽. Проверьте вручную.",
                            )
                        except Exception:
                            pass
                    return PlainTextResponse("OK", status_code=200)

                order.provider_operation_id = operation_id
                order.paid_at = datetime.now(UTC)
                order.status = "PAID"
                order.error_message = None
                event.status = "VERIFIED_WEB"
                await session.commit()
                try:
                    rw_user = await apply_web_order(session, order=order, remnawave=remnawave)
                    event.status = "APPLIED_WEB"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(
                                admin_id,
                                f"🌐 <b>Продажа с сайта</b> · {order.amount} ₽\n"
                                f"Тариф: #{order.plan_id}\n"
                                f"Веб-заказ: #{order.id}\n"
                                f"Remnawave userId: {rw_user.get('id', '—')}",
                            )
                        except Exception:
                            pass
                except Exception as exc:
                    event.status = "APPLY_FAILED_WEB"
                    event.error_message = str(exc)[:2000]
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(
                                admin_id,
                                f"⚠️ Веб-заказ #{order.id}: оплата получена, но выдача Remnawave задержалась. "
                                "Повторно оплачивать не нужно.",
                            )
                        except Exception:
                            pass

                return PlainTextResponse("OK", status_code=200)

            if label.startswith(("customer_device_", "native_device_")):
                prefix = "customer_device_" if label.startswith("customer_device_") else "native_device_"
                public_id = label[len(prefix):]
                purchase = await session.scalar(select(CustomerDevicePurchase).where(
                    CustomerDevicePurchase.public_id == public_id,
                ))
                if not purchase:
                    event.status = "CUSTOMER_DEVICE_NOT_FOUND"
                    event.error_message = f"Customer device purchase not found for label {label}"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    return PlainTextResponse("OK", status_code=200)

                try:
                    paid = Decimal(params.get("withdraw_amount") or "")
                except InvalidOperation:
                    paid = Decimal("-1")
                expected = Decimal(purchase.amount_rub).quantize(Decimal("0.01"))
                valid = (
                    params.get("currency") == "643"
                    and params.get("notification_type") in {"p2p-incoming", "card-incoming"}
                    and not _bool_text(params.get("unaccepted"))
                    and not _bool_text(params.get("codepro"))
                    and paid.quantize(Decimal("0.01")) == expected
                )
                if not valid:
                    event.status = "MISMATCH_CUSTOMER_DEVICE"
                    event.error_message = "Customer device purchase amount or currency did not match"
                    event.processed_at = datetime.now(UTC)
                    if not purchase.paid_at and purchase.status != "APPLIED":
                        purchase.status = "PAYMENT_MISMATCH"
                        purchase.error_message = event.error_message
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(admin_id, f"⚠️ ЮMoney: несоответствие оплаты дополнительного устройства #{purchase.id}.")
                        except Exception:
                            pass
                    return PlainTextResponse("OK", status_code=200)

                if purchase.provider_operation_id and purchase.provider_operation_id != operation_id:
                    event.status = "DUPLICATE_CUSTOMER_DEVICE_PAY"
                    event.error_message = (
                        "A second YooMoney operation paid an already-paid additional-device purchase; "
                        "manual refund review is required."
                    )
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(
                                admin_id,
                                f"⚠️ Повторная оплата покупки дополнительного слота #{purchase.id} "
                                f"на {purchase.amount_rub} ₽. Проверьте возврат второго платежа.",
                            )
                        except Exception:
                            pass
                    return PlainTextResponse("OK", status_code=200)

                if purchase.status == "APPLIED":
                    event.status = "DUPLICATE_CUSTOMER_DEVICE_OK"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    return PlainTextResponse("OK", status_code=200)
                if purchase.status == "CANCELED":
                    purchase.provider_operation_id = operation_id
                    purchase.paid_at = datetime.now(UTC)
                    purchase.status = "PAID_AFTER_CANCEL"
                    purchase.error_message = "Payment received after customer device purchase was canceled"
                    event.status = "PAID_AFTER_CANCEL_CUSTOMER_DEV"
                    event.error_message = purchase.error_message
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(admin_id, f"⚠️ Оплачена отменённая покупка слота устройства #{purchase.id} на {purchase.amount_rub} ₽. Проверьте вручную.")
                        except Exception:
                            pass
                    return PlainTextResponse("OK", status_code=200)

                purchase.provider_operation_id = operation_id
                purchase.paid_at = datetime.now(UTC)
                purchase.status = "PAID"
                purchase.error_message = None
                event.status = "VERIFIED_CUSTOMER_DEVICE"
                await session.commit()
                try:
                    await apply_native_device_purchase(session, purchase=purchase, remnawave=remnawave)
                    event.status = "APPLIED_CUSTOMER_DEVICE"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(
                                admin_id,
                                f"📱 Продан дополнительный слот устройства · {purchase.amount_rub} ₽\n"
                                f"Заказ: #{purchase.id}\nЛимит: {purchase.old_limit} → {purchase.new_limit}",
                            )
                        except Exception:
                            pass
                except Exception as exc:
                    await session.refresh(purchase)
                    if purchase.status != "APPLIED" and purchase.applied_at is None:
                        purchase.status = "APPLY_FAILED"
                        purchase.error_message = str(exc)[:2000]
                    event.status = "APPLY_FAILED_CUSTOMER_DEVICE"
                    event.error_message = purchase.error_message
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(
                                admin_id,
                                f"⚠️ Покупка устройства #{purchase.id}: оплата есть, увеличение лимита задержалось. Повторная оплата не нужна.",
                            )
                        except Exception:
                            pass
                return PlainTextResponse("OK", status_code=200)

            if label.startswith("device_"):
                public_id = label[7:]
                purchase = await session.scalar(
                    select(DevicePurchase).where(DevicePurchase.public_id == public_id)
                )
                if not purchase:
                    event.status = "DEVICE_PURCHASE_NOT_FOUND"
                    event.error_message = f"Device purchase not found for label {label}"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    return PlainTextResponse("OK", status_code=200)

                try:
                    paid = Decimal(params.get("withdraw_amount") or "")
                except InvalidOperation:
                    paid = Decimal("-1")
                expected = Decimal(purchase.amount_rub).quantize(Decimal("0.01"))
                valid = (
                    params.get("currency") == "643"
                    and params.get("notification_type") in {"p2p-incoming", "card-incoming"}
                    and not _bool_text(params.get("unaccepted"))
                    and not _bool_text(params.get("codepro"))
                    and paid.quantize(Decimal("0.01")) == expected
                )
                if not valid:
                    event.status = "MISMATCH"
                    event.error_message = f"Expected {expected} RUB for device purchase, withdraw_amount={params.get('withdraw_amount')}"
                    event.processed_at = datetime.now(UTC)
                    if not purchase.paid_at and purchase.status != "APPLIED":
                        purchase.status = "PAYMENT_MISMATCH"
                        purchase.error_message = event.error_message
                    await session.commit()
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(admin_id, f"⚠️ ЮMoney: несоответствие оплаты дополнительного устройства #{purchase.id}.")
                        except Exception:
                            pass
                    return PlainTextResponse("OK", status_code=200)

                if purchase.status == "APPLIED":
                    event.status = "DUPLICATE_APPLIED"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    return PlainTextResponse("OK", status_code=200)
                if purchase.status == "CANCELED":
                    purchase.provider_operation_id = operation_id
                    purchase.paid_at = datetime.now(UTC)
                    purchase.status = "PAID_AFTER_CANCEL"
                    purchase.error_message = "Payment received after device purchase was canceled"
                    event.status = "PAID_AFTER_CANCEL"
                    event.error_message = purchase.error_message
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    user = await session.get(TelegramUser, purchase.telegram_user_id)
                    if user:
                        try:
                            await bot.send_message(user.telegram_id, "⚠️ Оплата за дополнительное устройство получена по отменённой покупке. Лимит автоматически не изменён; администратор уведомлён.")
                        except Exception:
                            pass
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(admin_id, f"⚠️ Оплачена отменённая покупка устройства #{purchase.id} на {purchase.amount_rub} ₽. Проверьте вручную.")
                        except Exception:
                            pass
                    return PlainTextResponse("OK", status_code=200)

                purchase.provider_operation_id = operation_id
                purchase.paid_at = datetime.now(UTC)
                purchase.status = "PAID"
                purchase.error_message = None
                event.status = "VERIFIED_DEVICE"
                await session.commit()
                user = await session.get(TelegramUser, purchase.telegram_user_id)
                try:
                    updated = await apply_device_purchase(session, purchase=purchase, remnawave=remnawave)
                    event.status = "APPLIED_DEVICE"
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    if user:
                        try:
                            await bot.send_message(
                                user.telegram_id,
                                "✅ <b>Дополнительное устройство оплачено</b>\n\n"
                                f"Ваш лимит увеличен: <b>{purchase.old_limit} → {purchase.new_limit}</b>.\n"
                                "Теперь можно подключить ещё одно устройство.",
                            )
                        except Exception:
                            pass
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(
                                admin_id,
                                f"📱 Продан +1 слот устройства · {purchase.amount_rub} ₽\n"
                                f"Telegram ID: {user.telegram_id if user else '—'}\n"
                                f"Remnawave userId: {purchase.remnawave_user_id}\n"
                                f"Лимит: {purchase.old_limit} → {purchase.new_limit}",
                            )
                        except Exception:
                            pass
                except Exception as exc:
                    await session.refresh(purchase)
                    if purchase.status != "APPLIED" and purchase.applied_at is None:
                        purchase.status = "APPLY_FAILED"
                        purchase.error_message = str(exc)[:2000]
                    event.status = "APPLY_FAILED_DEVICE"
                    event.error_message = purchase.error_message
                    event.processed_at = datetime.now(UTC)
                    await session.commit()
                    if user:
                        try:
                            await bot.send_message(user.telegram_id, "💳 Оплата за дополнительное устройство получена, но увеличение лимита задержалось. Повторно платить не нужно.")
                        except Exception:
                            pass
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(admin_id, f"⚠️ Покупка устройства #{purchase.id}: оплата есть, увеличение лимита не применилось: {escape(str(exc)[:500])}")
                        except Exception:
                            pass
                return PlainTextResponse("OK", status_code=200)

            if not label.startswith("vpn_"):
                event.status = "IGNORED"
                event.error_message = "Unknown label"
                event.processed_at = datetime.now(UTC)
                await session.commit()
                return PlainTextResponse("OK", status_code=200)

            public_id = label[4:]
            order = await session.scalar(select(Order).where(Order.public_id == public_id))
            if not order:
                event.status = "ORDER_NOT_FOUND"
                event.error_message = f"Order not found for label {label}"
                event.processed_at = datetime.now(UTC)
                await session.commit()
                return PlainTextResponse("OK", status_code=200)

            event.order_id = order.id
            if order.payment_method != "YOOMONEY_RUB" or order.currency != "RUB":
                event.status = "MISMATCH"
                event.error_message = "Order expects another payment method/currency"
                event.processed_at = datetime.now(UTC)
                await session.commit()
                return PlainTextResponse("OK", status_code=200)

            if order.provider_payment_charge_id and order.provider_payment_charge_id != operation_id:
                event.status = "DUPLICATE_ORDER_PAYMENT"
                event.error_message = "Second payment for the same order; manual refund review required"
                event.processed_at = datetime.now(UTC)
                await session.commit()
                return PlainTextResponse("OK",status_code=200)

            try:
                paid = Decimal(params.get("withdraw_amount") or "")
            except InvalidOperation:
                paid = Decimal("-1")
            expected = Decimal(order.amount).quantize(Decimal("0.01"))
            valid = (
                params.get("currency") == "643"
                and params.get("notification_type") in {"p2p-incoming", "card-incoming"}
                and not _bool_text(params.get("unaccepted"))
                and not _bool_text(params.get("codepro"))
                and paid.quantize(Decimal("0.01")) == expected
            )
            if not valid:
                event.status = "MISMATCH"
                event.error_message = f"Expected {expected} RUB, withdraw_amount={params.get('withdraw_amount')}, currency={params.get('currency')}"
                event.processed_at = datetime.now(UTC)
                if not order.paid_at and order.status != "APPLIED":
                    order.status = "PAYMENT_MISMATCH"
                    order.error_message = event.error_message
                await session.commit()
                for admin_id in settings.admin_ids:
                    try:
                        await bot.send_message(admin_id, f"⚠️ ЮMoney: несоответствие оплаты заказа #{order.id}. Проверьте заказ вручную.")
                    except Exception:
                        pass
                return PlainTextResponse("OK", status_code=200)

            if order.status == "APPLIED":
                event.status = "DUPLICATE_APPLIED"
                event.processed_at = datetime.now(UTC)
                await session.commit()
                return PlainTextResponse("OK", status_code=200)

            if order.status == "CANCELED":
                order.provider_payment_charge_id = operation_id
                order.paid_at = datetime.now(UTC)
                order.status = "PAID_AFTER_CANCEL"
                order.error_message = "YooMoney payment received after order cancellation; not auto-applied"
                event.status = "PAID_AFTER_CANCEL"
                event.error_message = order.error_message
                event.processed_at = datetime.now(UTC)
                await session.commit()
                user = await session.get(TelegramUser, order.telegram_user_id)
                if user:
                    try:
                        await bot.send_message(
                            user.telegram_id,
                            "⚠️ <b>Оплата получена по отменённому заказу</b>\n\n"
                            "Подписка не была изменена автоматически. Администратор уже уведомлён — повторно платить не нужно.",
                        )
                    except Exception:
                        pass
                for admin_id in settings.admin_ids:
                    try:
                        await bot.send_message(
                            admin_id,
                            f"⚠️ ЮMoney: заказ #{order.id} был отменён, но после отмены поступила оплата {order.amount} ₽. "
                            "Автоприменение остановлено — проверьте заказ вручную.",
                        )
                    except Exception:
                        pass
                return PlainTextResponse("OK", status_code=200)

            order.provider_payment_charge_id = operation_id
            order.paid_at = datetime.now(UTC)
            order.status = "PAID"
            order.error_message = None
            event.status = "VERIFIED"
            await session.commit()

            user = await session.get(TelegramUser, order.telegram_user_id)
            try:
                rw_user = await apply_paid_order(session, order=order, remnawave=remnawave)
                try:
                    await finalize_engagement_after_order(session, order=order, remnawave=remnawave)
                    if order.applied_remnawave_user_id:
                        refreshed = await remnawave.get_user(order.applied_remnawave_user_id)
                        if refreshed:
                            rw_user = refreshed
                except Exception:
                    pass
                event.status = "APPLIED"
                event.processed_at = datetime.now(UTC)
                await session.commit()
                try:
                    await notify_admins_sale(session, bot=bot, order=order, remnawave_user=rw_user)
                except Exception:
                    pass
                if user:
                    try:
                        account = None
                        if order.applied_remnawave_user_id:
                            account = await session.scalar(
                                select(VpnAccount).where(
                                    VpnAccount.remnawave_user_id == order.applied_remnawave_user_id
                                )
                            )
                        subscription_url = await customer_subscription_url(
                            session,
                            telegram_user_id=order.telegram_user_id,
                            account=account,
                            upstream_url=str(rw_user.get("subscriptionUrl") or ""),
                        )
                        payment_icons = await get_message_icons(session, "yoomoney", "paid")
                        payment_title = await get_ui_text(session, "payment_success_title", "Оплата прошла успешно")
                        await bot.send_message(
                            user.telegram_id,
                            f"{payment_icons['paid']} <b>{escape(payment_title)}</b>\n\n"
                            f"{payment_icons['yoomoney']} ЮMoney подтвердил перевод.\n"
                            "Подписка активирована/продлена автоматически.\n"
                            f"Ссылка: <code>{escape(subscription_url or '—')}</code>",
                        )
                    except Exception:
                        pass
            except Exception as exc:
                event.status = "APPLY_FAILED"
                event.error_message = str(exc)[:2000]
                event.processed_at = datetime.now(UTC)
                await session.commit()
                if user:
                    try:
                        payment_icons = await get_message_icons(session, "yoomoney", "warning")
                        delayed_title = await get_ui_text(session, "payment_delayed_title", "Оплата получена")
                        await bot.send_message(
                            user.telegram_id,
                            f"{payment_icons['warning']} <b>{escape(delayed_title)}</b>\n\n"
                            f"{payment_icons['yoomoney']} ЮMoney подтвердил перевод, но применение тарифа задержалось.\n\n"
                            "Повторно платить не нужно — заказ сохранён, администратор сможет повторить применение.",
                        )
                    except Exception:
                        pass
                for admin_id in settings.admin_ids:
                    try:
                        await bot.send_message(admin_id, f"⚠️ ЮMoney заказ #{order.id}: оплата есть, применение Remnawave не завершилось.")
                    except Exception:
                        pass

        return PlainTextResponse("OK", status_code=200)

    register_auth_routes(app, bot)
    register_admin_routes(app, bot, remnawave)
    return app
