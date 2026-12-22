"""Run in a fresh interpreter with httpx and aiosqlite. No network or provider credentials."""
import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
import secrets
import sys
from unittest.mock import patch
from uuid import uuid4


class Fixture:
    def __init__(self):
        self.created = []
        self.renewed = []
        self.current = None

    async def create_web_paid_user(self, **params):
        self.created.append(params)
        self.current = {
            "id": 31, "username": "Synthetic", "status": "ACTIVE",
            "expireAt": (datetime.now(UTC) + timedelta(days=params["days"])).isoformat(),
            "hwidDeviceLimit": params["device_limit"], "subscriptionUrl": "https://shop.invalid/sub/example",
        }
        return self.current

    async def get_user(self, remote):
        assert remote == 31
        return self.current

    def with_operation(self, operation):
        assert operation.startswith("web-order:")
        return self

    async def extend_user(self, remote, days):
        assert remote == 31
        self.renewed.append(days)
        return self.current


async def exercise():
    import httpx
    from fastapi import FastAPI
    from sqlalchemy import event, select
    import app.models
    from app.db.base import Base
    from app.db.session import engine, SessionFactory
    from app.models.affiliate import ResellerProfile
    from app.models.commerce import PaymentGateway, Plan
    from app.models.user import TelegramUser
    from app.models.reseller_cabinet import ResellerCommission, ResellerOrderTerms, ResellerPlanPrice
    from app.models.web_portal import WebIdentity, WebOrder
    from app.models.vpn_account import VpnAccount
    from app.services.reseller_pricing import seller_sales_page, shop_for_purchase
    from app.services.store_channels import StoreChannel
    from app.services.store_directory import client_page, client_details, shop_page
    from app.services.web_checkout import apply_checkout
    from app.services.web_portal import create_web_customer
    from app.web.email_customer import register_email_customer_routes
    from app.web.auth import register_auth_routes

    assert engine.url.drivername == "sqlite+aiosqlite" and engine.url.database == ":memory:" and not engine.url.host

    @event.listens_for(engine.sync_engine, "connect")
    def sqlite_compat(connection, _):
        # Sequential exercise only. PostgreSQL lock contention requires a separate database test.
        for method in ("pg_try_advisory_lock", "pg_try_advisory_xact_lock", "pg_advisory_unlock"):
            connection.create_function(method, 1, lambda key: 1)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    provider = Fixture()
    app = FastAPI()
    register_email_customer_routes(app, provider)
    register_auth_routes(app, None)
    async with SessionFactory() as db:
        for i, slug in enumerate(("alpha", "beta"), 1):
            db.add(TelegramUser(id=i, telegram_id=1000+i))
            db.add(ResellerProfile(id=i, owner_user_id=i, store_name=slug, slug=slug, status="ACTIVE"))
            db.add(StoreChannel(profile_id=i, brand_name=slug.upper(), site_enabled=True))
            db.add(ResellerPlanPrice(profile_id=i, plan_id=1, price_rub=i*100+1, price_stars=10))
        db.add(Plan(id=1, name="Month", duration_days=30, price_rub=90, device_limit=2,
                    squad_uuids=[str(uuid4())], is_active=True))
        db.add(Plan(id=2, name="Hidden", duration_days=30, price_rub=80, is_active=False))
        db.add(PaymentGateway(code="YOOMONEY_RUB", display_name="Test", is_active=True,
                              currency="RUB", requisites="41001000000000"))
        _, first = await create_web_customer(db)

    async def confirm(public_id):
        async with SessionFactory() as db:
            order = await db.scalar(select(WebOrder).where(WebOrder.public_id == public_id))
            assert order.status == "PENDING"
            order.status, order.paid_at, order.provider_operation_id = "PAID", datetime.now(UTC), str(uuid4())
            await db.commit()
            order_id = order.id
        # The second application must not reissue the VPN or credit a second commission.
        await apply_checkout(order_id, provider)
        await apply_checkout(order_id, provider)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://shop.invalid/api/web/") as api:
        token = first

        async def call(method, route, payload=None, *, shop=None, status=200):
            headers = {"Authorization": "Bearer " + token} if token else {}
            if shop:
                headers["X-Pauk-Shop"] = shop
            response = await api.request(method, route, json=payload, headers=headers)
            assert response.status_code == status, (method, route.split("/")[0], response.status_code)
            return response.json()

        token = None
        public = await call("GET", "email/shops/alpha")
        assert public["shop"]["name"] == "ALPHA"
        assert set(public["shop"]) == {"name", "slug", "description", "accent", "bot_username"}
        assert [p["rub"] for p in public["plans"]] == [101]
        assert [p["rub"] for p in (await call("GET", "email/shops/beta"))["plans"]] == [201]
        await call("GET", "email/shops/absent", status=404)
        token = first
        creds = {"email": "buyer@example.org", "password": secrets.token_urlsafe(27)}
        registered = await call("POST", "auth/register", dict(creds, display_name="Ada"))
        token = registered["access_token"]
        assert not registered["profile"]["telegram"]
        await call("POST", "auth/logout")
        token = None
        token = (await call("POST", "auth/login", creds))["access_token"]
        overview = await call("GET", "email/overview", shop="alpha")
        assert overview["features"]["sales"] and overview["subscriptions"] == []
        assert [p["rub"] for p in overview["plans"]] == [101]
        post = {"plan_id": 1, "gateway": "YOOMONEY_RUB", "request_key": str(uuid4()), "quoted_rub": 101}
        await call("POST", "email/orders", dict(post, quoted_rub=99), shop="alpha", status=409)
        order = (await call("POST", "email/orders", post, shop="alpha"))["order"]
        assert order["amount"] == 101
        assert order["payment_form"]["fields"]["successURL"] == "https://shop.invalid/shop/alpha?tab=payments"
        assert order["id"] == (await call("POST", "email/orders", post, shop="alpha"))["order"]["id"]
        assert not (await call("GET", "email/orders", shop="beta"))["orders"]
        path = "email/payments/" + order["id"] + "/check"
        await call("POST", path, shop="beta", status=404)
        assert (await call("POST", path, shop="alpha"))["payable"]
        await confirm(order["id"])
        assert len(provider.created) == 1 and provider.created[0]["device_limit"] == 2
        account, = (await call("GET", "email/overview", shop="alpha"))["subscriptions"]
        assert account["subscription_url"] == provider.current["subscriptionUrl"]
        assert not (await call("GET", "email/overview", shop="beta"))["subscriptions"]
        general, = (await call("GET", "email/overview"))["subscriptions"]
        assert general["renewal_plans"][0]["rub"] == 101
        post.update(request_key=str(uuid4()), account_id=account["id"])
        await call("POST", "email/orders", dict(post, quoted_rub=201), shop="beta", status=409)
        renewal = (await call("POST", "email/orders", post, shop="alpha"))["order"]
        assert renewal["amount"] == 101 and renewal["purpose"] == "renew"
        await confirm(renewal["id"])
        assert provider.renewed == [30]
        async with SessionFactory() as db:
            terms = list(await db.scalars(select(ResellerOrderTerms)))
            credits = list(await db.scalars(select(ResellerCommission)))
            assert len(terms) == len(credits) == 2
            assert all(t.buyer_user_id is None and t.profile_id == 1 and t.plan_snapshot["price_rub"] == 101 for t in terms)
            assert all(c.gross_minor == 10100 and c.owner_minor == c.seller_minor == 5050 for c in credits)
            profile = await db.get(ResellerProfile, 1)
            rows, total = await client_page(db, profile, 0, 25, include_web=True)
            assert len(rows) == total == 1 and rows[0].id < 0 and rows[0].first_name == "Ada"
            assert rows[0].telegram_id is None and rows[0].email != creds["email"]
            details, _ = await client_details(db, profile, customer_ids_on_page=[rows[0].id])
            assert [a.remnawave_user_id for a in details[rows[0].id]] == [31]
            stores, _ = await shop_page(db, 0, 10)
            assert {s["slug"]: s["client_count"] for s in stores} == {"alpha": 1, "beta": 0}
            report = await seller_sales_page(db, profile, 0)
            assert len(report["sales"]) == 2 and report["sales"][0]["buyer"]["name"] == "Ada"
            channel = await db.get(StoreChannel, 1)
            channel.site_enabled = False
            await db.commit()
        await call("GET", "email/shops/alpha", status=404)
        await call("POST", "email/orders", dict(post, request_key=str(uuid4())), shop="alpha", status=404)
        assert len((await call("GET", "email/overview"))["subscriptions"]) == 1
        async with SessionFactory() as db:
            # Linking this email later must preserve the buyer, subscription and reseller.
            db.add(TelegramUser(id=3, telegram_id=1003, first_name="Ada"))
            db.add(VpnAccount(id=7, telegram_user_id=3, remnawave_user_id=31))
            buyer = await db.scalar(select(WebIdentity).where(WebIdentity.email == creds["email"]))
            buyer.telegram_user_id = 3
            await db.flush()
            linked_shop = await shop_for_purchase(db, 3, 7)
            assert linked_shop.id == 1
            rows, total = await client_page(db, linked_shop, 0, 25, include_web=True)
            assert len(rows) == total == 1 and rows[0].telegram_id == 1003
            details, _ = await client_details(db, linked_shop, customer_ids_on_page=[3])
            assert [a.remnawave_user_id for a in details[3]] == [31]
            (await db.get(StoreChannel, 1)).site_enabled = True
            (await db.get(ResellerProfile, 1)).status = "ARCHIVED"
            await db.commit()
            assert await shop_for_purchase(db, 3, 7) is None
        await call("GET", "email/shops/alpha", status=404)
        await call("POST", "email/orders", dict(post, request_key=str(uuid4())), shop="alpha", status=404)
    await engine.dispose()


if __name__ == "__main__":
    if not __debug__ or "app.db.session" in sys.modules:
        raise SystemExit("Use a fresh Python process with assertions enabled")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from app.core.config import Settings
    config = Settings(_env_file=None, BOT_TOKEN="123:fixture", DATABASE_URL="sqlite+aiosqlite:///:memory:",
                      WEB_PORTAL_PUBLIC_URL="https://shop.invalid/sub/", VPN_PLATFORM_BASE_URL="https://shop.invalid",
                      YOOMONEY_NOTIFICATION_SECRET="fixture-local")
    with patch("app.core.config.get_settings", return_value=config):
        asyncio.run(exercise())
    print("Storefront email checkout, subscriptions, reporting and commissions OK")
