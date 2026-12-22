"""Synthetic SQLite / ASGI checks. Run offline with the development dependencies."""
import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


async def run_fixture():
    from app.db.base import Base
    from app.models.affiliate import AffiliateSettings, AffiliateWithdrawal, BrandedSubscriptionLink, ResellerProfile
    from app.models.commerce import Order, Plan
    from app.models.engagement import ReferralCode, ReferralRelation
    from app.models.reseller_cabinet import (
        ResellerAccountBinding, ResellerCommission, ResellerManagementAudit, ResellerOrderTerms,
        ResellerShoppingContext, SellerLoginChallenge, SellerSession,
    )
    from app.models.store_channels import StoreChannel
    from app.models.user import TelegramUser
    from app.models.vpn_account import VpnAccount
    from app.services import affiliate, engagement, reseller_pricing, seller_auth, seller_lifecycle
    from app.web import seller as seller_api, store_directory

    database = create_async_engine("sqlite+aiosqlite:///:memory:")
    sessions = async_sessionmaker(database, expire_on_commit=False)
    try:
        async with database.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        now = datetime.now(UTC)
        expires = now + timedelta(hours=2)
        async with sessions() as session:
            session.add_all([TelegramUser(id=i, telegram_id=5000+i) for i in range(1, 5)])
            shop = ResellerProfile(id=1, owner_user_id=1, store_name="Archived fixture", slug="short-name", status="APPROVED")
            other = ResellerProfile(id=2, owner_user_id=2, store_name="Other", slug="other", status="ACTIVE")
            plan = Plan(id=1, name="Sample", duration_days=30, price_rub=200)
            session.add_all([
                shop, other, plan, AffiliateSettings(id=1, enabled=True, hold_days=0),
                StoreChannel(profile_id=1, brand_name="One", bot_id=100, site_enabled=True, bot_status="ACTIVE"),
                StoreChannel(profile_id=2, brand_name="Two", bot_id=200, site_enabled=True, bot_status="REQUESTED"),
                ReferralCode(telegram_user_id=1, code="old-code"),
                ReferralRelation(referrer_user_id=1, referred_user_id=3, source="store"),
                VpnAccount(id=1, telegram_user_id=3, remnawave_user_id=803),
                ResellerAccountBinding(remote_id=803, buyer_user_id=3, profile_id=1),
                BrandedSubscriptionLink(vpn_account_id=1, reseller_profile_id=1, token="fixture",
                                        upstream_url="https://fixture.invalid/sub/test", is_active=True),
                ResellerShoppingContext(profile_id=1, user_id=3, expires_at=expires),
                AffiliateWithdrawal(referrer_user_id=1, currency="RUB", amount_minor=1500, status="PAID", minor_scale=100),
            ])
            for idx in (1, 2):
                session.add(SellerSession(token_hash=str(idx), owner_user_id=idx, profile_id=idx, expires_at=expires))
                session.add(SellerLoginChallenge(public_id=str(idx), profile_id=idx, owner_user_id=idx,
                                                claim_hash="test", client_key="demo", expires_at=expires))
                session.add(Order(id=idx, public_id=f"order-{idx}", telegram_user_id=3, plan_id=1,
                                  currency="RUB", amount=200, status="PENDING", created_at=now-timedelta(hours=1)))
            session.add(SellerLoginChallenge(public_id="slug", expected_slug=shop.slug, claim_hash="demo",
                                            client_key="fixture", expires_at=expires))
            await session.flush()
            assert seller_lifecycle.is_active_seller(shop)
            for idx in (1, 2):
                await reseller_pricing.capture_terms(session, profile=shop, plan=plan, buyer_user_id=3, order_id=idx)
            first = await session.get(Order, 1)
            first.status, first.paid_at = "APPLIED", now - timedelta(minutes=10)
            await session.commit()
            await reseller_pricing.credit_sale(session, order=first)
            before = await affiliate.affiliate_balance(session, referrer_user_id=1, currency="RUB")
            assert before.earned_minor == 10000 and before.paid_minor == 1500
        app = FastAPI()
        store_directory.register_store_directory(app, None, None)
        seller_api.register_seller_routes(app, None, None)
        archive = "/api/internal/pauk/seller-admin/1/archive"
        data = dict(owner_account_id=str(uuid4()), expected_name=shop.store_name, expected_slug=shop.slug,
                    expected_status="APPROVED", confirmation="УДАЛИТЬ 1")
        key = "test-store-directory-" + uuid4().hex
        with (patch.object(store_directory, "SessionFactory", sessions),
              patch.object(seller_api, "SessionFactory", sessions),
              patch.dict("os.environ", {"PAUK_STORE_DIRECTORY_KEY": key})):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://fixture.invalid") as client:
                assert (await client.post(archive, json=data)).status_code == 404
                client.headers["X-Pauk-Store-Directory-Key"] = key
                for stale in (dict(confirmation="УДАЛИТЬ 2"), dict(expected_status="ACTIVE"), dict(expected_name="Old")):
                    assert (await client.post(archive, json={**data, **stale})).status_code == 409
                # A failure during closure must roll back status, challenges and sessions together.
                with patch("app.services.store_channels.disable_channels", side_effect=RuntimeError("fixture")):
                    try:
                        await client.post(archive, json=data)
                    except RuntimeError as err:
                        assert str(err) == "fixture"
                    else:
                        raise AssertionError("Expected rollback")
                async with sessions() as session:
                    assert (await session.get(ResellerProfile, 1)).status == "APPROVED"
                    assert (await session.get(SellerSession, "1")).revoked_at is None
                    assert (await session.get(SellerLoginChallenge, "1")).consumed_at is None
                for changed in (True, False):
                    response = await client.post(archive, json=data)
                    assert response.status_code == 200 and response.json() == {"id": 1, "status": "ARCHIVED", "changed": changed}
                for status in ("ACTIVE", "SUSPENDED"):
                    response = await client.post("/api/internal/pauk/seller-admin/1/status",
                                                 json={"owner_account_id": data["owner_account_id"], "status": status})
                    assert response.status_code == 409
                for archived, expected in ((False, 2), (True, 1)):
                    page = (await client.get("/api/internal/pauk/store-directory", params={"archived": archived})).json()
                    assert page["total"] == 1 and page["shops"][0]["id"] == expected
                    assert page["shops"][0]["bot_status"] == ("DISCONNECTED" if archived else "REQUESTED")
                    assert not {"bot_id", "bot_ciphertext", "bot_username"} & page["shops"][0].keys()
        async with sessions() as session:
            seller = await session.get(ResellerProfile, 1)
            assert not seller_lifecycle.is_active_seller(seller)
            assert await seller_auth.profile_for_telegram(session, 5001) is None
            assert (await session.get(SellerSession, "1")).revoked_at is not None
            assert (await session.get(SellerSession, "2")).revoked_at is None
            assert (await session.get(SellerLoginChallenge, "1")).consumed_at is not None
            assert (await session.get(SellerLoginChallenge, "slug")).consumed_at is not None
            assert (await session.get(SellerLoginChallenge, "2")).consumed_at is None
            channel = await session.get(StoreChannel, 1)
            assert not channel.site_enabled and channel.bot_status == "DISCONNECTED"
            assert (await session.get(StoreChannel, 2)).site_enabled
            assert await session.scalar(select(func.count()).select_from(ResellerManagementAudit)) == 1
            assert await reseller_pricing.shop_for_purchase(session, 3) is None
            assert await reseller_pricing.shop_for_purchase(session, 3, 1) is None
            assert (await session.get(ResellerAccountBinding, 803)).buyer_user_id == 3
            link, account, profile = await affiliate.branded_link_context(session, token="fixture")
            assert link.is_active and account.id == 1 and profile.id == 1
            assert await engagement.attach_referral_by_code(session, referred_user=await session.get(TelegramUser, 4), code="old-code") is None
            assert await affiliate.affiliate_balance(session, referrer_user_id=1, currency="RUB") == before
            try:
                await affiliate.create_or_update_reseller_profile(session, owner=await session.get(TelegramUser, 1), store_name="Renamed")
            except ValueError:
                pass
            else:
                raise AssertionError("Archived shop must not be reactivated")
            for attempt in (reseller_pricing.capture_terms(session, profile=shop, plan=plan, buyer_user_id=3, order_id=3),
                            reseller_pricing.update_shop_price(session, shop, 1, 240, 40, 0, owner_account_id=uuid4())):
                try:
                    await attempt
                except HTTPException as error:
                    assert error.status_code == 409
                else:
                    raise AssertionError("Archived shop must not sell or change prices")
            pending = await session.get(Order, 2)
            assert pending.status == "PENDING"
            pending.status, pending.paid_at = "APPLIED", datetime.now(UTC)
            await session.commit()
            await reseller_pricing.credit_sale(session, order=pending)
            await reseller_pricing.credit_sale(session, order=pending)
            for model in (ResellerOrderTerms, ResellerCommission):
                assert await session.scalar(select(func.count()).select_from(model)) == 2
            after = await affiliate.affiliate_balance(session, referrer_user_id=1, currency="RUB")
            assert after.earned_minor == 20000 and after.paid_minor == before.paid_minor
            assert not await seller_lifecycle.seller_referrals_allowed(session, 1, ordered_at=datetime.now(UTC))
            assert await seller_lifecycle.seller_referrals_allowed(session, 1, ordered_at=now-timedelta(days=1))
    finally:
        await database.dispose()


def test_archive():
    assert not Path(".env").exists(), "Run in an isolated source checkout"
    with patch.dict("os.environ", {"BOT_TOKEN": "123456:fixture_only", "DATABASE_URL": "sqlite+aiosqlite:///:memory:",
                                  "PUBLIC_BASE_URL": "https://panel.fixture.invalid"}):
        asyncio.run(run_fixture())


if __name__ == "__main__":
    test_archive()
    print("Archive, rollback, access, original subscriptions and settlement verified")
