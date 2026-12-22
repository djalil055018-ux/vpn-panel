"""Exercise the two shop identities through the actual internal HTTP routes."""
import os
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import Settings
from app.db.base import Base
from app.models.affiliate import ResellerProfile
from app.models.reseller_cabinet import SellerSession, ResellerManagementAudit
from app.models.store_channels import StoreChannel
from app.models.user import TelegramUser


class StoreChannelTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.owner = str(uuid4())
        self.token = "72001:" + "s" * 35
        key = "x" * 48
        settings = Settings(_env_file=None, BOT_TOKEN="70001:" + "f" * 35,
                            DATABASE_URL="sqlite+aiosqlite:///:memory:",
                            PUBLIC_BASE_URL="https://shop.fixture.invalid",
                            SELLER_CABINET_PUBLIC_URL="https://shop.fixture.invalid",
                            WEB_PROXY_SECRET="p" * 48, TELEGRAM_PROXY_URL="")
        stack.enter_context(patch.dict(os.environ, {"PAUK_STORE_BOT_KEY":"", "PAUK_STORE_DIRECTORY_KEY":key}))
        stack.enter_context(patch("app.core.config.get_settings", return_value=settings))
        from app.services import store_bots, store_channels, seller_auth
        from app.web import store_channels as routes
        self.service = store_channels
        for mod in (store_bots, store_channels, seller_auth):
            stack.enter_context(patch.object(mod,"get_settings",return_value=settings))
        # SQLite timestamps are naive. PostgreSQL supplies UTC on the real deployment.
        stack.enter_context(patch.object(seller_auth,"now",side_effect=datetime.now))
        self.verify = AsyncMock(return_value=(72001, "MerchantBot"))
        stack.enter_context(patch.object(store_bots,"verify_store_bot",self.verify))
        db = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(db.dispose)
        async with db.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        self.factory = async_sessionmaker(db,expire_on_commit=False)
        stack.enter_context(patch.object(routes,"SessionFactory",self.factory))
        async with self.factory() as session:
            for n in (1,2):
                session.add(TelegramUser(id=n,telegram_id=1000+n))
                session.add(ResellerProfile(id=n,owner_user_id=n,slug=f"store-{n}",
                                            store_name=f"Магазин {n}",status="APPROVED"))
                session.add(SellerSession(token_hash=seller_auth.digest(str(n)*48),profile_id=n,
                                          owner_user_id=n,expires_at=datetime.now()+timedelta(days=1)))
            await session.commit()
        api = FastAPI()
        routes.register_channels(api)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=api),base_url="https://fixture.invalid",
                                        headers={"X-Pauk-Store-Directory-Key":key})
        self.addAsyncCleanup(self.client.aclose)

    async def call(self,action=None,version=0,*,seller=False,shop=1,expected=200,**fields):
        url = "/api/internal/pauk/" + ("seller" if seller else f"seller-admin/{shop}") + "/channels"
        headers = {"Authorization":"Bearer "+str(shop)*48} if seller else {}
        if action:
            body = dict(action=action,version=version,**fields)
            if not seller:
                body["owner_account_id"]=self.owner
            result = await self.client.patch(url,headers=headers,json=body)
        else:
            result = await self.client.get(url,headers=headers)
        self.assertNotIn(self.token,result.text)
        self.assertNotIn("ciphertext",result.text)
        self.assertEqual(result.status_code,expected,result.text)
        if expected==200:
            self.assertIn("no-store",result.headers["cache-control"])
        return result.json()

    async def active(self):
        async with self.factory() as session:
            return await self.service.active_store_bots(session)

    async def test_seller_requests_owner_confirms_separately(self):
        self.assertEqual((await self.call(seller=True))["status"],"NONE")
        req=await self.call("request",seller=True,username="@merchantbot")
        self.assertEqual(req["status"],"REQUESTED")
        await self.call("approve",1,expected=409)
        await self.call("submit",1,token=self.token,seller=True,expected=422)
        self.verify.assert_not_awaited()
        self.verify.return_value=(72001,"DifferentBot")
        await self.call("submit",1,token=self.token,expected=409)
        self.verify.return_value=(72001,"MerchantBot")
        result=await self.call("submit",1,token=self.token)
        self.assertEqual((result["status"],result["username"]),("PENDING","MerchantBot"))
        self.assertEqual(await self.active(),[])
        for action in ("approve","disconnect","reject"):
            await self.call(action,2,seller=True,expected=403)
        await self.call("approve",2,seller=True,owner_account_id=self.owner,expected=422)
        await self.call("approve",1,expected=409)
        await self.call("submit",0,shop=2,token=self.token,expected=409)
        self.assertEqual((await self.call(seller=True,shop=2))["status"],"NONE")
        self.verify.reset_mock()
        approved=await self.call("approve",2)
        self.verify.assert_awaited_once_with(self.token)
        self.assertEqual(approved["status"],"ACTIVE")
        await self.call("approve",2,expected=409)
        running, = await self.active()
        self.assertEqual((running.profile_id,running.owner_telegram_id,running.username),(1,1001,"MerchantBot"))
        self.assertIsNotNone(running.approved_at)
        self.assertNotIn(self.token,repr(running))
        self.assertEqual(running.token,self.token)
        async with self.factory() as session:
            ciphertext=await session.scalar(select(StoreChannel.bot_ciphertext))
            self.assertTrue(ciphertext)
            self.assertNotIn(self.token,ciphertext)
            events=(await session.scalars(select(ResellerManagementAudit))).all()
            self.assertEqual([x.after_data["operation"] for x in events],["submit","approve"])
            log=repr([(x.before_data,x.after_data) for x in events])
            self.assertNotIn(self.token,log)
            self.assertNotIn(ciphertext,log)
        await self.call("disconnect",3)
        self.assertFalse(await self.active())
        await self.assert_erased()

    async def assert_erased(self):
        async with self.factory() as session:
            item=(await session.execute(select(StoreChannel.bot_id,StoreChannel.bot_ciphertext)
                                        .where(StoreChannel.profile_id==1))).one()
            self.assertEqual(tuple(item),(None,None))

    async def test_reject_both_forms_with_retry(self):
        await self.call("request",seller=True,username="@DealerBot")
        await self.call("reject",1)
        self.assertEqual((await self.call(seller=True))["status"],"REJECTED")
        await self.call("submit",2,token=self.token)
        await self.call("reject",3)
        await self.assert_erased()
        await self.call("approve",4,expected=409)
        self.assertFalse(await self.active())
        await self.call("submit",0,token=self.token,shop=2)
        self.assertEqual((await self.call(seller=True,shop=2))["status"],"PENDING")

    async def test_direct_submission_rechecked_and_closed_on_error(self):
        await self.call("submit",token=self.token)
        self.verify.side_effect=ValueError(self.token)
        await self.call("approve",1,expected=422)
        self.verify.side_effect=TimeoutError(self.token)
        await self.call("approve",1,expected=503)
        self.assertFalse(await self.active())
        self.verify.side_effect=None
        self.verify.return_value=(72001,"ChangedBot")
        await self.call("approve",1,expected=409)
        self.assertEqual((await self.call())["status"],"PENDING")
        await self.call("reject",1)
        await self.assert_erased()

    async def test_branding_site_and_disabled_shop(self):
        settings=dict(name="Мой VPN",description="Быстро и просто",accent="#aaff55",site_enabled=True)
        await self.call("publish",seller=True,**{**settings,"name":"<>"},expected=422)
        await self.call("publish",seller=True,**settings,username="ExtraBot",expected=422)
        site=await self.call("publish",seller=True,**settings)
        self.assertEqual(site["site_url"],"https://shop.fixture.invalid/shop/store-1")
        self.assertFalse((await self.call(seller=True,shop=2))["site_enabled"])
        await self.call("submit",1,token=self.token)
        async with self.factory() as session:
            _, first=await self.service.public_store(session,"store-1")
            self.assertEqual(first["name"],settings["name"])
            self.assertIsNone(first["bot_username"])
        await self.call("approve",2)
        async with self.factory() as session:
            profile, second=await self.service.public_store(session,"store-1")
            self.assertEqual(second["bot_username"],"MerchantBot")
            profile.status="ARCHIVED"
            await self.service.disable_channels(session,1)
            await session.commit()
            with self.assertRaises(HTTPException) as unavailable:
                await self.service.public_store(session,"store-1")
            self.assertEqual(unavailable.exception.status_code,404)
        await self.call("publish",4,**settings,expected=403)
        await self.call(seller=True,expected=403)
        self.assertFalse(await self.active())
        await self.assert_erased()

    async def test_validation_never_echoes_credentials(self):
        await self.call("submit",token=self.token*4,expected=422)
        await self.call("submit",token=self.token*120,expected=413)
        await self.call("approve",token=self.token,expected=422)
        await self.call("request",seller=True,username=self.token,expected=422)
        self.verify.assert_not_awaited()
        path="/api/internal/pauk/seller-admin/1/channels"
        self.assertEqual((await self.client.get(path,headers={"X-Pauk-Store-Directory-Key":""})).status_code,404)
        self.assertEqual((await self.client.get("/api/internal/pauk/seller/channels")).status_code,401)
