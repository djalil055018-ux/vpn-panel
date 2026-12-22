"""Synthetic aiogram, isolated in-memory SQLite. No API calls or outgoing messages."""
import asyncio
import os
import sys
import unittest
from contextlib import ExitStack
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from aiogram.types import Update, User, WebhookInfo
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import Settings
from app.db.base import Base
from app.models.affiliate import ResellerProfile
from app.models.commerce import Plan
from app.models.engagement import ReferralRelation
from app.models.reseller_cabinet import (
    ResellerCommission, ResellerOrderTerms, ResellerPlanPrice, ResellerShoppingContext,
)
from app.models.store_channels import StoreChannel
from app.models.user import TelegramUser
from app.models.web_checkout import WebCheckout
from app.models.web_portal import WebCustomer, WebOrder

MAIN, FIRST, SECOND = 70001, 70002, 70003
ALICE, BOB, BUYER = 901, 902, 903
MANAGER = "PlatformFixtureBot"


def token(number):
    return str(number) + ":" + "f" * 35


def update(user_id, text="/start", *, callback=None, chat_id=None, group=False, bot_id=FIRST, date=100):
    sender = dict(id=user_id, first_name="Fixture", is_bot=False)
    message = dict(message_id=7, date=date, chat=dict(id=chat_id or user_id, type="group" if group else "private"),
                   text=text)
    if callback:
        message["from"] = dict(id=bot_id, is_bot=True, first_name="Store")
        return Update.model_validate({"update_id": 11, "callback_query": {
            "id": "test", "from": sender, "message": message, "chat_instance": "local", "data": callback}})
    message["from"] = sender
    return Update.model_validate({"update_id": 11, "message": message})


class Transport:
    """Replace only the transport. aiogram constructs the actual Telegram methods."""

    def __init__(self):
        self.opened = self.closed = 0
        self.calls = []
        self.replies = []
        self.webhook = ""
        self.error = None
        self.fake_id = None
        self.polling = asyncio.Queue()
        self.pending = {}

    async def __aenter__(self):
        self.opened += 1
        return self

    async def __aexit__(self, *exc):
        self.closed += 1

    async def __call__(self, bot, method, timeout=None):
        op = method.__api_method__
        self.calls.append(op)
        if self.error:
            raise self.error
        if op == "getMe":
            return User(id=self.fake_id or bot.id, is_bot=True, first_name="Store",
                        username=f"Shop{bot.id}Bot")
        if op == "getWebhookInfo":
            return WebhookInfo(url=self.webhook, has_custom_certificate=False, pending_update_count=0)
        if op == "answerCallbackQuery":
            return True
        if op == "sendMessage":
            self.replies.append(method)
            return True
        if op == "getUpdates":
            self.polling.put_nowait((bot.id, method))
            if bot.id in self.pending:
                return self.pending.pop(bot.id)
            await asyncio.Event().wait()
        raise AssertionError("Unexpected Telegram method")


def links(reply):
    return [b.url or b.callback_data for row in reply.reply_markup.inline_keyboard for b in row]


class StoreBots(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        config = Settings(_env_file=None, BOT_TOKEN=token(MAIN), DATABASE_URL="sqlite+aiosqlite:///:memory:",
                          PUBLIC_BASE_URL="https://shop.fixture.invalid",
                          SELLER_CABINET_PUBLIC_URL="https://shop.fixture.invalid",
                          WEB_PROXY_SECRET="x" * 48, TELEGRAM_PROXY_URL="")
        # Importing the normal app config must not select a deployment or its credentials.
        scope.enter_context(patch.dict(os.environ, {"PAUK_STORE_BOT_KEY": "k" * 48}))
        scope.enter_context(patch("app.core.config.get_settings", return_value=config))
        from app.services import store_bots, store_channels, seller_auth
        self.bots, self.channels = store_bots, store_channels
        for module in (store_bots, store_channels, seller_auth):
            scope.enter_context(patch.object(module, "get_settings", return_value=config))

        db = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(db.dispose)
        async with db.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        self.factory = async_sessionmaker(db, expire_on_commit=False)
        self.transport = Transport()
        scope.enter_context(patch.object(store_bots, "SessionFactory", self.factory))
        scope.enter_context(patch.object(store_bots, "AiohttpSession", return_value=self.transport))
        async with self.factory() as session:
            await self.seed(session)
            self.shop = await store_channels.active_store_bot(session, 1)
            self.other = await store_channels.active_store_bot(session, 2)

    async def seed(self, session):
        session.add(Plan(id=1, name="Месяц", duration_days=30, price_rub=511, price_stars=120,
                         squad_uuids=["fixture"]))
        for index, owner, bot_id, price in [(1, ALICE, FIRST, 303), (2, BOB, SECOND, 505)]:
            session.add(TelegramUser(id=index, telegram_id=owner))
            session.add(ResellerProfile(id=index, owner_user_id=index, slug=f"shop-{index}",
                                        store_name=f"Store {index}", status="ACTIVE" if index == 1 else "APPROVED"))
            session.add(StoreChannel(profile_id=index, brand_name=f"Бренд {index}", bot_id=bot_id,
                                     bot_username=f"Shop{bot_id}Bot", bot_status="ACTIVE", site_enabled=index == 1,
                                     bot_ciphertext=self.channels._seal(index, bot_id, token(bot_id))))
            session.add(ResellerPlanPrice(profile_id=index, plan_id=1, price_rub=price, price_stars=price+1))
        for index in range(3, 15):
            session.add(TelegramUser(id=index, telegram_id=900+index,
                                     first_name="Чужой" if index == 14 else f"Покупатель {index}"))
            session.add(ReferralRelation(referrer_user_id=2 if index == 14 else 1, referred_user_id=index))
        now = datetime.now(UTC)
        session.add(WebCustomer(id=1, public_id="web", access_token_hash="h"*64,
                                display_name="Покупатель сайта", email="private@fixture.invalid"))
        session.add(WebOrder(id=1, public_id="order", web_customer_id=1, plan_id=1, amount=303, status="APPLIED",
                             applied_remnawave_user_id=1000, paid_at=now))
        session.add(WebCheckout(order_id=1, request_hash="f"*64, plan_name="Месяц", duration_days=30,
                                traffic_gb=30, device_limit=2, squads=["fixture"], target_kind="new"))
        session.add(ResellerOrderTerms(id=1, web_order_id=1, profile_id=1, seller_user_id=1,
                                       plan_snapshot={"name": "Месяц", "duration_days": 30}, hold_days=0))
        session.add(ResellerCommission(id=1, terms_id=1, profile_id=1, seller_user_id=1, currency="RUB",
                                       gross_minor=30300, owner_minor=15150, seller_minor=15150,
                                       minor_scale=100, available_at=now-timedelta(days=1), paid_at=now))
        await session.commit()

    async def ask(self, event, channel=None):
        channel = channel or self.shop
        count = len(self.transport.replies)
        async with self.bots._connection(channel.token) as (bot, _):
            await self.bots._answer(bot, channel, event, MANAGER)
        return self.transport.replies[-1] if len(self.transport.replies) > count else None

    async def test_validation_is_read_only_and_errors_do_not_include_credentials(self):
        verify = self.bots.verify_store_bot
        for value in (token(MAIN), token(MAIN).replace("f", "g"), token(FIRST) + " ", "bad"):
            with self.assertRaises(ValueError):
                await verify(value)
        self.assertEqual(self.transport.calls, [])
        self.assertEqual(await verify(token(FIRST)), (FIRST, self.shop.username))
        self.assertEqual(self.transport.calls, ["getMe", "getWebhookInfo"])
        self.transport.webhook = "https://example.invalid"
        with self.assertRaisesRegex(ValueError, "webhook"):
            await verify(token(FIRST))
        self.assertNotIn("deleteWebhook", self.transport.calls)
        self.transport.fake_id = MAIN
        with self.assertRaises(ValueError):
            await verify(token(FIRST))
        self.transport.error = RuntimeError(token(FIRST))
        with self.assertRaises(RuntimeError) as caught:
            await verify(token(FIRST))
        self.assertNotIn(token(FIRST), str(caught.exception))
        self.assertEqual(self.transport.closed, self.transport.opened)

    async def test_direct_and_web_sales_always_select_the_connected_store(self):
        reply = await self.ask(update(BUYER, "/start store_shop-2"))
        self.assertIn("Бренд 1", reply.text)
        self.assertIn("303 ₽", reply.text)
        self.assertNotIn("505 ₽", reply.text)
        self.assertIn("https://shop.fixture.invalid/shop/shop-1?tab=plans", links(reply))
        self.assertIn("https://shop.fixture.invalid/shop/shop-1?tab=renew", links(reply))
        self.assertIn("https://shop.fixture.invalid/shop/shop-1", links(reply))
        self.assertIn(f"https://t.me/{MANAGER}?start=store_shop-1", links(reply))
        other = await self.ask(update(BUYER), self.other)
        self.assertIn("505 ₽", other.text)
        self.assertIn("506 ⭐", other.text)
        self.assertEqual(links(other), [f"https://t.me/{MANAGER}?start=store_shop-2"])

    async def test_private_seller_views_are_scoped_and_paginated(self):
        reply = await self.ask(update(ALICE, "/seller"))
        self.assertTrue(reply.protect_content)
        self.assertIn("https://shop.fixture.invalid/seller/shop-1", links(reply))
        first = await self.ask(update(ALICE, "/clients"))
        self.assertIn("Клиенты магазина · 12", first.text)
        self.assertIn("clients:1", links(first))
        last = await self.ask(update(ALICE, callback="clients:1"))
        self.assertIn("Покупатель сайта", last.text)
        self.assertNotIn("private@", last.text)
        self.assertNotIn("Чужой", first.text + last.text)
        self.assertIn("clients:0", links(last))
        revenue = await self.ask(update(ALICE, callback="sales:0"))
        self.assertIn("Доступно · 151.50 ₽", revenue.text)
        self.assertIn("ваша доля 151.50 ₽", revenue.text)
        other = await self.ask(update(BOB, "/balance"), self.other)
        self.assertNotIn("151.50", other.text)
        prices = await self.ask(update(ALICE, callback="prices:0"))
        self.assertIn("303 ₽ / 304 ⭐", prices.text)

    async def test_checkout_link_selects_current_store_in_platform_bot(self):
        from app.bot.handlers import seller_login
        event = update(BUYER).message
        for shop in (self.shop, self.other):
            reply = await self.ask(update(BUYER), shop)
            payload = next(link.split("?start=")[1] for link in links(reply) if "?start=" in link)
            message = SimpleNamespace(chat=event.chat, from_user=event.from_user,
                                      text="/start " + payload, answer=AsyncMock())
            welcome = SimpleNamespace(start=AsyncMock())
            with patch.object(seller_login, "SessionFactory", self.factory), patch.dict(
                sys.modules, {"app.bot.handlers.common": welcome}
            ):
                await seller_login.store_entry(message)
            welcome.start.assert_awaited_once()
            async with self.factory() as session:
                context = await session.get(ResellerShoppingContext, 3)
                self.assertEqual(context.profile_id, shop.profile_id)

    async def test_no_seller_actions_for_outsiders_or_non_private_contexts(self):
        for event in (update(ALICE, "/clients", group=True), update(ALICE, chat_id=BOB),
                      update(ALICE, callback="clients:0", bot_id=SECOND),
                      update(ALICE, callback="admin:0")):
            self.assertIsNone(await self.ask(event))
        for event in (update(BUYER, "/admin"), update(BOB, "/clients"), update(BUYER, "/seller"),
                      update(BOB, callback="sales:0"), update(BUYER, callback="clients:0")):
            reply = await self.ask(event)
            self.assertNotIn("Покупатель", reply.text)
            self.assertNotIn("Доступно", reply.text)
            self.assertTrue(all(link.startswith("https://") and "/seller/" not in link for link in links(reply)))
            self.assertFalse(reply.protect_content)

    async def test_live_config_prevents_stale_replies(self):
        async with self.factory() as session:
            site = await session.get(StoreChannel, 1)
            site.site_enabled = False
            site.brand_name = "Другое имя"
            await session.commit()
        changed = await self.ask(update(BUYER))
        self.assertIn("Другое имя", changed.text)
        self.assertEqual(links(changed), [f"https://t.me/{MANAGER}?start=store_shop-1"])
        for stale in (replace(self.shop, owner_telegram_id=BOB), replace(self.shop, token=token(SECOND))):
            self.assertIsNone(await self.ask(update(BOB, "/clients"), stale))
        async with self.factory() as session:
            row = await session.get(StoreChannel, 1)
            row.bot_status = "DISCONNECTED"
            await session.commit()
            self.assertIsNone(await self.ask(update(ALICE)))
            row.bot_status = "ACTIVE"
            (await session.get(ResellerProfile, 1)).status = "ARCHIVED"
            await session.commit()
        self.assertIsNone(await self.ask(update(ALICE, "/sales")))

    async def test_independent_offsets_replacement_and_clean_shutdown(self):
        workers = {}
        reconcile = self.bots._reconcile
        self.addAsyncCleanup(reconcile, workers, [], "")
        self.transport.pending[FIRST] = [update(BUYER)]
        await reconcile(workers, [self.shop, self.other], MANAGER)
        calls = [await asyncio.wait_for(self.transport.polling.get(), 3) for _ in range(3)]
        self.assertEqual([q.offset for key, q in calls if key == FIRST], [None, 12])
        self.assertEqual([q.offset for key, q in calls if key == SECOND], [None])
        self.assertTrue(all(q.allowed_updates == ["message", "callback_query"] for _, q in calls))
        previous = workers[FIRST][-1]
        await reconcile(workers, [self.shop], MANAGER)
        self.assertIs(previous, workers[FIRST][-1])
        self.assertEqual(self.transport.closed, 1)
        await reconcile(workers, [replace(self.shop, token=token(FIRST).replace("f", "z"))], MANAGER)
        self.assertTrue(previous.cancelled())
        await asyncio.wait_for(self.transport.polling.get(), 3)
        await reconcile(workers, [], "")
        self.assertEqual(workers, {})
        self.assertEqual(self.transport.closed, self.transport.opened)

    async def test_main_shutdown_waits_for_all_store_connections(self):
        manager = SimpleNamespace(me=AsyncMock(return_value=SimpleNamespace(username=MANAGER)))
        loop = asyncio.create_task(self.bots.store_bots_loop(manager))
        try:
            ids = {(await asyncio.wait_for(self.transport.polling.get(), 3))[0] for _ in range(2)}
            self.assertEqual(ids, {FIRST, SECOND})
        finally:
            loop.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await loop
        self.assertEqual(self.transport.opened, self.transport.closed)

    async def test_activation_ignores_preexisting_messages_and_buttons(self):
        async with self.factory() as session:
            row = await session.get(StoreChannel, 1)
            row.bot_reviewed_at = datetime.fromtimestamp(150, UTC)
            await session.commit()
        async with self.factory() as session:
            fresh = await self.channels.active_store_bot(session, 1)
        self.assertIsNone(await self.ask(update(BUYER), fresh))
        self.assertIsNone(await self.ask(update(ALICE, callback="clients:0"), fresh))
        self.assertNotIn("answerCallbackQuery", self.transport.calls)
        self.assertIsNone(await self.ask(update(ALICE, date=200), self.shop))
        self.assertIsNotNone(await self.ask(update(ALICE, date=200), fresh))

    async def test_failed_connection_retries_without_logging_provider_errors(self):
        self.transport.error = RuntimeError(token(FIRST))
        with self.assertLogs(self.bots.log, level="WARNING") as messages:
            poll = asyncio.create_task(self.bots._run(self.shop, MANAGER))
            try:
                await asyncio.sleep(0)
                self.assertFalse(poll.done())
            finally:
                poll.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await poll
        self.assertNotIn(token(FIRST), " ".join(messages.output))
        self.assertEqual(self.transport.opened, self.transport.closed)


if __name__ == "__main__":
    unittest.main()
