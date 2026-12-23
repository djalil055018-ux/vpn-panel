"""Independent, read-only Telegram storefronts. Only the platform processes orders."""
from __future__ import annotations

import asyncio
import logging
import re
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from aiogram import Bot
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.exceptions import TelegramAPIError, TelegramRetryAfter, TelegramUnauthorizedError
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions, Update

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.affiliate import ResellerProfile
from app.services.affiliate import format_minor
from app.services.reseller_pricing import catalog_for_shop, payable_shop_stars, seller_sales_page
from app.services.seller_auth import SLUG, cabinet_url, profile_for_telegram
from app.services.seller_lifecycle import is_active_seller
from app.services.store_channels import StoreBot, USERNAME, active_store_bot, active_store_bots
from app.services.store_directory import client_page
from app.services.telegram_transport import normalize_proxy_url
from app.services.web_storefront import shop_plans

log = logging.getLogger(__name__)
_USERNAME = re.compile(r"[A-Za-z0-9_]{1,32}")
_PAGE = 10
_INTERVAL = 15


class _ConnectionProblem(ValueError):
    """Only locally defined, public error messages may enter this exception."""


def _token_id(token: str) -> int:
    if not isinstance(token, str) or not re.fullmatch(r"[1-9][0-9]{4,15}:[A-Za-z0-9_-]{30,100}", token):
        raise _ConnectionProblem("Проверьте формат токена от BotFather.")
    number = token.partition(":")[0]
    if number == get_settings().bot_token.partition(":")[0]:
        raise _ConnectionProblem("Основной бот уже обслуживает платформу. Выберите отдельного бота.")
    return int(number)


@asynccontextmanager
async def _connection(token: str):
    bot_id = _token_id(token)
    settings = get_settings()
    # Do not share the main bot's UI cleanup, FSM, handlers, or request middleware.
    async with AiohttpSession(
        proxy=normalize_proxy_url(settings.telegram_proxy_url),
        timeout=settings.telegram_request_timeout_seconds,
    ) as session:
        bot = Bot(token=token, session=session)
        me = await bot.get_me(request_timeout=8)
        if not me.is_bot or me.id != bot_id or not USERNAME.fullmatch(me.username or ""):
            raise _ConnectionProblem("Telegram не подтвердил данные бота.")
        if (await bot.get_webhook_info(request_timeout=8)).url:
            raise _ConnectionProblem("У бота настроен webhook. Сначала отключите прежнюю интеграцию.")
        yield bot, me.username


async def verify_store_bot(token: str) -> tuple[int, str]:
    """Check identity and conflicts without changing webhooks or consuming any updates."""
    try:
        async with _connection(token) as (bot, username):
            return bot.id, username
    except _ConnectionProblem:
        raise
    except TelegramUnauthorizedError:
        raise ValueError("Telegram отклонил токен бота.") from None
    except Exception:
        # Telegram and transport exceptions can contain a request URL with the token.
        raise RuntimeError("Не удалось проверить бота в Telegram. Повторите попытку.") from None


def _single_line(value: str) -> str:
    return " ".join(str(value).split())[:80]


def _page_buttons(action: str, page: int, total: int):
    result = []
    if page:
        result.append(InlineKeyboardButton(text="← Назад", callback_data=f"{action}:{page-1}"))
    if (page + 1) * _PAGE < total:
        result.append(InlineKeyboardButton(text="Далее →", callback_data=f"{action}:{page+1}"))
    return [result] if result else []


async def _prices(session, profile, *, website: bool, page: int, editing: bool = False):
    if website:
        offers = await shop_plans(session, profile)
        items = [(p.name, p.duration_days, p.price_rub, 0) for p in offers]
    else:
        catalog = await catalog_for_shop(session, profile)
        items = [(p["name"], p["days"], p["rub"], p["stars"]) for p in catalog
                 if editing or p["rub"] > 0 or payable_shop_stars(p["stars"])]
    lines = []
    for name, days, rub, stars in items[page * _PAGE:(page + 1) * _PAGE]:
        prices = []
        if rub > 0:
            prices.append(f"{rub} ₽")
        if payable_shop_stars(stars):
            prices.append(f"{stars} ⭐")
        elif editing and stars > 0:
            prices.append("Stars недоступны. Укажите чётную цену в кабинете")
        lines.append(f"{_single_line(name)} · {days} дн. · {' / '.join(prices) or 'Нет цены'}")
    return lines or ["На этой странице пока нет тарифов."], len(items)


async def _clients(session, profile, page: int):
    rows, total = await client_page(session, profile, page, _PAGE, include_web=True)
    lines = [f"Клиенты магазина · {total}"]
    for index, row in enumerate(rows, 1 + page * _PAGE):
        name = _single_line(row.first_name or row.username or "Клиент")
        if row.telegram_id:
            label = f"@{row.username}" if row.username else f"Telegram ID {row.telegram_id}"
        else:
            label = "Сайт"
        lines.append(f"{index}. {name} · {label}")
    return lines, total


async def _sales(session, profile):
    report = await seller_sales_page(session, profile, 0)
    lines = [f"Продажи магазина с учётом возвратов · {report['total']}"]
    if report["pending_accounting"]:
        lines.append(f"Ожидают начисления · {report['pending_accounting']}")
    for sale in report["sales"][:3]:
        gross = format_minor(sale["gross"], sale["currency"], sale["scale"])
        share = format_minor(sale["seller"], sale["currency"], sale["scale"])
        status = "возврат" if sale["status"] == "REVERSED" else f"ваша доля {share}"
        lines.append(f"{_single_line(sale['plan'] or 'Тариф')} · {gross} · {status}")
    lines.append("\nЛичный баланс с учётом рефералов")
    for value in report["balances"]:
        for label, key in (("Доступно", "available"), ("На удержании", "held"),
                           ("В заявках", "reserved"), ("Выплачено", "paid")):
            amount = format_minor(value[key], value["currency"], value["scale"])
            lines.append(f"{label} · {amount}")
        lines.append("")
    return lines


async def _menu(session, channel: StoreBot, user_id: int, action: str, page: int, main_username: str):
    profile = await session.get(ResellerProfile, channel.profile_id)
    if not is_active_seller(profile) or profile.slug != channel.slug or not SLUG.fullmatch(channel.slug):
        return None
    seller = False
    if user_id == channel.owner_telegram_id:
        authorized = await profile_for_telegram(session, user_id)
        seller = authorized is not None and authorized.id == profile.id
    if not seller and action != "plans":
        action, page = "start", 0

    text = [_single_line(channel.brand), ""]
    buttons = []
    if seller and action == "clients":
        lines, total = await _clients(session, profile, page)
        text.extend(lines)
        buttons.extend(_page_buttons(action, page, total))
    elif seller and action in {"sales", "balance"}:
        text.extend(await _sales(session, profile))
    elif seller and action == "seller":
        text.append("Выберите раздел магазина. Изменить цены можно в кабинете продавца.")
    else:
        website = channel.site_enabled and action != "prices"
        text.append("Тарифы на сайте" if website else "Тарифы в Telegram")
        lines, total = await _prices(session, profile, website=website, page=page, editing=seller and action == "prices")
        text.extend(lines)
        buttons.extend(_page_buttons("plans" if action != "prices" else "prices", page, total))
        if channel.site_enabled:
            buttons.extend([
                [InlineKeyboardButton(text="Выбрать тариф на сайте", url=channel.url + "?tab=plans")],
                [InlineKeyboardButton(text="Мои подписки", url=channel.url),
                 InlineKeyboardButton(text="Продлить", url=channel.url + "?tab=renew")],
            ])
        buttons.append([InlineKeyboardButton(
            text="Покупки в Telegram", url=f"https://t.me/{main_username}?start=store_{channel.slug}",
        )])
    if seller:
        buttons.extend([
            [InlineKeyboardButton(text="Клиенты", callback_data="clients:0"),
             InlineKeyboardButton(text="Продажи и баланс", callback_data="sales:0")],
            [InlineKeyboardButton(text="Цены в Telegram", callback_data="prices:0"),
             InlineKeyboardButton(text="Витрина", callback_data="plans:0")],
            [InlineKeyboardButton(text="Кабинет продавца", url=cabinet_url(channel.slug))],
        ])
    return {
        "text": "\n".join(text).strip(), "parse_mode": None, "protect_content": seller,
        "reply_markup": InlineKeyboardMarkup(inline_keyboard=buttons),
        "link_preview_options": LinkPreviewOptions(is_disabled=True),
    }


def _utc(value: datetime | None):
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def _same_binding(current: StoreBot | None, previous: StoreBot) -> bool:
    # Identity cannot change in flight. Prices and branding are read live.
    return (current is not None and current.bot_id == previous.bot_id and current.token == previous.token
            and current.username.lower() == previous.username.lower() and current.profile_id == previous.profile_id
            and current.owner_telegram_id == previous.owner_telegram_id
            and _utc(current.approved_at) == _utc(previous.approved_at))


async def _answer(bot: Bot, channel: StoreBot, update: Update, main_username: str):
    callback = update.callback_query
    message = callback.message if callback else update.message
    if not message or message.chat.type != "private" or getattr(message, "business_connection_id", None):
        return
    sender = callback.from_user if callback else message.from_user
    if not sender or sender.is_bot or message.chat.id != sender.id:
        return
    if callback:
        if not getattr(message, "from_user", None) or message.from_user.id != bot.id:
            return
        match = re.fullmatch(r"(clients|sales|prices|plans):([0-9]{1,7})", callback.data or "")
        if not match:
            return
        action, page = match[1], int(match[2])
    else:
        if not message.text:
            return
        command = re.match(r"^/([A-Za-z]+)(?:@[A-Za-z0-9_]+)?(?:\s|$)", message.text)
        action = command[1].lower() if command else "start"
        page = 0

    async with SessionFactory() as session:
        current = await active_store_bot(session, channel.profile_id)
        if not _same_binding(current, channel) or bot.id != current.bot_id:
            return
        # A newly attached bot can have pending messages and buttons from a previous operator.
        if current.approved_at and _utc(message.date) < _utc(current.approved_at):
            return
        reply = await _menu(session, current, sender.id, action, page, main_username)
    if reply:
        if callback:
            try:
                await bot.answer_callback_query(callback_query_id=callback.id, request_timeout=5)
            except TelegramAPIError:
                pass  # An expired spinner should not prevent reading the store.
        await bot.send_message(chat_id=sender.id, **reply)


async def _run(channel: StoreBot, main_username: str):
    """Poll one approved bot, with independent offsets, retries and shutdown."""
    offset = None
    delay = 2
    while True:
        try:
            async with _connection(channel.token) as (bot, username):
                if bot.id != channel.bot_id or channel.username.lower() != username.lower():
                    raise _ConnectionProblem("Изменились данные бота.")
                while True:
                    updates = await bot.get_updates(
                        offset=offset, allowed_updates=["message", "callback_query"],
                        limit=25, timeout=25, request_timeout=40,
                    )
                    delay = 2
                    for update in updates:
                        try:
                            await _answer(bot, channel, update, main_username)
                        except TelegramRetryAfter:
                            raise
                        except TelegramAPIError:
                            pass  # A blocked chat or an expired callback must not stop other buyers.
                        except Exception:
                            log.warning("Не удалось подготовить ответ магазина.")
                        offset = update.update_id + 1
        except TelegramRetryAfter as error:
            await asyncio.sleep(max(1, error.retry_after))
        except Exception:
            if delay == 2:
                log.warning("Бот магазина недоступен. Подключение будет проверено повторно.")
            await asyncio.sleep(delay)
            delay = min(delay * 2, 120)


async def _reconcile(workers, channels, main_username):
    wanted = {c.bot_id: c for c in channels}
    if not _USERNAME.fullmatch(main_username or "") or len(wanted) != len(channels):
        wanted.clear()
    stopped = []
    for bot_id, (channel, username, task) in list(workers.items()):
        selected = wanted.get(bot_id)
        if not task.done() and _same_binding(selected, channel) and username == main_username:
            continue
        task.cancel()
        stopped.append(task)
        del workers[bot_id]
    if stopped:
        await asyncio.gather(*stopped, return_exceptions=True)
    for bot_id, channel in wanted.items():
        if bot_id not in workers:
            workers[bot_id] = (channel, main_username, asyncio.create_task(_run(channel, main_username)))


async def store_bots_loop(main_bot: Bot):
    workers = {}
    try:
        while True:
            try:
                async with SessionFactory() as session:
                    channels = await active_store_bots(session)
                username = (await main_bot.me()).username if channels else ""
                await _reconcile(workers, channels, username)
            except Exception:
                # Fail closed if the source of approved channels becomes unavailable.
                log.warning("Не удалось проверить подключения магазинов.")
                await _reconcile(workers, [], "")
            await asyncio.sleep(_INTERVAL)
    finally:
        await _reconcile(workers, [], "")
