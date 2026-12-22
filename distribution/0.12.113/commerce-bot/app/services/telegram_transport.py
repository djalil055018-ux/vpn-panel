from __future__ import annotations

import logging
from urllib.parse import urlsplit

from aiogram import Bot
from aiogram.client.default import DefaultBotProperties
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.enums import ParseMode

from app.core.config import Settings
from app.services.message_cleanup import CaptureOutgoingUiMiddleware


log = logging.getLogger(__name__)
ALLOWED_PROXY_SCHEMES = {"http", "socks4", "socks5"}


def normalize_proxy_url(raw_value: str | None) -> str | None:
    value = str(raw_value or "").strip()
    if not value:
        return None
    if any(ch.isspace() for ch in value):
        raise ValueError("TELEGRAM_PROXY_URL содержит пробелы.")
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in ALLOWED_PROXY_SCHEMES:
        raise ValueError(
            "TELEGRAM_PROXY_URL поддерживает только http://, socks4:// или socks5://."
        )
    try:
        proxy_port = parsed.port
    except ValueError as exc:
        raise ValueError("В TELEGRAM_PROXY_URL указан некорректный порт.") from exc
    if not parsed.hostname or proxy_port is None:
        raise ValueError("В TELEGRAM_PROXY_URL должны быть указаны адрес и порт прокси.")
    if parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        raise ValueError("TELEGRAM_PROXY_URL не должен содержать путь, query или fragment.")
    return value


def proxy_public_label(raw_value: str | None) -> str:
    proxy_url = normalize_proxy_url(raw_value)
    if proxy_url is None:
        return "прямое подключение"
    parsed = urlsplit(proxy_url)
    host = parsed.hostname or "—"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{parsed.scheme.lower()}://{host}:{parsed.port}"


def sanitize_telegram_error(exc: Exception, raw_proxy_url: str | None) -> str:
    text = str(exc).strip() or type(exc).__name__
    proxy_url = str(raw_proxy_url or "").strip()
    if proxy_url:
        text = text.replace(proxy_url, proxy_public_label(proxy_url))
        parsed = urlsplit(proxy_url)
        if parsed.password:
            text = text.replace(parsed.password, "***")
        if parsed.username:
            text = text.replace(parsed.username, "***")
    return text[:300]


def create_telegram_bot(settings: Settings) -> Bot:
    proxy_url = normalize_proxy_url(settings.telegram_proxy_url)
    session = AiohttpSession(
        proxy=proxy_url,
        timeout=settings.telegram_request_timeout_seconds,
    )
    session.middleware(CaptureOutgoingUiMiddleware())
    log.info("Telegram transport: %s", proxy_public_label(proxy_url))
    return Bot(
        token=settings.bot_token,
        session=session,
        default=DefaultBotProperties(parse_mode=ParseMode.HTML),
    )
