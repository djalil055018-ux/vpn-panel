from __future__ import annotations

import asyncio
import json
import logging
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from aiogram import BaseMiddleware, Bot
from aiogram.client.session.middlewares.base import BaseRequestMiddleware
from aiogram.methods import SendAnimation, SendMessage, SendPhoto
from aiogram.methods.base import TelegramMethod
from aiogram.types import CallbackQuery, Message, TelegramObject
from redis.asyncio import Redis

from app.core.config import get_settings


log = logging.getLogger(__name__)
settings = get_settings()
_redis: Redis | None = None
_memory_state: dict[int, list[int]] = {}
_cleanup_lock = asyncio.Lock()
_PRESERVED_STATE_GROUPS = {"supportstate", "manualproofstate", "migrationstates"}


@dataclass
class OutgoingCapture:
    chat_id: int
    message_ids: list[int] = field(default_factory=list)


_capture: ContextVar[OutgoingCapture | None] = ContextVar("ui_outgoing_capture", default=None)


def begin_outgoing_capture(chat_id: int) -> tuple[OutgoingCapture, Token]:
    bucket = OutgoingCapture(chat_id=int(chat_id))
    return bucket, _capture.set(bucket)


def end_outgoing_capture(token: Token) -> None:
    _capture.reset(token)


def _redis_key(chat_id: int) -> str:
    return f"wps:ui-cleanup:v1:{int(chat_id)}"


def _redis_client() -> Redis:
    global _redis
    if _redis is None:
        _redis = Redis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=1,
            socket_timeout=1,
        )
    return _redis


def _normalize_ids(values: list[int]) -> list[int]:
    result: list[int] = []
    for raw in values:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in result:
            result.append(value)
    return result[-10:]


async def load_ui_message_ids(chat_id: int) -> list[int]:
    try:
        payload = await _redis_client().get(_redis_key(chat_id))
        if payload:
            decoded = json.loads(payload)
            if isinstance(decoded, list):
                result = _normalize_ids(decoded)
                _memory_state[int(chat_id)] = result
                return result
    except Exception as exc:
        log.debug("UI cleanup Redis read failed: %s", exc)
    return list(_memory_state.get(int(chat_id), []))


async def save_ui_message_ids(chat_id: int, message_ids: list[int]) -> None:
    normalized = _normalize_ids(message_ids)
    _memory_state[int(chat_id)] = normalized
    try:
        await _redis_client().setex(
            _redis_key(chat_id),
            int(settings.message_cleanup_tracking_seconds),
            json.dumps(normalized),
        )
    except Exception as exc:
        log.debug("UI cleanup Redis write failed: %s", exc)


async def delete_messages_safely(bot: Bot, chat_id: int, message_ids: list[int]) -> int:
    deleted = 0
    for message_id in _normalize_ids(message_ids):
        try:
            await bot.delete_message(chat_id=int(chat_id), message_id=message_id)
            deleted += 1
        except Exception:
            # Telegram can reject messages older than its deletion window or
            # messages already removed by the user.  Cleanup must never break UI.
            continue
    return deleted


async def close_message_cleanup() -> None:
    global _redis
    client, _redis = _redis, None
    if client is not None:
        try:
            await client.aclose()
        except Exception:
            pass


class CaptureOutgoingUiMiddleware(BaseRequestMiddleware):
    """Collect transient replies sent during one private message update."""

    async def __call__(
        self,
        make_request: Callable[[Bot, TelegramMethod[Any]], Awaitable[Any]],
        bot: Bot,
        method: TelegramMethod[Any],
    ) -> Any:
        result = await make_request(bot, method)
        bucket = _capture.get()
        if (
            bucket is not None
            and isinstance(method, (SendMessage, SendPhoto, SendAnimation))
            and isinstance(result, Message)
            and int(result.chat.id) == bucket.chat_id
        ):
            bucket.message_ids = _normalize_ids([*bucket.message_ids, result.message_id])
        return result


def _private_message(event: Message) -> bool:
    return str(event.chat.type).lower().endswith("private")


async def _state_name(data: dict[str, Any]) -> str | None:
    state = data.get("state")
    if state is None or not hasattr(state, "get_state"):
        return None
    try:
        return await state.get_state()
    except Exception:
        return None


def _preserve_message(event: Message, state_name: str | None) -> bool:
    if event.successful_payment is not None:
        return True
    if any(
        value is not None
        for value in (
            event.photo,
            event.document,
            event.video,
            event.audio,
            event.voice,
            event.video_note,
            event.contact,
            event.location,
            event.poll,
        )
    ):
        return True
    group = str(state_name or "").split(":", 1)[0].lower()
    return group in _PRESERVED_STATE_GROUPS


class CleanTransientMessageMiddleware(BaseMiddleware):
    """Keep one transient bot screen while preserving payments and support."""

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        if (
            not settings.message_cleanup_enabled
            or not isinstance(event, Message)
            or not _private_message(event)
            or _preserve_message(event, await _state_name(data))
        ):
            return await handler(event, data)

        bucket, token = begin_outgoing_capture(event.chat.id)
        try:
            result = await handler(event, data)
        finally:
            end_outgoing_capture(token)

        # Unhandled messages or handlers without a transient response must not
        # cause any deletion.
        new_ids = _normalize_ids(bucket.message_ids)
        if not new_ids:
            return result
        async with _cleanup_lock:
            previous_ids = await load_ui_message_ids(event.chat.id)
            await delete_messages_safely(
                event.bot,
                event.chat.id,
                [value for value in previous_ids if value not in new_ids],
            )
            if settings.message_cleanup_delete_user_messages:
                await delete_messages_safely(event.bot, event.chat.id, [event.message_id])
            await save_ui_message_ids(event.chat.id, new_ids)
        return result


class TrackCallbackUiMiddleware(BaseMiddleware):
    """Remember callback-based screens so the next text step can remove them."""

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        result = await handler(event, data)
        if (
            settings.message_cleanup_enabled
            and isinstance(event, CallbackQuery)
            and event.message is not None
            and isinstance(event.message, Message)
            and _private_message(event.message)
        ):
            async with _cleanup_lock:
                existing = await load_ui_message_ids(event.message.chat.id)
                await save_ui_message_ids(
                    event.message.chat.id,
                    [*existing, event.message.message_id],
                )
        return result
