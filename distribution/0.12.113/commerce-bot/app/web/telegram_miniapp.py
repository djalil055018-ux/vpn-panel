from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections import OrderedDict, deque
from typing import Literal
from urllib.parse import parse_qsl

from aiogram import Bot
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, InlineQueryResultArticle, InputTextMessageContent
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.commerce import Plan
from app.models.server_favorite import ServerFavorite
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount

settings = get_settings()
_request_windows: OrderedDict[int, deque[float]] = OrderedDict()


class MiniAppRequest(BaseModel):
    init_data: str = Field(min_length=1, max_length=8192)


class FavoriteRequest(MiniAppRequest):
    node_uuid: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9-]+$")
    favorite: bool


class ActionRequest(MiniAppRequest):
    action: Literal["connect", "servers", "tariffs", "devices", "profile", "support", "faq", "subscriptions", "trial"]


def _validated_init_data(init_data: str) -> dict[str, str]:
    try:
        pairs = parse_qsl(init_data, keep_blank_values=True, strict_parsing=True, max_num_fields=32)
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("duplicate fields")
        received_hash = fields.pop("hash", "")
        auth_date = int(fields.get("auth_date", ""))
        user = json.loads(fields["user"])
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="Перезапустите PAUK Mini App из Telegram") from None

    now = int(time.time())
    if not received_hash or auth_date > now + 30 or now - auth_date > 3600:
        raise HTTPException(status_code=401, detail="Сеанс Telegram устарел. Откройте приложение заново")
    if not settings.bot_token:
        raise HTTPException(status_code=503, detail="Авторизация временно недоступна")

    check_string = "\n".join(
        f"{key}={value}" for key, value in sorted(fields.items())
    )
    secret_key = hmac.new(b"WebAppData", settings.bot_token.encode("utf-8"), hashlib.sha256).digest()
    expected_hash = hmac.new(secret_key, check_string.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(received_hash, expected_hash):
        raise HTTPException(status_code=401, detail="Не удалось проверить Telegram. Откройте приложение заново")
    if not isinstance(user, dict) or isinstance(user.get("id"), bool):
        raise HTTPException(status_code=401, detail="Не удалось проверить пользователя Telegram")
    try:
        int(user["id"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Не удалось проверить пользователя Telegram") from None
    return fields


def _authorized_telegram_user_id(init_data: str) -> int:
    fields = _validated_init_data(init_data)
    try:
        user = json.loads(fields["user"])
        return int(user["id"])
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="Не удалось проверить пользователя Telegram") from None


def _rate_limit(telegram_id: int) -> None:
    now = time.monotonic()
    window = _request_windows.setdefault(telegram_id, deque())
    _request_windows.move_to_end(telegram_id)
    while window and window[0] <= now - 60:
        window.popleft()
    if len(window) >= 120:
        raise HTTPException(status_code=429, detail="Слишком много запросов. Попробуйте позже")
    window.append(now)
    while len(_request_windows) > 4096:
        _request_windows.popitem(last=False)


def register_telegram_miniapp_routes(app: FastAPI, remnawave, bot: Bot) -> None:
    @app.post("/api/telegram-miniapp/overview")
    async def miniapp_overview(payload: MiniAppRequest):
        if not settings.web_portal_enabled:
            raise HTTPException(status_code=404, detail="Приложение временно недоступно")
        telegram_id = _authorized_telegram_user_id(payload.init_data)
        _rate_limit(telegram_id)
        async with SessionFactory() as session:
            user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == telegram_id))
            if user is None:
                raise HTTPException(status_code=404, detail="Сначала отправьте /start боту PAUK VPN")
            accounts = (await session.scalars(
                select(VpnAccount)
                .where(VpnAccount.telegram_user_id == user.id)
                .order_by(VpnAccount.id)
                .limit(12)
            )).all()
            plans = (await session.scalars(
                select(Plan).where(Plan.is_active.is_(True)).order_by(Plan.sort_order, Plan.id)
            )).all()
            favorites = set((await session.scalars(
                select(ServerFavorite.node_uuid).where(ServerFavorite.telegram_user_id == user.id)
            )).all())
            favorite_counts = dict((await session.execute(
                select(ServerFavorite.node_uuid, func.count(ServerFavorite.id))
                .group_by(ServerFavorite.node_uuid)
            )).all())
            profile = {
                "name": user.first_name or user.username or "Пользователь",
                "username": user.username,
                "language": user.language_code or "ru",
                "trial_used": user.trial_used,
            }
            plan_data = [{
                "id": plan.id,
                "name": plan.name,
                "description": plan.description,
                "days": plan.duration_days,
                "rub": plan.price_rub,
                "stars": plan.price_stars,
                "devices": plan.device_limit,
                "traffic_gb": plan.traffic_limit_gb,
                "sort_order": plan.sort_order,
            } for plan in plans]

        subscriptions = []
        for account in accounts:
            remote = {}
            devices = []
            try:
                remote = await remnawave.get_user(account.remnawave_user_id) or {}
            except Exception:
                remote = {}
            if remote:
                try:
                    devices = await remnawave.get_hwid_devices(account.remnawave_user_id)
                except Exception:
                    devices = []
            traffic = remote.get("userTraffic") or {}
            subscriptions.append({
                "id": account.id,
                "name": remote.get("username") or account.remnawave_username or "VPN-подписка",
                "status": remote.get("status") or "UNKNOWN",
                "expires_at": remote.get("expireAt"),
                "used_traffic_bytes": traffic.get("usedTrafficBytes", remote.get("usedTrafficBytes")),
                "traffic_limit_bytes": remote.get("trafficLimitBytes"),
                "device_limit": remote.get("hwidDeviceLimit"),
                "devices": [{
                    "model": item.get("deviceModel") or item.get("model") or item.get("platform") or "Устройство",
                    "platform": item.get("platform"),
                    "os_version": item.get("osVersion"),
                } for item in devices[:20]],
            })

        try:
            nodes = await remnawave.get_nodes()
        except Exception:
            nodes = []
        nodes = [node for node in nodes if not bool(node.get("isDisabled"))]
        def node_order(node: dict) -> tuple[int, str]:
            try:
                position = int(node.get("viewPosition") or 9999)
            except (TypeError, ValueError):
                position = 9999
            return position, str(node.get("name") or "")

        nodes.sort(key=node_order)
        node_data = [{
            "uuid": str(node.get("uuid") or ""),
            "name": str(node.get("name") or "VPN-сервер"),
            "country_code": str(node.get("countryCode") or ""),
            "connected": bool(node.get("isConnected")),
            "tags": node.get("tags") if isinstance(node.get("tags"), list) else [],
        } for node in nodes]

        return {
            "profile": profile,
            "subscriptions": subscriptions,
            "plans": plan_data,
            "nodes": node_data,
            "favorites": sorted(favorites),
            "favorite_counts": {str(key): int(value) for key, value in favorite_counts.items()},
            "features": {
                "trial_available": bool(settings.trial_enabled and not user.trial_used and not subscriptions),
                "support_url": settings.support_url,
            },
        }

    @app.post("/api/telegram-miniapp/favorite")
    async def miniapp_favorite(payload: FavoriteRequest):
        if not settings.web_portal_enabled:
            raise HTTPException(status_code=404, detail="Приложение временно недоступно")
        telegram_id = _authorized_telegram_user_id(payload.init_data)
        _rate_limit(telegram_id)
        try:
            nodes = await remnawave.get_nodes()
        except Exception:
            nodes = []
        if not any(
            str(node.get("uuid") or "") == payload.node_uuid and not bool(node.get("isDisabled"))
            for node in nodes
        ):
            raise HTTPException(status_code=404, detail="Локация больше не доступна")

        async with SessionFactory() as session:
            user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == telegram_id))
            if user is None:
                raise HTTPException(status_code=404, detail="Сначала отправьте /start боту PAUK VPN")
            favorite = await session.scalar(select(ServerFavorite).where(
                ServerFavorite.telegram_user_id == user.id,
                ServerFavorite.node_uuid == payload.node_uuid,
            ))
            if payload.favorite and favorite is None:
                session.add(ServerFavorite(telegram_user_id=user.id, node_uuid=payload.node_uuid))
            elif not payload.favorite and favorite is not None:
                await session.delete(favorite)
            try:
                await session.commit()
            except IntegrityError:
                await session.rollback()
        return {"node_uuid": payload.node_uuid, "favorite": payload.favorite}

    @app.post("/api/telegram-miniapp/action")
    async def miniapp_action(payload: ActionRequest):
        if not settings.web_portal_enabled:
            raise HTTPException(status_code=404, detail="Приложение временно недоступно")
        telegram_id = _authorized_telegram_user_id(payload.init_data)
        _rate_limit(telegram_id)
        fields = _validated_init_data(payload.init_data)
        query_id = fields.get("query_id", "")
        if not query_id or len(query_id) > 256:
            raise HTTPException(status_code=409, detail="Откройте приложение из меню бота PAUK VPN")

        callback_by_action = {
            "connect": ("Подключение PAUK VPN", "connect"),
            "servers": ("Выбор сервера", "servers"),
            "tariffs": ("Тарифы PAUK VPN", "buy"),
            "devices": ("Мои устройства", "devices"),
            "profile": ("Профиль PAUK VPN", "profile"),
            "support": ("Поддержка PAUK VPN", "support"),
            "faq": ("Частые вопросы PAUK VPN", "faq"),
            "subscriptions": ("Мои VPN-подписки", "my_subscriptions"),
            "trial": ("Пробный период PAUK VPN", "trial"),
        }
        title, callback_data = callback_by_action[payload.action]
        result = InlineQueryResultArticle(
            id=f"pauk-{payload.action}",
            title=title,
            input_message_content=InputTextMessageContent(
                message_text="Продолжите выбранное действие в чате PAUK VPN."
            ),
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[[
                InlineKeyboardButton(text="Продолжить", callback_data=callback_data, style="success")
            ]]),
        )
        try:
            await bot.answer_web_app_query(web_app_query_id=query_id, result=result)
        except Exception:
            # Do not expose Telegram response details or credentials to the Mini App.
            raise HTTPException(
                status_code=409,
                detail="Не удалось открыть действие. Закройте приложение и попробуйте ещё раз",
            ) from None
        return {"ok": True}
