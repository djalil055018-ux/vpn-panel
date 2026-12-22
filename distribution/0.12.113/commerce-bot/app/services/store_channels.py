"""Publishing and owner review for partner shops. Never serialize credentials to the web."""
from __future__ import annotations

import asyncio
import base64
import os
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import undefer

from app.core.config import get_settings
from app.models.affiliate import ResellerProfile
from app.models.reseller_cabinet import ResellerManagementAudit, SELLER_ACTIVE_STATUSES
from app.models.store_channels import StoreChannel
from app.models.user import TelegramUser
from app.services.public_urls import seller_origin
from app.services.seller_auth import SLUG
from app.services.web_access import telegram_access_suspended


USERNAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,28}bot", re.IGNORECASE | re.ASCII)


@dataclass(frozen=True)
class StoreBot:
    profile_id: int
    bot_id: int
    username: str
    slug: str
    brand: str
    url: str
    owner_telegram_id: int
    token: str = field(repr=False)
    site_enabled: bool = False
    approved_at: datetime | None = None


def _key():
    from Cryptodome.Hash import SHA256
    from Cryptodome.Protocol.KDF import HKDF
    # Fresh installations may supply a separate key. Existing installations have
    # a stable high-entropy proxy secret generated during commerce installation.
    raw = os.getenv("PAUK_STORE_BOT_KEY", "") or get_settings().web_proxy_secret
    if not raw or len(raw) < 32:
        raise ValueError("Store bot storage is unavailable")
    return HKDF(raw.encode("utf8"), 32, b"", SHA256, context=b"PAUK:store-bot:v1")


def _cipher(profile_id, bot_id, nonce):
    from Cryptodome.Cipher import AES
    cipher = AES.new(_key(), AES.MODE_GCM, nonce=nonce)
    cipher.update(f"shop:{profile_id}:bot:{bot_id}".encode("ascii"))
    return cipher


def _seal(profile_id, bot_id, token):
    nonce = secrets.token_bytes(12)
    text, tag = _cipher(profile_id, bot_id, nonce).encrypt_and_digest(token.encode("ascii"))
    return base64.urlsafe_b64encode(nonce + tag + text).decode("ascii")


def _open(row):
    raw = base64.b64decode(row.bot_ciphertext.encode("ascii"), altchars=b"-_", validate=True)
    return _cipher(row.profile_id, row.bot_id, raw[:12]).decrypt_and_verify(raw[28:], raw[12:28]).decode("ascii")


def shop_url(slug):
    if not SLUG.fullmatch(slug):
        raise ValueError("Invalid shop")
    return seller_origin(get_settings()) + "/shop/" + slug


def _text(value, minimum, limit):
    value = unicodedata.normalize("NFC", value.strip())
    if not minimum <= len(value) <= limit or any(
        c in "<>" or unicodedata.category(c) in {"Cc","Cs","Cf","Zl","Zp"} for c in value
    ):
        raise HTTPException(422, "Проверьте название и описание")
    return value


def _branding(profile, row):
    return dict(slug=profile.slug, name=row.brand_name if row else profile.store_name,
                description=row.description if row else "", accent=row.accent if row else "#36DEC1",
                bot_username=row.bot_username if row and row.bot_status == "ACTIVE" else None)


async def public_store(session, slug):
    missing = HTTPException(404, "Магазин недоступен")
    if not isinstance(slug, str) or not SLUG.fullmatch(slug):
        raise missing
    result = (await session.execute(
        select(ResellerProfile, StoreChannel).join(StoreChannel,StoreChannel.profile_id == ResellerProfile.id)
        .where(ResellerProfile.slug == slug, ResellerProfile.status.in_(SELLER_ACTIVE_STATUSES),
               StoreChannel.site_enabled.is_(True))
    )).first()
    if not result or await telegram_access_suspended(session, result[0].owner_user_id):
        raise missing
    return result[0], _branding(*result)


def _bot_query():
    return (select(ResellerProfile, StoreChannel, TelegramUser.telegram_id)
            .select_from(ResellerProfile)
            .join(StoreChannel, StoreChannel.profile_id == ResellerProfile.id)
            .join(TelegramUser, TelegramUser.id == ResellerProfile.owner_user_id)
            .options(undefer(StoreChannel.bot_ciphertext))
            .where(ResellerProfile.status.in_(SELLER_ACTIVE_STATUSES),
                   StoreChannel.bot_status == "ACTIVE", StoreChannel.bot_id.is_not(None),
                   StoreChannel.bot_ciphertext.is_not(None), TelegramUser.telegram_id > 0))


async def _running(session, query):
    out = []
    for profile, row, owner in (await session.execute(query.execution_options(populate_existing=True))).all():
        if not USERNAME.fullmatch(row.bot_username or "") or await telegram_access_suspended(session,profile.owner_user_id):
            continue
        try:
            token = _open(row)
            link = shop_url(profile.slug)
        except (ValueError, TypeError):
            continue
        out.append(StoreBot(profile.id, row.bot_id, row.bot_username, profile.slug, row.brand_name,
                            link, owner, token, site_enabled=row.site_enabled, approved_at=row.bot_reviewed_at))
    return out


async def active_store_bots(session):
    return await _running(session, _bot_query())


async def active_store_bot(session, profile_id):
    bots = await _running(session, _bot_query().where(ResellerProfile.id == profile_id))
    return bots[0] if bots else None


def _forget(row, status):
    row.bot_ciphertext = None
    row.bot_id = None
    row.bot_status = status


async def disable_channels(session, profile_id):
    row = await session.scalar(select(StoreChannel).where(StoreChannel.profile_id==profile_id).with_for_update())
    if row:
        row.site_enabled = False
        _forget(row,"DISCONNECTED")
        row.version += 1


def snapshot(profile, row):
    active = profile.status in SELLER_ACTIVE_STATUSES
    return dict(**_branding(profile,row), version=row.version if row else 0,
                site_enabled=bool(active and row and row.site_enabled),
                site_url=shop_url(profile.slug), can_edit=active,
                status=row.bot_status if row else "NONE",
                username=row.bot_username if row else None,
                reviewed_at=row.bot_reviewed_at if row else None)


async def channels(session, profile):
    row = await session.get(StoreChannel, profile.id)
    return snapshot(profile, row)


async def _verify(raw):
    from app.services.store_bots import verify_store_bot
    if not re.fullmatch(r"[1-9][0-9]{4,15}:[A-Za-z0-9_-]{30,100}",raw):
        raise HTTPException(422, "Проверьте токен в BotFather")
    try:
        bot_id, username = await asyncio.wait_for(verify_store_bot(raw), timeout=9)
        if int(raw.split(":",1)[0]) != bot_id or not USERNAME.fullmatch(username):
            raise ValueError
        return bot_id, username
    except ValueError:
        raise HTTPException(422, "Бот недоступен или уже используется") from None
    except Exception:
        raise HTTPException(503, "Не удалось связаться с Telegram") from None


async def change_channels(session, profile_id, body, *, owner_id=None, seller_user_id=None):
    """Lock the parent for first write and recheck ownership and application version."""
    op = body.action
    owner = owner_id is not None
    if op not in ({"publish", "submit", "approve", "reject", "disconnect"} if owner else {"publish", "request"}):
        raise HTTPException(403,"Нужны права владельца")
    raw = body.token.get_secret_value().strip() if getattr(body,"token",None) is not None else ""
    if op != "submit" and raw:
        raise HTTPException(422,"Неожиданные данные")
    profile = await session.scalar(select(ResellerProfile).where(ResellerProfile.id==profile_id)
        .execution_options(populate_existing=True).with_for_update())
    if not profile or profile.status not in SELLER_ACTIVE_STATUSES or (not owner and profile.owner_user_id != seller_user_id):
        raise HTTPException(403,"Магазин недоступен")
    if await telegram_access_suspended(session,profile.owner_user_id):
        raise HTTPException(403,"Магазин недоступен")
    row = await session.scalar(select(StoreChannel).where(StoreChannel.profile_id==profile_id)
        .options(undefer(StoreChannel.bot_ciphertext)).execution_options(populate_existing=True).with_for_update())
    if body.version != (row.version if row else 0):
        raise HTTPException(409,"Настройки уже изменились")
    if not row:
        row = StoreChannel(profile_id=profile_id,brand_name=profile.store_name,description="",
                           accent="#36DEC1",site_enabled=False,bot_status="NONE",version=0)
        session.add(row)
    def audit():
        return dict(operation=op, brand=row.brand_name, site=row.site_enabled, bot=row.bot_status,
                    username=row.bot_username,version=row.version)
    prior = audit()
    conflict = HTTPException(409,"Проверьте текущее состояние заявки")
    if op == "publish":
        if body.site_enabled is None or not body.name or not re.fullmatch(r"#[a-fA-F0-9]{6}",body.accent or ""):
            raise HTTPException(422,"Проверить поля")
        row.brand_name = _text(body.name,2,64)
        row.description = _text(body.description or "",0,240)
        row.accent = body.accent.upper()
        row.site_enabled = body.site_enabled
    elif op == "request":
        if row.bot_status not in {"NONE","REJECTED","DISCONNECTED"}:
            raise conflict
        username = (body.username or "").strip().removeprefix("@")
        if not USERNAME.fullmatch(username):
            raise HTTPException(422,"Проверьте имя бота")
        row.bot_username = username
        row.bot_status = "REQUESTED"
    elif op == "submit":
        if row.bot_status not in {"NONE","REJECTED","REQUESTED","DISCONNECTED"}:
            raise conflict
        bot_id, username = await _verify(raw)
        if row.bot_status == "REQUESTED" and username.lower() != row.bot_username.lower():
            raise HTTPException(409,"Имя бота отличается от заявки")
        try:
            sealed = _seal(profile.id,bot_id,raw)
        except ValueError:
            raise HTTPException(503,"Хранилище ботов не настроено") from None
        row.bot_ciphertext=sealed
        row.bot_username=username
        row.bot_id=bot_id
        row.bot_status="PENDING"
    elif op == "approve":
        if row.bot_status != "PENDING" or not row.bot_ciphertext:
            raise conflict
        try:
            checked = await _verify(_open(row))
        except ValueError:
            raise conflict from None
        if checked != (row.bot_id,row.bot_username):
            raise conflict
        row.bot_status="ACTIVE"
    elif op == "reject":
        if row.bot_status not in {"PENDING","REQUESTED"}:
            raise conflict
        _forget(row,"REJECTED")
    elif op == "disconnect":
        if row.bot_status!="ACTIVE":
            raise conflict
        _forget(row,"DISCONNECTED")
    row.version += 1
    if op != "publish":
        row.bot_reviewed_at = datetime.now(UTC) if op in {"approve","reject","disconnect"} else None
        row.bot_reviewed_by = str(owner_id) if row.bot_reviewed_at else None
    if owner:
        session.add(ResellerManagementAudit(profile_id=profile.id,owner_account_id=str(owner_id),
                                             before_data=prior,after_data=audit()))
    result=snapshot(profile,row)
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(409, "Бот уже подключён к магазину") from None
    return result
