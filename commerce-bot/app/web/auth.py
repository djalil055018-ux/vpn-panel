from __future__ import annotations

import secrets
from datetime import UTC, datetime

from aiogram import Bot
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.user import TelegramUser
from app.models.web_portal import WebCustomer, WebIdentity
from app.services.web_auth import (
    authenticate_email,
    challenge_result,
    create_telegram_challenge,
    identity_for_customer,
    issue_web_session,
    merge_web_customers,
    register_email_identity,
    revoke_web_session,
    validate_password,
)
from app.services.web_portal import get_web_customer_by_token, hash_access_token

settings = get_settings()


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=256)
    display_name: str | None = Field(default=None, max_length=96)


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class ProfileRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=96)
    new_password: str | None = Field(default=None, min_length=8, max_length=256)


def bearer_token(authorization: str | None) -> str:
    scheme, _, token = str(authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(status_code=401, detail="Требуется веб-сессия")
    return token.strip()


async def authorized_customer(session: AsyncSession, authorization: str | None) -> WebCustomer:
    customer = await get_web_customer_by_token(session, bearer_token(authorization))
    if customer is None:
        raise HTTPException(status_code=401, detail="Веб-сессия недействительна")
    return customer


async def authorized_admin(
    session: AsyncSession, authorization: str | None
) -> tuple[WebCustomer, WebIdentity, TelegramUser]:
    customer = await authorized_customer(session, authorization)
    identity = await identity_for_customer(session, customer.id)
    if identity is None or identity.telegram_user_id is None:
        raise HTTPException(status_code=403, detail="Сначала привяжите Telegram к профилю")
    telegram_user = await session.get(TelegramUser, identity.telegram_user_id)
    if telegram_user is None or telegram_user.telegram_id not in settings.admin_ids:
        raise HTTPException(status_code=403, detail="Нет прав администратора")
    return customer, identity, telegram_user


def _identity_json(customer: WebCustomer, identity: WebIdentity | None, telegram_user: TelegramUser | None) -> dict:
    return {
        "authenticated": bool(identity and identity.email_normalized),
        "customer_id": customer.public_id,
        "display_name": customer.display_name,
        "email": identity.email if identity else None,
        "email_verified": bool(identity and identity.email_verified_at),
        "telegram": (
            {
                "id": telegram_user.telegram_id,
                "username": telegram_user.username,
                "first_name": telegram_user.first_name,
            }
            if telegram_user
            else None
        ),
        "is_admin": bool(telegram_user and telegram_user.telegram_id in settings.admin_ids),
    }


async def _profile_json(session: AsyncSession, customer: WebCustomer) -> dict:
    identity = await identity_for_customer(session, customer.id)
    telegram_user = await session.get(TelegramUser, identity.telegram_user_id) if identity and identity.telegram_user_id else None
    return _identity_json(customer, identity, telegram_user)


def register_auth_routes(app: FastAPI, bot: Bot) -> None:
    @app.get("/api/web/auth/status")
    async def auth_status(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            customer = await authorized_customer(session, authorization)
            return await _profile_json(session, customer)

    @app.post("/api/web/auth/register")
    async def auth_register(payload: RegisterRequest, request: Request, authorization: str | None = Header(default=None)):
        from app.web.yoomoney import _check_rate_limit, _remote_key
        _check_rate_limit(_remote_key(request, "email-register"), limit=10, seconds=3600)
        async with SessionFactory() as session:
            customer = await authorized_customer(session, authorization)
            try:
                await register_email_identity(
                    session,
                    customer,
                    email=payload.email,
                    password=payload.password,
                    display_name=payload.display_name,
                )
            except (ValueError, IntegrityError):
                await session.rollback()
                raise HTTPException(status_code=409, detail="Проверьте email или войдите в существующий аккаунт") from None
            token = await issue_web_session(session, customer)
            # Registration upgrades the one-device anonymous token to an expiring
            # account session, so the legacy token cannot remain a permanent key.
            customer.access_token_hash = hash_access_token(secrets.token_urlsafe(48))
            await session.commit()
            return {"access_token": token, "profile": await _profile_json(session, customer)}

    @app.post("/api/web/auth/login")
    async def auth_login(payload: LoginRequest, request: Request, authorization: str | None = Header(default=None)):
        from app.web.yoomoney import _check_rate_limit, _remote_key
        import hashlib
        _check_rate_limit(_remote_key(request, "email-login"), limit=20, seconds=600)
        _check_rate_limit("email-login:" + hashlib.sha256(payload.email.strip().casefold().encode()).hexdigest(), limit=30, seconds=600)
        async with SessionFactory() as session:
            result = await authenticate_email(session, email=payload.email, password=payload.password)
            if result is None:
                raise HTTPException(status_code=401, detail="Неверная почта или пароль")
            customer, _ = result
            if authorization:
                current = await get_web_customer_by_token(session, bearer_token(authorization))
                if current and current.id != customer.id:
                    try:
                        await merge_web_customers(session, source=current, target=customer)
                    except ValueError:
                        pass
            token = await issue_web_session(session, customer)
            return {"access_token": token, "profile": await _profile_json(session, customer)}

    @app.post("/api/web/auth/logout")
    async def auth_logout(authorization: str | None = Header(default=None)):
        token = bearer_token(authorization)
        async with SessionFactory() as session:
            await revoke_web_session(session, token)
        return {"ok": True}

    @app.patch("/api/web/auth/profile")
    async def auth_profile(payload: ProfileRequest, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            customer = await authorized_customer(session, authorization)
            identity = await identity_for_customer(session, customer.id)
            if identity is None or not identity.email_normalized:
                raise HTTPException(status_code=409, detail="Сначала создайте профиль через почту")
            if payload.display_name is not None:
                customer.display_name = payload.display_name.strip()[:96] or None
            if payload.new_password is not None:
                from app.services.web_auth import hash_password

                validate_password(payload.new_password)
                identity.password_hash = hash_password(payload.new_password)
            await session.commit()
            return await _profile_json(session, customer)

    @app.post("/api/web/auth/telegram/challenge")
    async def telegram_challenge(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            customer = await authorized_customer(session, authorization)
            identity = await identity_for_customer(session, customer.id)
            if identity and identity.telegram_user_id:
                raise HTTPException(status_code=409, detail="Telegram уже привязан")
            challenge, code = await create_telegram_challenge(session, customer=customer)
        try:
            bot_user = await bot.get_me()
            bot_username = bot_user.username
        except Exception:
            bot_username = None
        return {
            "id": challenge.public_id,
            "expires_at": challenge.expires_at,
            "deep_link": f"https://t.me/{bot_username}?start=web_{code}" if bot_username else None,
            "code": code,
            "instruction": "Откройте бота и отправьте /start web_" + code,
        }

    @app.get("/api/web/auth/telegram/challenge/{public_id}")
    async def telegram_challenge_poll(public_id: str, authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            customer = await authorized_customer(session, authorization)
            challenge = await challenge_result(session, public_id)
            if challenge is None or challenge.requesting_web_customer_id != customer.id:
                raise HTTPException(status_code=404, detail="Привязка не найдена")
            if challenge.consumed_at is None:
                expires_at = challenge.expires_at
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=UTC)
                return {"status": "EXPIRED" if expires_at < datetime.now(UTC) else "PENDING"}
            resolved = await session.get(WebCustomer, challenge.resolved_web_customer_id)
            if resolved is None:
                raise HTTPException(status_code=409, detail="Не удалось завершить привязку")
            token = None
            if challenge.delivered_at is None:
                token = await issue_web_session(session, resolved)
                challenge.delivered_at = datetime.now(UTC)
                await session.commit()
            return {"status": "LINKED", "access_token": token, "profile": await _profile_json(session, resolved)}

    @app.post("/api/web/auth/telegram/unlink")
    async def telegram_unlink(authorization: str | None = Header(default=None)):
        async with SessionFactory() as session:
            customer = await authorized_customer(session, authorization)
            identity = await identity_for_customer(session, customer.id)
            if identity is not None:
                identity.telegram_user_id = None
            customer.telegram_user_id = None
            await session.commit()
            return await _profile_json(session, customer)
