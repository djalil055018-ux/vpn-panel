from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.models.web_portal import (
    WebCustomer,
    WebCustomerSession,
    WebIdentity,
    WebOrder,
    WebSupportTicket,
    WebTelegramChallenge,
    WebVpnAccount,
)
from app.services.web_portal import hash_access_token
from app.services.web_access import web_access_suspended, telegram_access_suspended

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
PASSWORD_MIN_LENGTH = 8


def normalize_email(value: str) -> str:
    email = str(value or "").strip().casefold()
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        raise ValueError("Укажите корректный адрес электронной почты")
    return email


def validate_password(value: str) -> str:
    password = str(value or "")
    if len(password) < PASSWORD_MIN_LENGTH:
        raise ValueError("Пароль должен содержать не менее 8 символов")
    if len(password) > 256:
        raise ValueError("Пароль слишком длинный")
    return password


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def hash_password(password: str) -> str:
    password = validate_password(password)
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$%s$%s" % (
        base64.urlsafe_b64encode(salt).decode().rstrip("="),
        base64.urlsafe_b64encode(digest).decode().rstrip("="),
    )


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def verify_password(password: str, encoded: str | None) -> bool:
    try:
        scheme, n, r, p, salt_text, digest_text = str(encoded or "").split("$")
        if scheme != "scrypt":
            return False
        expected = _b64decode(digest_text)
        actual = hashlib.scrypt(
            str(password).encode(), salt=_b64decode(salt_text), n=int(n), r=int(r), p=int(p), dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except (TypeError, ValueError):
        return False


async def identity_for_customer(session: AsyncSession, customer_id: int) -> WebIdentity | None:
    return await session.scalar(select(WebIdentity).where(WebIdentity.web_customer_id == customer_id))


async def issue_web_session(
    session: AsyncSession, customer: WebCustomer, *, lifetime_days: int = 90, commit: bool = True
) -> str:
    token = secrets.token_urlsafe(48)
    session.add(
        WebCustomerSession(
            web_customer_id=customer.id,
            token_hash=hash_access_token(token),
            expires_at=datetime.now(UTC) + timedelta(days=max(1, lifetime_days)),
            last_seen_at=datetime.now(UTC),
        )
    )
    if commit:
        await session.commit()
    return token


async def revoke_web_session(session: AsyncSession, token: str) -> None:
    row = await session.scalar(
        select(WebCustomerSession).where(WebCustomerSession.token_hash == hash_access_token(token))
    )
    if row is not None and row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        await session.commit()


async def register_email_identity(
    session: AsyncSession,
    customer: WebCustomer,
    *,
    email: str,
    password: str,
    display_name: str | None = None,
) -> WebIdentity:
    normalized = normalize_email(email)
    if await session.scalar(select(WebIdentity.id).where(WebIdentity.email_normalized == normalized)):
        raise ValueError("Профиль с этой почтой уже существует")
    existing = await identity_for_customer(session, customer.id)
    if existing is not None and existing.email_normalized:
        raise ValueError("Для этого профиля почта уже настроена")
    identity = existing or WebIdentity(web_customer_id=customer.id)
    identity.email = str(email).strip()
    identity.email_normalized = normalized
    identity.password_hash = hash_password(password)
    customer.email = identity.email
    if display_name is not None:
        customer.display_name = str(display_name).strip()[:96] or None
    session.add(identity)
    await session.commit()
    await session.refresh(identity)
    return identity


async def authenticate_email(session: AsyncSession, *, email: str, password: str) -> tuple[WebCustomer, WebIdentity] | None:
    try:
        normalized = normalize_email(email)
    except ValueError:
        return None
    identity = await session.scalar(select(WebIdentity).where(WebIdentity.email_normalized == normalized))
    if identity is None or not verify_password(password, identity.password_hash):
        return None
    customer = await session.get(WebCustomer, identity.web_customer_id)
    if customer is None or await web_access_suspended(session, customer):
        return None
    identity.last_login_at = datetime.now(UTC)
    await session.commit()
    return customer, identity


async def merge_web_customers(session: AsyncSession, *, source: WebCustomer, target: WebCustomer) -> WebCustomer:
    """Merge compatible email/Telegram identities without losing either browser session."""
    if await web_access_suspended(session, source) or await web_access_suspended(session, target):
        raise ValueError("Доступ к аккаунту ограничен. Обратитесь в поддержку")
    if source.id == target.id:
        return target

    source_identity = await identity_for_customer(session, source.id)
    target_identity = await identity_for_customer(session, target.id)
    source_email = source_identity.email_normalized if source_identity else None
    target_email = target_identity.email_normalized if target_identity else None
    source_telegram = source_identity.telegram_user_id if source_identity else None
    target_telegram = target_identity.telegram_user_id if target_identity else None
    if source_email and target_email and source_email != target_email:
        raise ValueError("Профили используют разные адреса почты. Сначала отвяжите Telegram от старого профиля")
    if source_telegram and target_telegram and source_telegram != target_telegram:
        raise ValueError("Профили уже связаны с разными аккаунтами Telegram")

    # Preserve a v2.0.x legacy bearer token as an expiring session on the
    # surviving profile. This is what keeps an already opened admin page valid.
    legacy_session = await session.scalar(
        select(WebCustomerSession).where(WebCustomerSession.token_hash == source.access_token_hash)
    )
    if legacy_session is None:
        session.add(
            WebCustomerSession(
                web_customer_id=target.id,
                token_hash=source.access_token_hash,
                expires_at=datetime.now(UTC) + timedelta(days=90),
                last_seen_at=datetime.now(UTC),
            )
        )

    await session.execute(
        update(WebOrder).where(WebOrder.web_customer_id == source.id).values(web_customer_id=target.id)
    )
    await session.execute(
        update(WebSupportTicket).where(WebSupportTicket.web_customer_id == source.id).values(web_customer_id=target.id)
    )
    await session.execute(
        update(WebCustomerSession).where(WebCustomerSession.web_customer_id == source.id).values(web_customer_id=target.id)
    )
    await session.execute(
        update(WebVpnAccount).where(WebVpnAccount.web_customer_id == source.id).values(web_customer_id=target.id)
    )
    await session.execute(
        update(WebTelegramChallenge)
        .where(WebTelegramChallenge.requesting_web_customer_id == source.id)
        .values(requesting_web_customer_id=target.id)
    )
    await session.execute(
        update(WebTelegramChallenge)
        .where(WebTelegramChallenge.resolved_web_customer_id == source.id)
        .values(resolved_web_customer_id=target.id)
    )

    if source_identity is not None and target_identity is None:
        source_identity.web_customer_id = target.id
        target_identity = source_identity
    elif source_identity is not None and target_identity is not None:
        copied = {
            "email": source_identity.email,
            "email_normalized": source_identity.email_normalized,
            "password_hash": source_identity.password_hash,
            "email_verified_at": source_identity.email_verified_at,
            "last_login_at": source_identity.last_login_at,
            "telegram_user_id": source_identity.telegram_user_id,
        }
        # Release unique e-mail/Telegram values before assigning them to the
        # surviving row; PostgreSQL then never observes two owners at once.
        source_identity.email = None
        source_identity.email_normalized = None
        source_identity.password_hash = None
        source_identity.telegram_user_id = None
        await session.flush()
        for key, value in copied.items():
            if getattr(target_identity, key) is None and value is not None:
                setattr(target_identity, key, value)
        await session.delete(source_identity)

    target.trial_used = bool(target.trial_used or source.trial_used)
    target.display_name = target.display_name or source.display_name
    if target_identity is not None:
        target.email = target_identity.email
        target.telegram_user_id = target_identity.telegram_user_id
    source.email = None
    source.telegram_user_id = None
    source.access_token_hash = hash_access_token(secrets.token_urlsafe(48))
    source.is_blocked = True
    await session.commit()
    return target


async def sync_web_telegram_accounts(
    session: AsyncSession, *, customer: WebCustomer, telegram_user: TelegramUser
) -> None:
    bot_accounts = (
        await session.execute(select(VpnAccount).where(VpnAccount.telegram_user_id == telegram_user.id))
    ).scalars().all()
    web_accounts = (
        await session.execute(select(WebVpnAccount).where(WebVpnAccount.web_customer_id == customer.id))
    ).scalars().all()
    bot_by_remote = {row.remnawave_user_id: row for row in bot_accounts}
    web_by_remote = {row.remnawave_user_id: row for row in web_accounts}
    for row in web_accounts:
        global_bot_account = await session.scalar(
            select(VpnAccount).where(VpnAccount.remnawave_user_id == row.remnawave_user_id)
        )
        if row.remnawave_user_id not in bot_by_remote and global_bot_account is None:
            session.add(
                VpnAccount(
                    telegram_user_id=telegram_user.id,
                    remnawave_user_id=row.remnawave_user_id,
                    remnawave_uuid=row.remnawave_uuid,
                    remnawave_short_uuid=row.remnawave_short_uuid,
                    remnawave_username=row.remnawave_username,
                    source=row.source,
                )
            )
    for row in bot_accounts:
        global_web_account = await session.scalar(
            select(WebVpnAccount).where(WebVpnAccount.remnawave_user_id == row.remnawave_user_id)
        )
        if row.remnawave_user_id not in web_by_remote and global_web_account is None:
            session.add(
                WebVpnAccount(
                    web_customer_id=customer.id,
                    remnawave_user_id=row.remnawave_user_id,
                    remnawave_uuid=row.remnawave_uuid,
                    remnawave_short_uuid=row.remnawave_short_uuid,
                    remnawave_username=row.remnawave_username,
                    source=row.source,
                )
            )
    customer.trial_used = bool(customer.trial_used or telegram_user.trial_used)
    telegram_user.trial_used = bool(customer.trial_used or telegram_user.trial_used)
    await session.commit()


async def create_telegram_challenge(
    session: AsyncSession, *, customer: WebCustomer, kind: str = "LINK", lifetime_minutes: int = 10
) -> tuple[WebTelegramChallenge, str]:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(12))
    challenge = WebTelegramChallenge(
        public_id=secrets.token_urlsafe(18),
        code_hash=hash_access_token(code),
        kind=kind.upper(),
        requesting_web_customer_id=customer.id,
        expires_at=datetime.now(UTC) + timedelta(minutes=lifetime_minutes),
    )
    session.add(challenge)
    await session.commit()
    await session.refresh(challenge)
    return challenge, code


async def consume_telegram_challenge(
    session: AsyncSession, *, code: str, telegram_user: TelegramUser
) -> WebCustomer:
    if await telegram_access_suspended(session, telegram_user.id):
        raise ValueError("Доступ к аккаунту ограничен. Обратитесь в поддержку")
    now = datetime.now(UTC)
    challenge = await session.scalar(
        select(WebTelegramChallenge).where(WebTelegramChallenge.code_hash == hash_access_token(code.strip().upper()))
    )
    if challenge is None or challenge.consumed_at is not None or _aware(challenge.expires_at) < now:
        raise ValueError("Код привязки недействителен или устарел")
    existing_identity = await session.scalar(
        select(WebIdentity).where(WebIdentity.telegram_user_id == telegram_user.id)
    )
    requested = await session.get(WebCustomer, challenge.requesting_web_customer_id)
    if requested is None:
        raise ValueError("Веб-профиль не найден")
    if await web_access_suspended(session, requested):
        raise ValueError("Доступ к аккаунту ограничен. Обратитесь в поддержку")
    if existing_identity is not None and existing_identity.web_customer_id != requested.id:
        resolved = await session.get(WebCustomer, existing_identity.web_customer_id)
        if resolved is None:
            raise ValueError("Связанный профиль не найден")
        resolved = await merge_web_customers(session, source=requested, target=resolved)
    else:
        resolved = requested
        identity = await identity_for_customer(session, resolved.id)
        if identity is None:
            identity = WebIdentity(web_customer_id=resolved.id)
            session.add(identity)
        identity.telegram_user_id = telegram_user.id
    resolved.telegram_user_id = telegram_user.id
    challenge.telegram_user_id = telegram_user.id
    challenge.resolved_web_customer_id = resolved.id
    challenge.consumed_at = now
    await session.commit()
    await sync_web_telegram_accounts(session, customer=resolved, telegram_user=telegram_user)
    return resolved


async def challenge_result(session: AsyncSession, public_id: str) -> WebTelegramChallenge | None:
    return await session.scalar(select(WebTelegramChallenge).where(WebTelegramChallenge.public_id == public_id))
