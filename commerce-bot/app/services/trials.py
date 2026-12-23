from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.commerce import Plan
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.remnawave import RemnawaveClient, RemnawaveError


def normalize_squad_uuids(values: Iterable[Any] | None) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values or []:
        item = str(value or "").strip()
        if not item or item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result


def squads_from_remnawave_user(user: dict[str, Any]) -> list[str]:
    raw = user.get("activeInternalSquads") or user.get("internalSquads") or []
    result: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                result.append(item)
            elif isinstance(item, dict):
                value = item.get("uuid") or item.get("id")
                if value:
                    result.append(str(value))
    return normalize_squad_uuids(result)


async def resolve_trial_squad_uuids(
    session: AsyncSession,
    configured_squads: Iterable[Any] | None,
) -> list[str]:
    configured = normalize_squad_uuids(configured_squads)
    if configured:
        return configured

    plans = (
        await session.execute(
            select(Plan).order_by(Plan.is_active.desc(), Plan.sort_order, Plan.id)
        )
    ).scalars().all()
    for plan in plans:
        squads = normalize_squad_uuids(plan.squad_uuids)
        if squads:
            return squads

    raise RemnawaveError(
        "Для пробного периода не настроен Internal Squad. Укажите TRIAL_SQUAD_UUIDS "
        "или добавьте Internal Squad хотя бы в один тариф. Trial не был использован."
    )


def _parse_expire_at(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def is_trial_user(user: dict[str, Any], telegram_id: int) -> bool:
    expected_username = f"tg_{telegram_id}_trial"
    username = str(user.get("username") or "")
    description = str(user.get("description") or "").lower()
    return username == expected_username or "telegram bot trial" in description


async def find_existing_trial_user(
    session: AsyncSession,
    local_user: TelegramUser,
    remnawave: RemnawaveClient,
    remote_users: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    link = await session.scalar(
        select(VpnAccount)
        .where(
            VpnAccount.telegram_user_id == local_user.id,
            VpnAccount.source == "trial",
        )
        .order_by(VpnAccount.id.desc())
    )
    if link is not None:
        linked = await remnawave.get_user(link.remnawave_user_id)
        if linked:
            return linked

    users = remote_users
    if users is None:
        users = await remnawave.get_users_by_telegram_id(local_user.telegram_id)
    for user in users:
        if is_trial_user(user, local_user.telegram_id):
            return user
    return None


async def ensure_trial_user_ready(
    remnawave: RemnawaveClient,
    user: dict[str, Any],
    *,
    squad_uuids: list[str],
    traffic_gb: int,
    device_limit: int,
) -> dict[str, Any]:
    user_id = user.get("id")
    if user_id is None:
        raise RemnawaveError("Remnawave не вернул ID пробной подписки.")
    user_id = int(user_id)
    expire_at = _parse_expire_at(user.get("expireAt"))
    if expire_at is not None and expire_at <= datetime.now(UTC):
        raise RemnawaveError("Пробный период уже завершён и не может быть выдан повторно.")

    current = dict(user)
    fresh = await remnawave.get_user(user_id)
    if fresh:
        current.update(fresh)

    if not squads_from_remnawave_user(current):
        patched = await remnawave.update_user(
            user_id,
            traffic_limit_bytes=max(0, int(traffic_gb)) * 1024**3,
            device_limit=max(0, int(device_limit)),
            squad_uuids=normalize_squad_uuids(squad_uuids),
        )
        if patched:
            current.update(patched)
        fresh = await remnawave.get_user(user_id)
        if fresh:
            current.update(fresh)

    if not squads_from_remnawave_user(current):
        raise RemnawaveError(
            "Remnawave создал trial без Internal Squad. Проверьте UUID squad и повторите попытку."
        )

    expire_at = _parse_expire_at(current.get("expireAt"))
    if expire_at is not None and expire_at <= datetime.now(UTC):
        raise RemnawaveError("Пробный период уже завершён и не может быть выдан повторно.")
    status = str(current.get("status") or "").upper()
    if status in {"DISABLED", "EXPIRED"}:
        enabled = await remnawave.enable_user(user_id)
        if enabled:
            current.update(enabled)
        fresh = await remnawave.get_user(user_id)
        if fresh:
            current.update(fresh)

    subscription_url = str(current.get("subscriptionUrl") or "")
    if not subscription_url.startswith(("https://", "http://")):
        raise RemnawaveError(
            "Remnawave не вернул рабочую ссылку подписки. Trial сохранён для безопасного повтора."
        )
    return current
