from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.affiliate import ResellerProfile
from app.services.seller_lifecycle import locked_profile
from app.models.commerce import Plan
from app.models.store import StoreActionAudit, StoreIssuance, StorePolicy
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.remnawave import RemnawaveClient, RemnawaveError
from app.services.store_directory import customer_ids, store_accounts


class StoreAccessError(ValueError):
    pass


class StoreIssuanceBusy(RuntimeError):
    pass


def parse_remnawave_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if result.tzinfo is None:
            result = result.replace(tzinfo=UTC)
        return result.astimezone(UTC)
    except Exception:
        return None


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


async def store_profile_for_owner(
    session: AsyncSession,
    owner_user_id: int,
    *,
    active_only: bool = True,
) -> ResellerProfile | None:
    query = select(ResellerProfile).where(ResellerProfile.owner_user_id == owner_user_id)
    if active_only:
        query = query.where(ResellerProfile.status.in_(("ACTIVE", "APPROVED")))
    return await session.scalar(query.limit(1))


async def ensure_store_policy(session: AsyncSession, reseller_profile_id: int) -> StorePolicy:
    row = await session.scalar(
        select(StorePolicy).where(StorePolicy.reseller_profile_id == reseller_profile_id)
    )
    if row is None:
        row = StorePolicy(
            reseller_profile_id=reseller_profile_id,
            allowed_duration_days=[30, 90],
            max_devices=3,
            monthly_issue_limit=50,
            can_issue=True,
            can_extend=True,
            can_change_devices=True,
            manual_issuance_commission_enabled=False,
        )
        session.add(row)
        await session.commit()
        await session.refresh(row)
    return row


async def store_owns_customer(
    session: AsyncSession,
    *,
    profile: ResellerProfile,
    customer_user_id: int,
) -> bool:
    return bool(await session.scalar(select(
        select(1).where(TelegramUser.id.in_(customer_ids(profile)), TelegramUser.id == customer_user_id).exists()
    )))


async def monthly_store_issuance_count(
    session: AsyncSession,
    reseller_profile_id: int,
    *,
    exclude_id: int | None = None,
) -> int:
    now = datetime.now(UTC)
    month_start = datetime(now.year, now.month, 1, tzinfo=UTC)
    query = select(func.count()).select_from(StoreIssuance).where(
        StoreIssuance.reseller_profile_id == reseller_profile_id,
        StoreIssuance.status.in_({"APPLYING", "APPLIED"}),
        StoreIssuance.created_at >= month_start,
    )
    if exclude_id is not None:
        query = query.where(StoreIssuance.id != exclude_id)
    return int(await session.scalar(query) or 0)


async def prepare_store_issuance(
    session: AsyncSession,
    *,
    profile: ResellerProfile,
    issuer: TelegramUser,
    customer: TelegramUser,
    days: int,
    device_limit: int,
) -> StoreIssuance:
    profile = await locked_profile(session, profile.id)
    if profile is None or profile.status != "ACTIVE" or profile.owner_user_id != issuer.id:
        raise StoreAccessError("Кабинет магазина неактивен.")
    if not await store_owns_customer(session, profile=profile, customer_user_id=customer.id):
        raise StoreAccessError("Этот клиент не принадлежит вашему магазину.")
    policy = await ensure_store_policy(session, profile.id)
    allowed_days = {int(value) for value in (policy.allowed_duration_days or [])}
    if not policy.can_issue or int(days) not in allowed_days:
        raise StoreAccessError("Выбранный срок не разрешён администратором.")
    if not 1 <= int(device_limit) <= max(1, int(policy.max_devices)):
        raise StoreAccessError("Выбранное количество устройств превышает лимит магазина.")
    row = StoreIssuance(
        public_id=f"SI-{secrets.token_urlsafe(12)}",
        reseller_profile_id=profile.id,
        customer_user_id=customer.id,
        issuer_user_id=issuer.id,
        requested_days=int(days),
        requested_device_limit=int(device_limit),
        status="PENDING",
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


async def _linked_remnawave_user(
    session: AsyncSession,
    *,
    profile: ResellerProfile,
    customer: TelegramUser,
    remnawave: RemnawaveClient,
) -> tuple[VpnAccount | None, dict[str, Any] | None]:
    links = await session.scalars(store_accounts(profile)
        .where(VpnAccount.telegram_user_id == customer.id).order_by(VpnAccount.id))
    fallback = (None, None)
    for link in links:
        remote = await remnawave.get_user(link.remnawave_user_id)
        if not remote:
            continue
        if str(remote.get("status") or "").upper() in {"ACTIVE", "ENABLED"}:
            return link, remote
        if fallback[0] is None:
            fallback = (link, remote)
    return fallback


async def _default_store_plan(session: AsyncSession) -> Plan:
    plans = list(
        (
            await session.execute(
                select(Plan).where(Plan.is_active.is_(True)).order_by(Plan.sort_order, Plan.id)
            )
        ).scalars().all()
    )
    for plan in plans:
        if plan.squad_uuids:
            return plan
    raise StoreAccessError("Для новой подписки не настроен тариф с Internal Squad.")


async def _store_audit(
    session: AsyncSession,
    *,
    profile_id: int,
    issuance_id: int | None,
    customer_user_id: int,
    actor: TelegramUser,
    actor_role: str,
    action: str,
    before: dict | None = None,
    after: dict | None = None,
    reason: str | None = None,
) -> None:
    session.add(
        StoreActionAudit(
            reseller_profile_id=profile_id,
            issuance_id=issuance_id,
            customer_user_id=customer_user_id,
            actor_user_id=actor.id,
            actor_telegram_id=actor.telegram_id,
            actor_role=actor_role,
            action=action,
            before_data=before or {},
            after_data=after or {},
            reason=reason,
        )
    )


async def apply_store_issuance(
    session: AsyncSession,
    *,
    issuance_id: int,
    issuer: TelegramUser,
    remnawave: RemnawaveClient,
) -> tuple[StoreIssuance, VpnAccount, dict[str, Any]]:
    # Lock the issuance itself.  Locking only the store policy is not enough:
    # two workers could otherwise keep stale PENDING objects and both extend
    # the same Remnawave user after the first transaction commits.
    issuance = await session.scalar(
        select(StoreIssuance)
        .where(StoreIssuance.id == issuance_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if issuance is None or issuance.issuer_user_id != issuer.id:
        raise StoreAccessError("Выдача не найдена.")
    profile = await locked_profile(session, issuance.reseller_profile_id)
    customer = await session.get(TelegramUser, issuance.customer_user_id)
    if profile is None or customer is None or profile.status != "ACTIVE":
        raise StoreAccessError("Магазин или клиент недоступен.")
    if profile.owner_user_id != issuer.id or not await store_owns_customer(
        session, profile=profile, customer_user_id=customer.id
    ):
        raise StoreAccessError("Нет доступа к этому клиенту.")

    if issuance.status == "APPLIED" and issuance.vpn_account_id:
        account = await session.get(VpnAccount, issuance.vpn_account_id)
        remote = None if account is None else await remnawave.get_user(account.remnawave_user_id)
        if account is not None and remote is not None:
            return issuance, account, remote

    policy = await session.scalar(
        select(StorePolicy).where(StorePolicy.reseller_profile_id == profile.id).with_for_update()
    )
    if policy is None:
        policy = await ensure_store_policy(session, profile.id)
    if not policy.can_issue:
        raise StoreAccessError("Выдача подписок отключена администратором.")
    if issuance.requested_days not in {int(v) for v in (policy.allowed_duration_days or [])}:
        raise StoreAccessError("Этот срок больше не разрешён администратором.")
    if issuance.requested_device_limit > int(policy.max_devices):
        raise StoreAccessError("Лимит устройств магазина был уменьшен.")

    now = datetime.now(UTC)
    processing_started = _aware(issuance.processing_started_at)
    if issuance.status == "APPLYING" and processing_started and processing_started > now - timedelta(minutes=5):
        raise StoreIssuanceBusy("Выдача уже обрабатывается. Повторите проверку через минуту.")
    used = await monthly_store_issuance_count(session, profile.id, exclude_id=issuance.id)
    if used >= max(1, int(policy.monthly_issue_limit)):
        raise StoreAccessError("Месячный лимит выдач магазина исчерпан.")
    issuance.status = "APPLYING"
    issuance.processing_started_at = now
    issuance.error_message = None
    await session.commit()

    try:
        account, current = await _linked_remnawave_user(
            session, profile=profile, customer=customer, remnawave=remnawave
        )
        if account is not None and current is not None:
            if not policy.can_extend:
                raise StoreAccessError("Продление существующих подписок отключено администратором.")
            previous_expire = parse_remnawave_datetime(current.get("expireAt"))
            previous_devices = current.get("hwidDeviceLimit")
            if issuance.expected_expire_at is None:
                issuance.previous_expire_at = previous_expire
                issuance.previous_device_limit = (
                    int(previous_devices) if previous_devices is not None else None
                )
                issuance.expected_expire_at = max(previous_expire or now, now) + timedelta(
                    days=issuance.requested_days
                )
                await session.commit()
            expected = _aware(issuance.expected_expire_at)
            current_expire = parse_remnawave_datetime(current.get("expireAt"))
            if getattr(remnawave, "durable_operations", False) or not current_expire or not expected or current_expire < expected - timedelta(minutes=2):
                updated = await remnawave.with_operation(f"store-issuance:{issuance.public_id}").extend_user(account.remnawave_user_id, issuance.requested_days)
                if updated:
                    current = updated
            limits = await remnawave.update_user(
                account.remnawave_user_id,
                device_limit=issuance.requested_device_limit,
            )
            if limits:
                current = limits
            if str(current.get("status") or "").upper() in {"DISABLED", "EXPIRED"}:
                enabled = await remnawave.enable_user(account.remnawave_user_id)
                if enabled:
                    current = enabled
            refreshed = await remnawave.get_user(account.remnawave_user_id)
            if refreshed:
                current = refreshed
            operation_type = "TRIAL_TO_PAID" if account.source == "trial" else "EXTEND"
            key_mode = "EXISTING"
        else:
            plan = await _default_store_plan(session)
            deterministic_username = remnawave.purchase_username(customer.telegram_id, issuance.public_id)
            current = await remnawave.get_user_by_username(deterministic_username)
            if current is None:
                current = await remnawave.create_paid_user(
                    telegram_id=customer.telegram_id,
                    days=issuance.requested_days,
                    traffic_gb=plan.traffic_limit_gb,
                    device_limit=issuance.requested_device_limit,
                    squad_uuids=plan.squad_uuids,
                    order_ref=issuance.public_id,
                )
            remote_id = int(current["id"])
            account = await session.scalar(
                select(VpnAccount).where(VpnAccount.remnawave_user_id == remote_id)
            )
            if account is None:
                account = VpnAccount(
                    telegram_user_id=customer.id,
                    remnawave_user_id=remote_id,
                    remnawave_uuid=current.get("uuid"),
                    remnawave_short_uuid=current.get("shortUuid"),
                    remnawave_username=current.get("username"),
                    source="store_issued",
                )
                session.add(account)
                await session.commit()
                await session.refresh(account)
            operation_type = "NEW"
            key_mode = "NEW"

        issuance.vpn_account_id = account.id
        issuance.remnawave_user_id = account.remnawave_user_id
        issuance.operation_type = operation_type
        issuance.key_mode = key_mode
        issuance.resulting_expire_at = parse_remnawave_datetime(current.get("expireAt"))
        issuance.status = "APPLIED"
        issuance.applied_at = datetime.now(UTC)
        issuance.processing_started_at = None
        issuance.error_message = None
        await _store_audit(
            session,
            profile_id=profile.id,
            issuance_id=issuance.id,
            customer_user_id=customer.id,
            actor=issuer,
            actor_role="STORE",
            action="STORE_ISSUED",
            before={
                "expire_at": issuance.previous_expire_at.isoformat() if issuance.previous_expire_at else None,
                "device_limit": issuance.previous_device_limit,
            },
            after={
                "expire_at": issuance.resulting_expire_at.isoformat() if issuance.resulting_expire_at else None,
                "device_limit": issuance.requested_device_limit,
                "operation_type": operation_type,
                "key_mode": key_mode,
                "affiliate_commission": False,
            },
        )
        await session.commit()
        return issuance, account, current
    except Exception as exc:
        issuance.status = "FAILED"
        issuance.processing_started_at = None
        issuance.error_message = str(exc)[:1000]
        await session.commit()
        raise


async def store_change_devices(
    session: AsyncSession,
    *,
    profile: ResellerProfile,
    actor: TelegramUser,
    customer: TelegramUser,
    device_limit: int,
    remnawave: RemnawaveClient,
) -> tuple[VpnAccount, dict[str, Any]]:
    profile = await locked_profile(session, profile.id)
    if profile is None or profile.status != "ACTIVE" or profile.owner_user_id != actor.id:
        raise StoreAccessError("Кабинет магазина неактивен.")
    if not await store_owns_customer(session, profile=profile, customer_user_id=customer.id):
        raise StoreAccessError("Этот клиент не принадлежит вашему магазину.")
    policy = await ensure_store_policy(session, profile.id)
    if not policy.can_change_devices:
        raise StoreAccessError("Изменение устройств отключено администратором.")
    if not 1 <= int(device_limit) <= int(policy.max_devices):
        raise StoreAccessError("Количество устройств превышает лимит магазина.")
    account, current = await _linked_remnawave_user(session, profile=profile, customer=customer, remnawave=remnawave)
    if account is None or current is None:
        raise StoreAccessError("У клиента ещё нет VPN-подписки.")
    before = current.get("hwidDeviceLimit")
    updated = await remnawave.update_user(account.remnawave_user_id, device_limit=int(device_limit))
    if updated is None:
        raise RemnawaveError("Remnawave не подтвердил изменение лимита устройств.")
    await _store_audit(
        session,
        profile_id=profile.id,
        issuance_id=None,
        customer_user_id=customer.id,
        actor=actor,
        actor_role="STORE",
        action="STORE_DEVICE_LIMIT",
        before={"device_limit": before},
        after={"device_limit": int(device_limit)},
    )
    await session.commit()
    return account, updated


async def admin_store_subscription_action(
    session: AsyncSession,
    *,
    issuance: StoreIssuance,
    actor: TelegramUser,
    action: str,
    reason: str,
    remnawave: RemnawaveClient,
    value: int | None = None,
    operation_key: str | None = None,
) -> dict[str, Any] | None:
    """Apply a privileged store-subscription action with a durable audit row."""
    action = str(action or "").upper()
    reason = str(reason or "").strip()
    if len(reason) < 3:
        raise StoreAccessError("Укажите причину изменения (минимум 3 символа).")
    if issuance.status != "APPLIED" or issuance.vpn_account_id is None:
        raise StoreAccessError("У этой выдачи нет активной VPN-связи.")
    account = await session.get(VpnAccount, issuance.vpn_account_id)
    if account is None:
        raise StoreAccessError("VPN-связь уже удалена.")
    current = await remnawave.get_user(account.remnawave_user_id)
    if current is None:
        raise StoreAccessError("Пользователь не найден в Remnawave.")

    before = {
        "expire_at": current.get("expireAt"),
        "device_limit": current.get("hwidDeviceLimit"),
        "status": current.get("status"),
        "remnawave_user_id": account.remnawave_user_id,
    }
    result: dict[str, Any] | None = current
    if action == "ADD_DAYS":
        days = max(1, min(3650, int(value or 0)))
        result = await remnawave.with_operation(operation_key).extend_user(account.remnawave_user_id, days)
    elif action == "REMOVE_DAYS":
        days = max(1, min(3650, int(value or 0)))
        current_expire = parse_remnawave_datetime(current.get("expireAt")) or datetime.now(UTC)
        target = max(datetime.now(UTC), current_expire - timedelta(days=days))
        result = await remnawave.update_user(
            account.remnawave_user_id,
            expire_at=target.isoformat(),
        )
    elif action == "SET_DEVICES":
        devices = max(1, min(100, int(value or 0)))
        result = await remnawave.update_user(account.remnawave_user_id, device_limit=devices)
    elif action == "REVOKE_KEY":
        result = await remnawave.with_operation(operation_key).revoke_subscription(account.remnawave_user_id)
    elif action == "DISABLE":
        result = await remnawave.disable_user(account.remnawave_user_id)
    elif action == "DELETE":
        await remnawave.delete_user(account.remnawave_user_id)
        issuance.vpn_account_id = None
        result = None
        await session.delete(account)
    else:
        raise StoreAccessError("Неизвестное административное действие.")

    after = {
        "expire_at": (result or {}).get("expireAt"),
        "device_limit": (result or {}).get("hwidDeviceLimit"),
        "status": (result or {}).get("status") if result else "DELETED",
        "value": value,
    }
    await _store_audit(
        session,
        profile_id=issuance.reseller_profile_id,
        issuance_id=issuance.id,
        customer_user_id=issuance.customer_user_id,
        actor=actor,
        actor_role="ADMIN",
        action=f"ADMIN_{action}",
        before=before,
        after=after,
        reason=reason,
    )
    await session.commit()
    return result
