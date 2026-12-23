from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.migration.readers import NormalizedCustomer
from app.models.legacy import LegacyCustomer, LegacySubscription, LegacyTransaction
from app.models.migration import MigrationRecord, MigrationRun
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.remnawave import RemnawaveClient, RemnawaveError


def _looks_like_phone(value: int) -> bool:
    text = str(value)
    return len(text) == 11 and text[0] in {"7", "8"}


def _safe_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


async def stage_import(
    session: AsyncSession,
    *,
    source_name: str,
    source_type: str,
    created_by_telegram_id: int,
    customers: list[NormalizedCustomer],
    summary: dict[str, Any] | None = None,
) -> MigrationRun:
    run = MigrationRun(
        source_name=source_name[:128],
        source_type=source_type,
        status="STAGED",
        created_by_telegram_id=created_by_telegram_id,
        total_records=len(customers),
        notes=json.dumps(summary or {}, ensure_ascii=False),
    )
    session.add(run)
    await session.flush()

    for customer in customers:
        if source_type == "remnashop_sql":
            valid = customer.legacy_user_id is not None
            invalid_message = "В RemnaShop-записи отсутствует legacy user id"
        else:
            valid = customer.telegram_id is not None or customer.remnawave_user_id is not None
            invalid_message = "Нет telegram_id и remnawave_user_id"

        record = MigrationRecord(
            run_id=run.id,
            row_number=customer.row_number,
            status="PENDING" if valid else "INVALID",
            telegram_id=customer.telegram_id,
            username=customer.username,
            first_name=customer.first_name,
            last_name=customer.last_name,
            legacy_user_id=customer.legacy_user_id,
            legacy_remnawave_uuid=customer.remnawave_uuid,
            explicit_remnawave_user_id=customer.remnawave_user_id,
            expire_at=customer.expire_at,
            trial_used=customer.trial_used,
            raw_payload=customer.raw_payload,
            error_message=None if valid else invalid_message,
        )
        session.add(record)

    await session.commit()
    await session.refresh(run)
    return run


async def analyze_run(
    session: AsyncSession,
    run_id: int,
    remnawave: RemnawaveClient,
) -> MigrationRun:
    run = await session.get(MigrationRun, run_id)
    if run is None:
        raise ValueError("Migration run not found")

    records = (
        await session.execute(
            select(MigrationRecord).where(MigrationRecord.run_id == run_id).order_by(MigrationRecord.id)
        )
    ).scalars().all()

    if run.source_type == "remnashop_sql":
        await _analyze_remnashop_records(records, remnawave)
    else:
        await _analyze_generic_records(records, remnawave)

    # A single current Remnawave account must not be linked to different Telegram users.
    # RemnaShop, however, may contain a split legacy identity: one old row keeps a
    # phone-like placeholder plus the subscription, while another row keeps the real
    # Telegram identity. If both rows resolve to the same current Remnawave user and
    # the same real Telegram ID, they are two legacy records of one customer, not a
    # destructive conflict. Preserve both legacy rows and link both to one local user.
    claims: dict[int, list[MigrationRecord]] = {}
    for record in records:
        if record.status == "MATCHED":
            for rw_id in record.matched_remnawave_user_ids or []:
                claims.setdefault(int(rw_id), []).append(record)

    shared_claim_groups = 0
    shared_claim_records = 0
    for rw_id, claimants in claims.items():
        unique_legacy = {r.legacy_user_id or f"row:{r.row_number}" for r in claimants}
        if len(unique_legacy) <= 1:
            continue

        resolved_tg_ids = {int(r.telegram_id) for r in claimants if r.telegram_id is not None}
        all_same_real_tg = (
            len(resolved_tg_ids) == 1
            and all(r.telegram_id is not None for r in claimants)
            and not _looks_like_phone(next(iter(resolved_tg_ids)))
        )

        if run.source_type == "remnashop_sql" and all_same_real_tg:
            shared_tg_id = next(iter(resolved_tg_ids))

            # Prefer profile data from the row that originally contained a real
            # Telegram identifier, not from a phone-placeholder subscription row.
            def _profile_rank(item: MigrationRecord) -> tuple[int, int, int]:
                payload = item.raw_payload or {}
                kind = str(payload.get("identifier_kind") or "unknown")
                kind_rank = {"confirmed_telegram": 3, "probable_telegram": 2}.get(kind, 0)
                return (kind_rank, int(bool(item.username)), int(bool(item.first_name)))

            canonical = max(claimants, key=_profile_rank)
            for record in claimants:
                if canonical.username:
                    record.username = canonical.username
                if canonical.first_name:
                    record.first_name = canonical.first_name
                if canonical.last_name:
                    record.last_name = canonical.last_name

                payload = dict(record.raw_payload or {})
                analysis = dict(payload.get("_analysis") or {})
                analysis["shared_remnawave_claim"] = {
                    "remnawave_user_id": rw_id,
                    "telegram_id": shared_tg_id,
                    "legacy_user_ids": sorted(unique_legacy),
                    "resolution": "same_remnawave_and_same_telegram",
                }
                payload["_analysis"] = analysis
                record.raw_payload = payload
                record.match_method = f"{record.match_method or 'remnashop'}+shared_telegram"
                record.planned_action = "LINK_EXISTING"
                record.error_message = None

            shared_claim_groups += 1
            shared_claim_records += len(claimants)
            continue

        for record in claimants:
            record.status = "CONFLICT"
            record.planned_action = None
            record.error_message = f"Remnawave userId={rw_id} найден сразу у нескольких клиентов импорта"

    if run.source_type == "remnashop_sql" and run.notes:
        try:
            summary = json.loads(run.notes)
        except (TypeError, json.JSONDecodeError):
            summary = {}
        summary["shared_claim_groups"] = shared_claim_groups
        summary["shared_claim_records"] = shared_claim_records
        run.notes = json.dumps(summary, ensure_ascii=False)

    await session.flush()
    await _refresh_run_counters(session, run)
    run.status = "ANALYZED"
    run.analyzed_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(run)
    return run


async def _analyze_generic_records(
    records: list[MigrationRecord],
    remnawave: RemnawaveClient,
) -> None:
    for record in records:
        if record.status == "INVALID":
            continue
        record.error_message = None
        record.matched_remnawave_user_ids = []
        try:
            if record.explicit_remnawave_user_id is not None:
                user = await remnawave.get_user(record.explicit_remnawave_user_id)
                if user:
                    rw_telegram_id = _safe_int(user.get("telegramId"))
                    if rw_telegram_id is not None:
                        if record.telegram_id is None:
                            record.telegram_id = rw_telegram_id
                        elif record.telegram_id != rw_telegram_id:
                            record.status = "CONFLICT"
                            record.error_message = (
                                f"Telegram ID в импорте ({record.telegram_id}) не совпадает с "
                                f"Remnawave ({rw_telegram_id})"
                            )
                            continue
                    if record.telegram_id is None:
                        record.status = "CONFLICT"
                        record.error_message = "У найденного пользователя Remnawave отсутствует telegramId"
                        continue
                    record.matched_remnawave_user_ids = [int(user["id"])]
                    record.match_method = "remnawave_user_id"
                    record.status = "MATCHED"
                    record.planned_action = "LINK_EXISTING"
                else:
                    record.status = "UNMATCHED"
                    record.planned_action = "IMPORT_LOCAL"
                    record.match_method = "remnawave_user_id_not_found"
                continue

            if record.telegram_id is not None:
                users = await remnawave.get_users_by_telegram_id(record.telegram_id)
                ids = [int(u["id"]) for u in users if u.get("id") is not None]
                if ids:
                    record.matched_remnawave_user_ids = sorted(set(ids))
                    record.match_method = "telegram_id"
                    record.status = "MATCHED"
                    record.planned_action = "LINK_EXISTING"
                else:
                    record.status = "UNMATCHED"
                    record.planned_action = "IMPORT_LOCAL"
                    record.match_method = "telegram_id_not_found"
                continue

            record.status = "INVALID"
            record.error_message = "Недостаточно данных для сопоставления"
        except (RemnawaveError, KeyError, TypeError, ValueError) as exc:
            record.status = "CONFLICT"
            record.planned_action = None
            record.error_message = str(exc)[:1000]


async def _analyze_remnashop_records(
    records: list[MigrationRecord],
    remnawave: RemnawaveClient,
) -> None:
    current_users = await remnawave.get_all_users(page_size=1000)

    by_url: dict[str, list[dict[str, Any]]] = {}
    by_telegram: dict[int, list[dict[str, Any]]] = {}
    for user in current_users:
        url = user.get("subscriptionUrl")
        if isinstance(url, str) and url:
            by_url.setdefault(url.rstrip("/"), []).append(user)
        tg_id = _safe_int(user.get("telegramId"))
        if tg_id is not None:
            by_telegram.setdefault(tg_id, []).append(user)

    for record in records:
        if record.status == "INVALID":
            continue
        record.error_message = None
        record.matched_remnawave_user_ids = []
        payload = dict(record.raw_payload or {})
        subscriptions = payload.get("subscriptions") or []
        subscription_matches: dict[str, int] = {}
        matched_users: dict[int, dict[str, Any]] = {}
        ambiguous_url: str | None = None

        for sub in subscriptions:
            if not isinstance(sub, dict):
                continue
            url = sub.get("url")
            legacy_sub_id = sub.get("id")
            if not isinstance(url, str) or not url or legacy_sub_id is None:
                continue
            candidates = by_url.get(url.rstrip("/"), [])
            if len(candidates) > 1:
                ambiguous_url = url
                break
            if len(candidates) == 1 and candidates[0].get("id") is not None:
                rw_id = int(candidates[0]["id"])
                subscription_matches[str(legacy_sub_id)] = rw_id
                matched_users[rw_id] = candidates[0]

        if ambiguous_url:
            record.status = "CONFLICT"
            record.planned_action = None
            record.error_message = "Одинаковый subscription URL найден у нескольких пользователей Remnawave"
            continue

        match_method = "subscription_url" if matched_users else None

        if not matched_users and record.telegram_id is not None:
            for user in by_telegram.get(record.telegram_id, []):
                if user.get("id") is not None:
                    matched_users[int(user["id"])] = user
            if matched_users:
                match_method = "telegram_id"

        # If an old phone-like/missing identifier could not be used, exact subscription URL
        # can safely recover the current Telegram ID from Remnawave.
        if record.telegram_id is None and matched_users:
            recovered = {
                tg
                for tg in (_safe_int(u.get("telegramId")) for u in matched_users.values())
                if tg is not None and not _looks_like_phone(tg)
            }
            if len(recovered) == 1:
                record.telegram_id = next(iter(recovered))
                payload["recovered_telegram_id_from_remnawave"] = record.telegram_id

        if record.telegram_id is not None and match_method == "subscription_url":
            current_tg_ids = {
                tg
                for tg in (_safe_int(u.get("telegramId")) for u in matched_users.values())
                if tg is not None and not _looks_like_phone(tg)
            }
            if current_tg_ids and record.telegram_id not in current_tg_ids:
                record.status = "CONFLICT"
                record.planned_action = None
                record.error_message = (
                    f"Subscription URL совпал, но Telegram ID отличается: старый={record.telegram_id}, "
                    f"Remnawave={','.join(map(str, sorted(current_tg_ids)))}"
                )
                continue

        payload["_analysis"] = {
            "subscription_matches": subscription_matches,
            "matched_remnawave_user_ids": sorted(matched_users),
        }
        record.raw_payload = payload
        record.matched_remnawave_user_ids = sorted(matched_users)

        if matched_users:
            record.status = "MATCHED"
            record.match_method = match_method or "remnashop"
            record.planned_action = "LINK_EXISTING" if record.telegram_id is not None else "IMPORT_LEGACY_LINK_PENDING"
        else:
            record.status = "UNMATCHED"
            record.match_method = "remnashop_not_found"
            record.planned_action = "IMPORT_LOCAL" if record.telegram_id is not None else "IMPORT_LEGACY"


async def apply_run(session: AsyncSession, run_id: int, source: str = "migration") -> MigrationRun:
    run = await session.get(MigrationRun, run_id)
    if run is None:
        raise ValueError("Migration run not found")
    if run.status not in {"ANALYZED", "COMPLETED"}:
        raise ValueError("Сначала выполните проверку миграции")

    records = (
        await session.execute(
            select(MigrationRecord)
            .where(MigrationRecord.run_id == run_id)
            .where(MigrationRecord.status.in_(["MATCHED", "UNMATCHED", "IMPORTED"]))
            .order_by(MigrationRecord.id)
        )
    ).scalars().all()

    imported = 0
    for record in records:
        if record.status == "IMPORTED":
            imported += 1
            continue
        if run.source_type == "remnashop_sql":
            error = await _apply_remnashop_record(session, run, record, source)
        else:
            error = await _apply_generic_record(session, record, source)
        if error:
            record.status = "CONFLICT"
            record.error_message = error
            continue
        record.status = "IMPORTED"
        record.planned_action = "DONE"
        imported += 1

    await session.flush()
    await _refresh_run_counters(session, run)
    run.imported_records = imported
    run.status = "COMPLETED"
    run.completed_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(run)
    return run


async def _get_or_create_local_user(session: AsyncSession, record: MigrationRecord) -> TelegramUser | None:
    if record.telegram_id is None:
        return None
    local_user = await session.scalar(
        select(TelegramUser).where(TelegramUser.telegram_id == record.telegram_id)
    )
    if local_user is None:
        local_user = TelegramUser(
            telegram_id=record.telegram_id,
            username=record.username,
            first_name=record.first_name,
            last_name=record.last_name,
            trial_used=bool(record.trial_used),
        )
        session.add(local_user)
        await session.flush()
    else:
        if not local_user.username and record.username:
            local_user.username = record.username
        if not local_user.first_name and record.first_name:
            local_user.first_name = record.first_name
        if not local_user.last_name and record.last_name:
            local_user.last_name = record.last_name
        if record.trial_used is True:
            local_user.trial_used = True
    return local_user


async def _validate_link_claims(
    session: AsyncSession,
    local_user: TelegramUser | None,
    remnawave_user_ids: list[int],
) -> str | None:
    if local_user is None:
        return None
    for rw_id in remnawave_user_ids:
        existing = await session.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id == rw_id))
        if existing is not None and existing.telegram_user_id != local_user.id:
            return f"Remnawave userId={rw_id} уже привязан к другому Telegram-пользователю"
    return None


async def _apply_generic_record(
    session: AsyncSession,
    record: MigrationRecord,
    source: str,
) -> str | None:
    if record.telegram_id is None:
        return "Нельзя создать локального клиента без telegram_id"
    local_user = await _get_or_create_local_user(session, record)
    assert local_user is not None
    rw_ids = [int(v) for v in (record.matched_remnawave_user_ids or [])]
    conflict = await _validate_link_claims(session, local_user, rw_ids)
    if conflict:
        return conflict
    for rw_id in rw_ids:
        existing = await session.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id == rw_id))
        if existing is None:
            session.add(
                VpnAccount(
                    telegram_user_id=local_user.id,
                    remnawave_user_id=rw_id,
                    remnawave_uuid=record.legacy_remnawave_uuid,
                    source=source,
                )
            )
    return None


async def _apply_remnashop_record(
    session: AsyncSession,
    run: MigrationRun,
    record: MigrationRecord,
    source: str,
) -> str | None:
    if record.legacy_user_id is None:
        return "У записи RemnaShop нет legacy_user_id"

    local_user = None
    if record.telegram_id is not None:
        existing_local = await session.scalar(
            select(TelegramUser).where(TelegramUser.telegram_id == record.telegram_id)
        )
        if existing_local is not None:
            local_user = existing_local

    rw_ids = [int(v) for v in (record.matched_remnawave_user_ids or [])]
    conflict = await _validate_link_claims(session, local_user, rw_ids)
    if conflict:
        return conflict
    if local_user is None and record.telegram_id is not None:
        # If this would create a new local user, any already-owned Remnawave link is a conflict.
        for rw_id in rw_ids:
            existing_link = await session.scalar(
                select(VpnAccount).where(VpnAccount.remnawave_user_id == rw_id)
            )
            if existing_link is not None:
                return f"Remnawave userId={rw_id} уже привязан к другому Telegram-пользователю"
        local_user = await _get_or_create_local_user(session, record)
    elif local_user is not None:
        # Enrich an existing /start-created user from the legacy database.
        await _get_or_create_local_user(session, record)

    payload = record.raw_payload or {}
    legacy_user = payload.get("legacy_user") or {}
    raw_identifier = payload.get("legacy_telegram_identifier")
    identifier_kind = str(payload.get("identifier_kind") or "unknown")

    legacy_customer = await session.scalar(
        select(LegacyCustomer).where(
            LegacyCustomer.source_type == "remnashop_sql",
            LegacyCustomer.legacy_user_id == str(record.legacy_user_id),
        )
    )
    if legacy_customer is None:
        legacy_customer = LegacyCustomer(
            migration_run_id=run.id,
            source_type="remnashop_sql",
            legacy_user_id=str(record.legacy_user_id),
        )
        session.add(legacy_customer)
        await session.flush()

    legacy_customer.migration_run_id = run.id
    legacy_customer.telegram_user_id = local_user.id if local_user is not None else None
    legacy_customer.raw_telegram_identifier = str(raw_identifier) if raw_identifier is not None else None
    legacy_customer.identifier_kind = identifier_kind
    legacy_customer.username = legacy_user.get("username") or record.username
    legacy_customer.display_name = legacy_user.get("name") or record.first_name
    legacy_customer.role = legacy_user.get("role")
    legacy_customer.language = legacy_user.get("language")
    legacy_customer.personal_discount = int(legacy_user.get("personal_discount") or 0)
    legacy_customer.purchase_discount = int(legacy_user.get("purchase_discount") or 0)
    legacy_customer.points = int(legacy_user.get("points") or 0)
    legacy_customer.referral_code = legacy_user.get("referral_code")
    legacy_customer.is_blocked = bool(legacy_user.get("is_blocked", False))
    legacy_customer.is_bot_blocked = bool(legacy_user.get("is_bot_blocked", False))
    legacy_customer.trial_available = bool(legacy_user.get("is_trial_available", True))
    legacy_customer.current_subscription_legacy_id = _safe_int(legacy_user.get("current_subscription_id"))
    legacy_customer.raw_payload = payload

    analysis = payload.get("_analysis") or {}
    subscription_matches = analysis.get("subscription_matches") or {}
    current_subscription = payload.get("current_subscription") or {}
    current_legacy_sub_id = _safe_int(current_subscription.get("id"))

    for sub in payload.get("subscriptions") or []:
        if not isinstance(sub, dict) or sub.get("id") is None:
            continue
        legacy_sub_id = int(sub["id"])
        rw_id = _safe_int(subscription_matches.get(str(legacy_sub_id)))
        if rw_id is None and len(rw_ids) == 1 and current_legacy_sub_id == legacy_sub_id:
            rw_id = rw_ids[0]

        legacy_sub = await session.scalar(
            select(LegacySubscription).where(
                LegacySubscription.legacy_customer_id == legacy_customer.id,
                LegacySubscription.legacy_subscription_id == legacy_sub_id,
            )
        )
        if legacy_sub is None:
            legacy_sub = LegacySubscription(
                legacy_customer_id=legacy_customer.id,
                legacy_subscription_id=legacy_sub_id,
            )
            session.add(legacy_sub)
        legacy_sub.legacy_remnawave_uuid = sub.get("user_remna_id")
        legacy_sub.remnawave_user_id = rw_id
        legacy_sub.status = sub.get("status")
        legacy_sub.is_trial = bool(sub.get("is_trial", False))
        legacy_sub.traffic_limit = int(sub.get("traffic_limit") or 0)
        legacy_sub.device_limit = int(sub.get("device_limit") or 0)
        legacy_sub.internal_squads = list(sub.get("internal_squads") or [])
        legacy_sub.expire_at = sub.get("expire_at")
        legacy_sub.subscription_url = sub.get("url")
        plan_snapshot = sub.get("plan_snapshot")
        legacy_sub.plan_snapshot = plan_snapshot if isinstance(plan_snapshot, dict) else {}
        legacy_sub.raw_payload = sub

    for tx in payload.get("transactions") or []:
        if not isinstance(tx, dict) or tx.get("id") is None:
            continue
        legacy_tx_id = int(tx["id"])
        legacy_tx = await session.scalar(
            select(LegacyTransaction).where(
                LegacyTransaction.source_type == "remnashop_sql",
                LegacyTransaction.legacy_transaction_id == legacy_tx_id,
            )
        )
        if legacy_tx is None:
            legacy_tx = LegacyTransaction(
                legacy_customer_id=legacy_customer.id,
                source_type="remnashop_sql",
                legacy_transaction_id=legacy_tx_id,
            )
            session.add(legacy_tx)
        legacy_tx.legacy_customer_id = legacy_customer.id
        legacy_tx.payment_id = tx.get("payment_id")
        legacy_tx.status = tx.get("status")
        legacy_tx.is_test = bool(tx.get("is_test", False))
        legacy_tx.purchase_type = tx.get("purchase_type")
        legacy_tx.gateway_type = tx.get("gateway_type")
        legacy_tx.pricing = tx.get("pricing") if isinstance(tx.get("pricing"), dict) else {}
        legacy_tx.currency = tx.get("currency")
        legacy_tx.plan_snapshot = tx.get("plan_snapshot") if isinstance(tx.get("plan_snapshot"), dict) else {}
        legacy_tx.raw_payload = tx

    if local_user is not None:
        uuid_by_rw_id: dict[int, str | None] = {}
        for sub in payload.get("subscriptions") or []:
            if not isinstance(sub, dict) or sub.get("id") is None:
                continue
            rw_id = _safe_int(subscription_matches.get(str(sub["id"])))
            if rw_id is not None:
                uuid_by_rw_id[rw_id] = sub.get("user_remna_id")
        for rw_id in rw_ids:
            existing = await session.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id == rw_id))
            if existing is None:
                session.add(
                    VpnAccount(
                        telegram_user_id=local_user.id,
                        remnawave_user_id=rw_id,
                        remnawave_uuid=uuid_by_rw_id.get(rw_id) or record.legacy_remnawave_uuid,
                        source=source,
                    )
                )
    return None


async def _refresh_run_counters(session: AsyncSession, run: MigrationRun) -> None:
    records = (
        await session.execute(select(MigrationRecord).where(MigrationRecord.run_id == run.id))
    ).scalars().all()

    run.invalid_records = sum(1 for r in records if r.status == "INVALID")
    run.conflict_records = sum(1 for r in records if r.status == "CONFLICT")
    run.imported_records = sum(1 for r in records if r.status == "IMPORTED")
    run.matched_records = sum(1 for r in records if r.status == "MATCHED")
    run.unmatched_records = sum(1 for r in records if r.status == "UNMATCHED")
    run.valid_records = len(records) - run.invalid_records - run.conflict_records
