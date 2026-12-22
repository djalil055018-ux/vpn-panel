from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass
from typing import Any

from app.migration.readers import NormalizedCustomer

_COPY_RE = re.compile(r"^COPY public\.([a-zA-Z0-9_]+) \((.+)\) FROM stdin;$")

_INT_COLUMNS = {
    "users": {"id", "telegram_id", "personal_discount", "purchase_discount", "current_subscription_id", "points", "ad_link_id"},
    "subscriptions": {"id", "traffic_limit", "device_limit", "user_id"},
    "transactions": {"id", "user_id"},
    "referrals": {"id", "referrer_id", "referred_id"},
    "referral_rewards": {"id", "referral_id", "amount", "user_id"},
    "promocode_activations": {"id", "promocode_id", "user_id"},
    "promocodes": {"id", "reward", "max_activations"},
    "plans": {"id", "order_index", "traffic_limit", "device_limit"},
    "plan_durations": {"id", "days", "plan_id", "order_index"},
    "plan_prices": {"id", "plan_duration_id"},
    "broadcast_messages": {"id", "broadcast_id", "user_telegram_id", "message_id", "user_id"},
}

_BOOL_COLUMNS = {
    "users": {"is_blocked", "is_bot_blocked", "is_rules_accepted", "is_trial_available", "is_email_verified"},
    "subscriptions": {"is_trial", "disabled_by_channel_leave"},
    "transactions": {"is_test"},
    "referral_rewards": {"is_issued"},
    "promocodes": {"is_active", "is_reusable"},
    "plans": {"is_active", "is_trial"},
}

_JSON_COLUMNS = {
    "subscriptions": {"plan_snapshot"},
    "transactions": {"pricing", "plan_snapshot"},
    "promocodes": {"plan_snapshot"},
}

_ARRAY_COLUMNS = {
    "subscriptions": {"internal_squads"},
    "plans": {"allowed_telegram_ids", "internal_squads", "allowed_emails"},
}

_RELEVANT_TABLES = {
    "users",
    "subscriptions",
    "transactions",
    "referrals",
    "referral_rewards",
    "promocode_activations",
    "promocodes",
    "plans",
    "plan_durations",
    "plan_prices",
    "broadcast_messages",
}


def _pg_unescape(value: str) -> str | None:
    if value == r"\N":
        return None
    out: list[str] = []
    i = 0
    mappings = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}
    while i < len(value):
        ch = value[i]
        if ch != "\\" or i + 1 >= len(value):
            out.append(ch)
            i += 1
            continue
        nxt = value[i + 1]
        if nxt in mappings:
            out.append(mappings[nxt])
            i += 2
            continue
        if nxt == "x":
            j = i + 2
            digits = []
            while j < len(value) and len(digits) < 2 and value[j] in "0123456789abcdefABCDEF":
                digits.append(value[j])
                j += 1
            if digits:
                out.append(chr(int("".join(digits), 16)))
                i = j
                continue
        if nxt in "01234567":
            j = i + 1
            digits = []
            while j < len(value) and len(digits) < 3 and value[j] in "01234567":
                digits.append(value[j])
                j += 1
            out.append(chr(int("".join(digits), 8)))
            i = j
            continue
        out.append(nxt)
        i += 2
    return "".join(out)


def _parse_array(value: str | None) -> list[str]:
    if value in (None, "", "{}"):
        return []
    text = value.strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    if not text:
        return []
    # The RemnaShop dump contains UUID/text arrays without commas inside elements.
    return [part.strip('"') for part in text.split(",") if part]


def _typed_value(table: str, column: str, value: str | None) -> Any:
    if value is None:
        return None
    if column in _INT_COLUMNS.get(table, set()):
        try:
            return int(value)
        except ValueError:
            return None
    if column in _BOOL_COLUMNS.get(table, set()):
        return value == "t"
    if column in _JSON_COLUMNS.get(table, set()):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {"_raw": value}
    if column in _ARRAY_COLUMNS.get(table, set()):
        return _parse_array(value)
    return value


def parse_copy_tables(data: bytes, *, gzipped: bool = False) -> dict[str, list[dict[str, Any]]]:
    if gzipped:
        data = gzip.decompress(data)
    text = data.decode("utf-8-sig")
    tables: dict[str, list[dict[str, Any]]] = {name: [] for name in _RELEVANT_TABLES}
    lines = iter(text.splitlines())
    for line in lines:
        match = _COPY_RE.match(line)
        if not match:
            continue
        table = match.group(1)
        columns = [c.strip() for c in match.group(2).split(",")]
        capture = table in _RELEVANT_TABLES
        for row_line in lines:
            if row_line == r"\.":
                break
            if not capture:
                continue
            parts = row_line.split("\t")
            if len(parts) != len(columns):
                raise ValueError(
                    f"Некорректный COPY-блок {table}: ожидалось {len(columns)} колонок, получено {len(parts)}"
                )
            raw_values = [_pg_unescape(v) for v in parts]
            row = {
                column: _typed_value(table, column, value)
                for column, value in zip(columns, raw_values, strict=True)
            }
            tables[table].append(row)
    if not tables["users"]:
        raise ValueError("В SQL-дампе не найдена таблица public.users с данными RemnaShop")
    return tables


def _identifier_kind(raw_id: int | None, sent_ids: set[int]) -> str:
    if raw_id is None:
        return "missing"
    if raw_id in sent_ids:
        return "confirmed_telegram"
    text = str(raw_id)
    if len(text) == 11 and text[0] in {"7", "8"}:
        return "phone_like"
    if 5 <= len(text) <= 10:
        return "probable_telegram"
    return "ambiguous"


def _is_linkable_identifier(kind: str) -> bool:
    return kind in {"confirmed_telegram", "probable_telegram"}


@dataclass(slots=True)
class RemnaShopImport:
    customers: list[NormalizedCustomer]
    summary: dict[str, Any]


def build_remnashop_import(data: bytes, *, gzipped: bool = False) -> RemnaShopImport:
    tables = parse_copy_tables(data, gzipped=gzipped)
    users = tables["users"]
    subscriptions = tables["subscriptions"]
    transactions = tables["transactions"]
    referrals = tables["referrals"]
    rewards = tables["referral_rewards"]
    promo_activations = tables["promocode_activations"]
    promocodes = tables["promocodes"]

    sent_ids = {
        int(row["user_telegram_id"])
        for row in tables["broadcast_messages"]
        if row.get("status") == "SENT" and row.get("user_telegram_id") is not None
    }

    subs_by_user: dict[int, list[dict[str, Any]]] = {}
    subs_by_id: dict[int, dict[str, Any]] = {}
    for sub in subscriptions:
        if sub.get("id") is not None:
            subs_by_id[int(sub["id"])] = sub
        if sub.get("user_id") is not None:
            subs_by_user.setdefault(int(sub["user_id"]), []).append(sub)

    tx_by_user: dict[int, list[dict[str, Any]]] = {}
    for tx in transactions:
        if tx.get("user_id") is not None:
            tx_by_user.setdefault(int(tx["user_id"]), []).append(tx)

    referrals_by_user: dict[int, list[dict[str, Any]]] = {}
    for ref in referrals:
        for key in ("referrer_id", "referred_id"):
            if ref.get(key) is not None:
                referrals_by_user.setdefault(int(ref[key]), []).append(ref)

    rewards_by_user: dict[int, list[dict[str, Any]]] = {}
    for reward in rewards:
        if reward.get("user_id") is not None:
            rewards_by_user.setdefault(int(reward["user_id"]), []).append(reward)

    promo_by_user: dict[int, list[dict[str, Any]]] = {}
    promocodes_by_id = {int(p["id"]): p for p in promocodes if p.get("id") is not None}
    for activation in promo_activations:
        if activation.get("user_id") is None:
            continue
        item = dict(activation)
        promo_id = item.get("promocode_id")
        if promo_id is not None and int(promo_id) in promocodes_by_id:
            item["promocode"] = promocodes_by_id[int(promo_id)]
        promo_by_user.setdefault(int(activation["user_id"]), []).append(item)

    customers: list[NormalizedCustomer] = []
    identifier_counts: dict[str, int] = {}
    current_subscriptions = 0

    for row_number, user in enumerate(users, start=1):
        legacy_user_id = int(user["id"])
        raw_identifier = user.get("telegram_id")
        raw_identifier = int(raw_identifier) if raw_identifier is not None else None
        kind = _identifier_kind(raw_identifier, sent_ids)
        identifier_counts[kind] = identifier_counts.get(kind, 0) + 1
        telegram_id = raw_identifier if _is_linkable_identifier(kind) else None

        user_subscriptions = sorted(
            subs_by_user.get(legacy_user_id, []),
            key=lambda s: (str(s.get("created_at") or ""), int(s.get("id") or 0)),
        )
        current_subscription = None
        current_subscription_id = user.get("current_subscription_id")
        if current_subscription_id is not None:
            current_subscription = subs_by_id.get(int(current_subscription_id))
        if current_subscription is None and user_subscriptions:
            non_deleted = [s for s in user_subscriptions if s.get("status") != "DELETED"]
            current_subscription = (non_deleted or user_subscriptions)[-1]
        if current_subscription is not None:
            current_subscriptions += 1

        raw_payload: dict[str, Any] = {
            "source": "remnashop_sql",
            "identifier_kind": kind,
            "legacy_telegram_identifier": raw_identifier,
            "legacy_user": user,
            "current_subscription": current_subscription,
            "subscriptions": user_subscriptions,
            "transactions": tx_by_user.get(legacy_user_id, []),
            "referrals": referrals_by_user.get(legacy_user_id, []),
            "referral_rewards": rewards_by_user.get(legacy_user_id, []),
            "promocode_activations": promo_by_user.get(legacy_user_id, []),
        }

        customers.append(
            NormalizedCustomer(
                row_number=row_number,
                telegram_id=telegram_id,
                username=user.get("username"),
                first_name=user.get("name"),
                last_name=None,
                legacy_user_id=str(legacy_user_id),
                remnawave_user_id=None,
                remnawave_uuid=(current_subscription or {}).get("user_remna_id"),
                expire_at=(current_subscription or {}).get("expire_at"),
                trial_used=(not bool(user.get("is_trial_available", True))),
                raw_payload=raw_payload,
            )
        )

    status_counts: dict[str, int] = {}
    for sub in subscriptions:
        status = str(sub.get("status") or "UNKNOWN")
        status_counts[status] = status_counts.get(status, 0) + 1

    tx_status_counts: dict[str, int] = {}
    for tx in transactions:
        status = str(tx.get("status") or "UNKNOWN")
        tx_status_counts[status] = tx_status_counts.get(status, 0) + 1

    summary: dict[str, Any] = {
        "format": "remnashop_postgresql_dump",
        "users": len(users),
        "subscriptions": len(subscriptions),
        "subscription_statuses": status_counts,
        "users_with_current_subscription": current_subscriptions,
        "transactions": len(transactions),
        "transaction_statuses": tx_status_counts,
        "referrals": len(referrals),
        "referral_rewards": len(rewards),
        "promocode_activations": len(promo_activations),
        "promocodes": len(promocodes),
        "plans": len(tables["plans"]),
        "identifier_kinds": identifier_counts,
        "catalog": {
            "plans": tables["plans"],
            "plan_durations": tables["plan_durations"],
            "plan_prices": tables["plan_prices"],
            "promocodes": promocodes,
        },
    }
    return RemnaShopImport(customers=customers, summary=summary)
