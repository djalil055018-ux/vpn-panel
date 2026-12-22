from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class NormalizedCustomer:
    row_number: int
    telegram_id: int | None
    username: str | None
    first_name: str | None
    last_name: str | None
    legacy_user_id: str | None
    remnawave_user_id: int | None
    remnawave_uuid: str | None
    expire_at: str | None
    trial_used: bool | None
    raw_payload: dict[str, Any]


ALIASES: dict[str, tuple[str, ...]] = {
    "telegram_id": ("telegram_id", "telegramid", "tg_id", "tgid", "chat_id", "user_telegram_id"),
    "username": ("username", "telegram_username", "tg_username"),
    "first_name": ("first_name", "firstname", "name"),
    "last_name": ("last_name", "lastname", "surname"),
    "legacy_user_id": ("legacy_user_id", "old_user_id", "customer_id", "client_id", "user_id"),
    "remnawave_user_id": (
        "remnawave_user_id",
        "remna_user_id",
        "rw_user_id",
        "remnawave_id",
    ),
    "remnawave_uuid": ("remnawave_uuid", "remna_uuid", "rw_uuid", "uuid"),
    "expire_at": ("expire_at", "expireat", "expires_at", "subscription_end", "end_date"),
    "trial_used": ("trial_used", "trial", "used_trial"),
}


def _clean_keys(row: dict[str, Any]) -> dict[str, Any]:
    return {str(k).strip().lower(): v for k, v in row.items()}


def _value(row: dict[str, Any], field: str) -> Any:
    for key in ALIASES[field]:
        if key in row and row[key] not in (None, ""):
            return row[key]
    return None


def _int_or_none(value: Any) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _str_or_none(value: Any) -> str | None:
    if value in (None, ""):
        return None
    text = str(value).strip()
    return text or None


def _bool_or_none(value: Any) -> bool | None:
    if value in (None, ""):
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "y", "да", "used"}:
        return True
    if text in {"0", "false", "no", "n", "нет", "unused"}:
        return False
    return None


def _normalize(row: dict[str, Any], row_number: int) -> NormalizedCustomer:
    cleaned = _clean_keys(row)
    username = _str_or_none(_value(cleaned, "username"))
    if username and username.startswith("@"):
        username = username[1:]

    return NormalizedCustomer(
        row_number=row_number,
        telegram_id=_int_or_none(_value(cleaned, "telegram_id")),
        username=username,
        first_name=_str_or_none(_value(cleaned, "first_name")),
        last_name=_str_or_none(_value(cleaned, "last_name")),
        legacy_user_id=_str_or_none(_value(cleaned, "legacy_user_id")),
        remnawave_user_id=_int_or_none(_value(cleaned, "remnawave_user_id")),
        remnawave_uuid=_str_or_none(_value(cleaned, "remnawave_uuid")),
        expire_at=_str_or_none(_value(cleaned, "expire_at")),
        trial_used=_bool_or_none(_value(cleaned, "trial_used")),
        raw_payload=row,
    )


def read_csv(data: bytes) -> list[NormalizedCustomer]:
    text = data.decode("utf-8-sig")
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    return [_normalize(dict(row), i) for i, row in enumerate(reader, start=2)]


def read_json(data: bytes) -> list[NormalizedCustomer]:
    payload = json.loads(data.decode("utf-8-sig"))
    if isinstance(payload, dict):
        for key in ("users", "clients", "customers", "data", "items"):
            if isinstance(payload.get(key), list):
                payload = payload[key]
                break
    if not isinstance(payload, list):
        raise ValueError("JSON должен содержать массив клиентов или объект с массивом users/clients/data/items")

    rows: list[NormalizedCustomer] = []
    for i, item in enumerate(payload, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"Элемент JSON #{i} должен быть объектом")
        rows.append(_normalize(item, i))
    return rows


def read_customer_file(
    filename: str, data: bytes
) -> tuple[str, list[NormalizedCustomer], dict[str, Any]]:
    lower = filename.lower()
    if lower.endswith(".csv"):
        return "csv", read_csv(data), {}
    if lower.endswith(".json"):
        return "json", read_json(data), {}
    if lower.endswith(".sql") or lower.endswith(".sql.gz"):
        from app.migration.remnashop import build_remnashop_import

        imported = build_remnashop_import(data, gzipped=lower.endswith(".gz"))
        return "remnashop_sql", imported.customers, imported.summary
    raise ValueError("Поддерживаются файлы .sql, .sql.gz, .csv и .json")
