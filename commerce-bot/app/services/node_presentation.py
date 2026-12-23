"""Render missing runtime telemetry as unknown, preserving measured zero."""
from __future__ import annotations


def online_count(node: dict) -> int | None:
    value = node.get("usersOnline")
    if node.get("usersOnlineKnown") is False or value is None or isinstance(value, bool):
        return None
    try:
        count = int(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return count if count >= 0 else None


def online_label(node: dict) -> str:
    count = online_count(node)
    return "—" if count is None else str(count)


def total_online_label(nodes: list[dict]) -> str:
    counts = [online_count(node) for node in nodes]
    return "—" if any(value is None for value in counts) else str(sum(counts))


def uptime_label(node: dict) -> str:
    value = node.get("xrayUptime")
    if value is None or isinstance(value, bool):
        return "—"
    try:
        value = int(value)
    except (ValueError, TypeError, OverflowError):
        return "—"
    return f"{value} сек." if value >= 0 else "—"
