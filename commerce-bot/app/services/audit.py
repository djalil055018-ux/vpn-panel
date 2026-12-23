from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AdminAuditLog


async def audit_admin_action(
    session: AsyncSession,
    *,
    admin_telegram_id: int,
    action: str,
    status: str = "SUCCESS",
    telegram_user_id: int | None = None,
    vpn_account_id: int | None = None,
    remnawave_user_id: int | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> AdminAuditLog:
    row = AdminAuditLog(
        admin_telegram_id=admin_telegram_id,
        action=action,
        status=status,
        telegram_user_id=telegram_user_id,
        vpn_account_id=vpn_account_id,
        remnawave_user_id=remnawave_user_id,
        details=details or {},
    )
    session.add(row)
    if commit:
        await session.commit()
        await session.refresh(row)
    return row
