from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.models.sync_exclusion import VpnSyncExclusion
from app.services.remnawave import RemnawaveClient


async def sync_account_links_for_telegram_user(
    session: AsyncSession,
    local_user: TelegramUser,
    remnawave: RemnawaveClient,
) -> list[VpnAccount]:
    users = await remnawave.get_users_by_telegram_id(local_user.telegram_id)
    for rw_user in users:
        rw_id = rw_user.get("id")
        if rw_id is None:
            continue
        rw_id = int(rw_id)
        excluded = await session.scalar(
            select(VpnSyncExclusion.id).where(
                VpnSyncExclusion.telegram_user_id == local_user.id,
                VpnSyncExclusion.remnawave_user_id == rw_id,
            )
        )
        if excluded is not None:
            continue
        link = await session.scalar(select(VpnAccount).where(VpnAccount.remnawave_user_id == rw_id))
        if link is None:
            link = VpnAccount(
                telegram_user_id=local_user.id,
                remnawave_user_id=rw_id,
                remnawave_uuid=rw_user.get("uuid"),
                remnawave_short_uuid=rw_user.get("shortUuid"),
                remnawave_username=rw_user.get("username"),
                source="auto_sync",
            )
            session.add(link)
        elif link.telegram_user_id == local_user.id:
            link.remnawave_uuid = rw_user.get("uuid") or link.remnawave_uuid
            link.remnawave_short_uuid = rw_user.get("shortUuid") or link.remnawave_short_uuid
            link.remnawave_username = rw_user.get("username") or link.remnawave_username
    await session.commit()

    return (
        await session.execute(
            select(VpnAccount)
            .where(VpnAccount.telegram_user_id == local_user.id)
            .order_by(VpnAccount.id)
        )
    ).scalars().all()
