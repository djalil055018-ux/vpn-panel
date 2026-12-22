"""Close seller access without changing paid orders, ownership, keys or balances."""
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import or_, select, update

from app.models.affiliate import ResellerProfile
from app.models.reseller_cabinet import (
    ResellerManagementAudit, ResellerShoppingContext, SellerLoginChallenge,
    SellerSession, SELLER_ACTIVE_STATUSES,
)

ARCHIVED = "ARCHIVED"


def is_active_seller(profile: ResellerProfile | None) -> bool:
    return profile is not None and profile.status in SELLER_ACTIVE_STATUSES


async def locked_profile(session, profile_id: int, *, write=False):
    """Refresh after taking the lock, even if an earlier read populated the session."""
    return await session.scalar(
        select(ResellerProfile).where(ResellerProfile.id == profile_id)
        .with_for_update(read=not write).execution_options(populate_existing=True)
    )


async def seller_referrals_allowed(session, owner_id: int, *, ordered_at=None) -> bool:
    # Old deep links also identify the same seller by Telegram user. A previously
    # placed order keeps its original terms, including a delayed payment.
    profile = await session.scalar(
        select(ResellerProfile).where(ResellerProfile.owner_user_id == owner_id)
        .with_for_update(read=True).execution_options(populate_existing=True)
    )
    if profile is None or profile.status != ARCHIVED:
        return True
    if ordered_at is None or profile.reviewed_at is None:
        return False

    def utc(date):
        return date if date.tzinfo else date.replace(tzinfo=UTC)

    return utc(ordered_at) < utc(profile.reviewed_at)


class ArchiveConflict(ValueError):
    pass


async def archive_store(session, *, profile_id: int, owner_account_id: UUID,
                        expected_name: str, expected_slug: str, expected_status: str,
                        confirmation: str) -> bool:
    """One transaction, including session invalidation and the owner audit."""
    from app.services.store_channels import disable_channels

    if confirmation != f"УДАЛИТЬ {profile_id}" or not isinstance(owner_account_id, UUID):
        raise ArchiveConflict("Подтвердите удаление выбранного магазина.")
    profile = await locked_profile(session, profile_id, write=True)
    if not profile or profile.slug != expected_slug or profile.store_name != expected_name:
        raise ArchiveConflict("Карточка магазина изменилась. Обновите страницу.")
    if profile.status == ARCHIVED:
        return False
    if profile.status != expected_status:
        raise ArchiveConflict("Статус магазина изменился. Обновите страницу.")
    before = {"status": profile.status, "name": profile.store_name}
    now = datetime.now(UTC)
    profile.status = ARCHIVED
    profile.reviewed_at = now
    profile.reviewed_by_telegram_id = None
    await session.flush()
    await session.execute(update(SellerSession).where(
        SellerSession.profile_id == profile_id, SellerSession.revoked_at.is_(None)
    ).values(revoked_at=now))
    await session.execute(update(SellerLoginChallenge).where(
        or_(SellerLoginChallenge.profile_id == profile_id,
            SellerLoginChallenge.expected_slug == profile.slug),
        SellerLoginChallenge.consumed_at.is_(None),
    ).values(consumed_at=now))
    await session.execute(update(ResellerShoppingContext).where(
        ResellerShoppingContext.profile_id == profile_id,
        ResellerShoppingContext.expires_at > now,
    ).values(expires_at=now).execution_options(synchronize_session="fetch"))
    await disable_channels(session, profile_id)
    session.add(ResellerManagementAudit(
        profile_id=profile_id, owner_account_id=str(owner_account_id), before_data=before,
        after_data={"status": ARCHIVED, "name": profile.store_name},
    ))
    await session.commit()
    return True
