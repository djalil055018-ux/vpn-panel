from aiogram.types import User as TgUser
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import TelegramUser


async def upsert_telegram_user(session: AsyncSession, tg_user: TgUser) -> TelegramUser:
    result = await session.execute(select(TelegramUser).where(TelegramUser.telegram_id == tg_user.id))
    user = result.scalar_one_or_none()

    if user is None:
        user = TelegramUser(telegram_id=tg_user.id)
        session.add(user)

    user.username = tg_user.username
    user.first_name = tg_user.first_name
    user.last_name = tg_user.last_name
    user.language_code = tg_user.language_code
    await session.commit()
    await session.refresh(user)
    return user
