from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.setup import SetupPlatform


@dataclass(frozen=True)
class SetupPlatformDefault:
    key: str
    title: str
    app_name: str
    download_url: str
    instruction: str
    order: int


# Happ is used only as an editable default because Remnawave documents it as a
# multi-platform HWID-capable client for Android, iOS, Windows and macOS.
DEFAULT_PLATFORMS: tuple[SetupPlatformDefault, ...] = (
    SetupPlatformDefault(
        "ios",
        "iPhone / iPad",
        "Happ",
        "https://happ.su/",
        "1. Установите рекомендуемое VPN-приложение.\n"
        "2. Вернитесь в PAUK VPN и откройте вашу подписку.\n"
        "3. В приложении выберите добавление подписки по URL и вставьте ключ.\n"
        "4. Обновите профиль, выберите сервер и подключитесь.",
        10,
    ),
    SetupPlatformDefault(
        "android",
        "Android",
        "Happ",
        "https://happ.su/",
        "1. Установите рекомендуемое VPN-приложение.\n"
        "2. Откройте вашу подписку или покажите ключ в PAUK VPN.\n"
        "3. Добавьте подписку по URL в приложении.\n"
        "4. Обновите список серверов и подключитесь.",
        20,
    ),
    SetupPlatformDefault(
        "windows",
        "Windows",
        "Happ",
        "https://happ.su/",
        "1. Скачайте и установите рекомендуемое приложение.\n"
        "2. В PAUK VPN откройте или покажите subscription URL.\n"
        "3. Импортируйте ссылку как подписку.\n"
        "4. Обновите профиль, выберите сервер и включите VPN.",
        30,
    ),
    SetupPlatformDefault(
        "macos",
        "macOS",
        "Happ",
        "https://happ.su/",
        "1. Установите рекомендуемое приложение.\n"
        "2. Получите subscription URL в PAUK VPN.\n"
        "3. Добавьте его в приложение как новую подписку.\n"
        "4. Обновите профиль и подключитесь к нужному серверу.",
        40,
    ),
)


async def ensure_setup_defaults(session: AsyncSession) -> list[SetupPlatform]:
    existing = {
        row.platform_key: row
        for row in (await session.execute(select(SetupPlatform))).scalars().all()
    }
    changed = False
    for d in DEFAULT_PLATFORMS:
        if d.key not in existing:
            session.add(
                SetupPlatform(
                    platform_key=d.key,
                    title=d.title,
                    app_name=d.app_name,
                    download_url=d.download_url,
                    instruction_text=d.instruction,
                    enabled=True,
                    sort_order=d.order,
                )
            )
            changed = True
        else:
            row = existing[d.key]
            legacy_instruction = d.instruction.replace("PAUK VPN", "WPS VPN")
            if row.instruction_text == legacy_instruction:
                row.instruction_text = d.instruction
                changed = True
    if changed:
        await session.commit()
    return list(
        (await session.execute(select(SetupPlatform).order_by(SetupPlatform.sort_order, SetupPlatform.id)))
        .scalars()
        .all()
    )


async def get_setup_platform(session: AsyncSession, key: str) -> SetupPlatform | None:
    await ensure_setup_defaults(session)
    return await session.scalar(select(SetupPlatform).where(SetupPlatform.platform_key == key))
