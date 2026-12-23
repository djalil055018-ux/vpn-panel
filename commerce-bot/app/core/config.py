from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _split_ints(value: str | list[int] | None) -> list[int]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [int(v) for v in value]
    text = str(value).strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return [int(x.strip().strip('"\'')) for x in text.split(",") if x.strip()]


def _split_strings(value: str | list[str] | None) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    text = str(value).strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return [x.strip().strip('"\'') for x in text.split(",") if x.strip().strip('"\'')]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    bot_token: str = Field(alias="BOT_TOKEN")
    bot_name: str = Field(default="MY VPN", alias="BOT_NAME")
    admin_ids_raw: str = Field(default="", alias="ADMIN_IDS")
    support_url: str = Field(default="https://t.me/", alias="SUPPORT_URL")
    admin_timezone: str = Field(default="Europe/Moscow", alias="ADMIN_TIMEZONE")
    telegram_proxy_url: str = Field(default="", alias="TELEGRAM_PROXY_URL")
    telegram_request_timeout_seconds: int = Field(
        default=60,
        ge=5,
        le=300,
        alias="TELEGRAM_REQUEST_TIMEOUT_SECONDS",
    )
    message_cleanup_enabled: bool = Field(default=True, alias="MESSAGE_CLEANUP_ENABLED")
    message_cleanup_delete_user_messages: bool = Field(
        default=True,
        alias="MESSAGE_CLEANUP_DELETE_USER_MESSAGES",
    )
    message_cleanup_tracking_seconds: int = Field(
        default=169200,
        ge=3600,
        le=169200,
        alias="MESSAGE_CLEANUP_TRACKING_SECONDS",
    )

    database_url: str = Field(alias="DATABASE_URL")
    redis_url: str = Field(default="redis://redis:6379/0", alias="REDIS_URL")

    remnawave_base_url: str = Field(default="", alias="REMNAWAVE_BASE_URL")
    remnawave_api_token: str = Field(default="", alias="REMNAWAVE_API_TOKEN")
    remnawave_verify_ssl: bool = Field(default=True, alias="REMNAWAVE_VERIFY_SSL")

    vpn_provider: Literal["remnawave", "platform"] = Field(default="remnawave", alias="VPN_PROVIDER")
    vpn_platform_base_url: str = Field(default="", alias="VPN_PLATFORM_BASE_URL")
    vpn_platform_api_token: str = Field(default="", alias="VPN_PLATFORM_API_TOKEN")
    vpn_platform_tenant_id: str = Field(default="", alias="VPN_PLATFORM_TENANT_ID")
    default_squad_uuids_raw: str = Field(default="", alias="DEFAULT_SQUAD_UUIDS")


    trial_enabled: bool = Field(default=True, alias="TRIAL_ENABLED")
    trial_days: int = Field(default=3, alias="TRIAL_DAYS")
    trial_traffic_gb: int = Field(default=10, alias="TRIAL_TRAFFIC_GB")
    trial_device_limit: int = Field(default=1, alias="TRIAL_DEVICE_LIMIT")
    trial_squad_uuids_raw: str = Field(default="", alias="TRIAL_SQUAD_UUIDS")
    notification_check_interval_seconds: int = Field(default=900, alias="NOTIFICATION_CHECK_INTERVAL_SECONDS")

    public_base_url: str = Field(default="", alias="PUBLIC_BASE_URL")
    subscription_public_url: str = Field(default="", alias="SUBSCRIPTION_PUBLIC_URL")
    seller_cabinet_public_url: str = Field(default="", alias="SELLER_CABINET_PUBLIC_URL")
    start_notice_broadcast_id: int = Field(default=0, ge=0, alias="START_NOTICE_BROADCAST_ID")
    web_bind_host: str = Field(default="0.0.0.0", alias="WEB_BIND_HOST")
    web_proxy_secret: str = Field(default="", alias="WEB_PROXY_SECRET")
    web_port: int = Field(default=8088, alias="WEB_PORT")
    web_portal_enabled: bool = Field(default=True, alias="WEB_PORTAL_ENABLED")
    customer_portal_public_url: str = Field(default="", alias="CUSTOMER_PORTAL_PUBLIC_URL")
    customer_portal_bridge_secret: str = Field(default="", alias="CUSTOMER_PORTAL_BRIDGE_SECRET")
    web_portal_public_url: str = Field(
        default="",
        alias="WEB_PORTAL_PUBLIC_URL",
    )
    web_portal_allowed_origins_raw: str = Field(default="*", alias="WEB_PORTAL_ALLOWED_ORIGINS")
    yoomoney_notification_secret: str = Field(default="", alias="YOOMONEY_NOTIFICATION_SECRET")
    backup_dir: str = Field(default="/app/backups", alias="BACKUP_DIR")

    @model_validator(mode="after")
    def default_portal_to_own_public_origin(self):
        if not self.web_portal_public_url:
            self.web_portal_public_url = self.public_base_url
        return self

    @property
    def admin_ids(self) -> list[int]:
        return _split_ints(self.admin_ids_raw)

    @property
    def trial_squad_uuids(self) -> list[str]:
        return _split_strings(self.trial_squad_uuids_raw)

    @property
    def default_squad_uuids(self) -> list[str]:
        return _split_strings(self.default_squad_uuids_raw)

    @property
    def web_portal_allowed_origins(self) -> list[str]:
        values = _split_strings(self.web_portal_allowed_origins_raw)
        return values or ["*"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
