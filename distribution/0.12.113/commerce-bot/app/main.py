from app.services.vpn_provider import create_vpn_client
from app.services.payment_recovery import payment_recovery_loop
import asyncio
import logging

import uvicorn

from aiogram import Dispatcher

import app.models  # noqa: F401 - register SQLAlchemy models
from app.bot.handlers.admin_backups import router as admin_backups_router
from app.bot.handlers.admin_commerce import router as admin_commerce_router
from app.bot.handlers.admin_dashboard import router as admin_dashboard_router
from app.bot.handlers.admin_system import router as admin_system_router
from app.bot.handlers.admin_setup import router as admin_setup_router
from app.bot.handlers.admin_ui import router as admin_ui_router
from app.bot.handlers.admin_clients import router as admin_clients_router
from app.bot.handlers.admin_control import router as admin_control_router
from app.bot.handlers.admin_engagement import router as admin_engagement_router
from app.bot.handlers.admin_sales import router as admin_sales_router
from app.bot.handlers.admin_store import router as admin_store_router
from app.bot.handlers.commerce import router as commerce_router
from app.bot.handlers.devices import router as devices_router
from app.bot.handlers.common import router as common_router
from app.bot.handlers.engagement import router as engagement_router
from app.bot.handlers.sales import router as sales_router
from app.bot.handlers.migration import router as migration_router
from app.bot.handlers.support import router as support_router
from app.bot.handlers.store import router as store_router
from app.bot.handlers.seller_login import router as seller_login_router
from app.bot.handlers.setup import router as setup_router
from app.core.config import get_settings
from app.db.base import Base
from app.db.session import SessionFactory, engine
from app.services.backups import backup_scheduler_loop, ensure_backup_settings
from app.services.affiliate import ensure_affiliate_defaults
from app.services.commerce import seed_default_plans, seed_payment_gateways
from app.services.control_center import ensure_control_center_settings, node_monitor_loop
from app.services.automation import ensure_automation_settings
from app.services.engagement import ensure_engagement_defaults, seed_legacy_referral_relations
from app.services.devices import ensure_device_settings
from app.services.notifications import expiration_notification_loop
from app.services.payout_notices import payout_notice_loop
from app.services.subscription_reminders import subscription_reminder_loop
from app.services.sales import (
    campaign_worker_loop,
    ensure_campaign_queue_settings,
    ensure_sales_settings,
    recover_campaign_queue,
)
from app.services.sales_notifications import ensure_commerce_settings
from app.services.system_control import ensure_system_settings, order_housekeeping_loop
from app.services.support import ensure_support_settings
from app.services.setup_center import ensure_setup_defaults
from app.services.ui import ensure_ui_defaults
from app.services.emoji_pack import ensure_emoji_pack_defaults, apply_pack_to_buttons
from app.services.remnawave import RemnawaveClient
from app.services.telegram_transport import create_telegram_bot
from app.services.store_bots import store_bots_loop
from app.services.message_cleanup import (
    CleanTransientMessageMiddleware,
    TrackCallbackUiMiddleware,
    close_message_cleanup,
)
from app.web.yoomoney import create_web_app


async def main():
    settings = get_settings()
    logging.basicConfig(level=logging.INFO)
    remnawave = create_vpn_client(settings)
    await remnawave.check_ready()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with SessionFactory() as session:
        await seed_default_plans(session)
        await seed_payment_gateways(session)
        await ensure_commerce_settings(session)
        await ensure_control_center_settings(session)
        await ensure_sales_settings(session)
        await ensure_campaign_queue_settings(session)
        await recover_campaign_queue(session, force=True)
        await ensure_backup_settings(session)
        await ensure_system_settings(session)
        await ensure_engagement_defaults(session)
        await ensure_affiliate_defaults(session)
        await ensure_device_settings(session)
        await ensure_ui_defaults(session)
        await ensure_automation_settings(session)
        await ensure_support_settings(session)
        await ensure_setup_defaults(session)
        await ensure_emoji_pack_defaults(session)
        await apply_pack_to_buttons(session)
        await seed_legacy_referral_relations(session)

    bot = create_telegram_bot(settings)
    dp = Dispatcher()
    dp.message.outer_middleware(CleanTransientMessageMiddleware())
    dp.callback_query.outer_middleware(TrackCallbackUiMiddleware())
    dp.include_router(migration_router)
    dp.include_router(admin_backups_router)
    dp.include_router(admin_clients_router)
    dp.include_router(admin_control_router)
    dp.include_router(admin_sales_router)
    dp.include_router(admin_store_router)
    dp.include_router(admin_engagement_router)
    dp.include_router(admin_dashboard_router)
    dp.include_router(admin_system_router)
    dp.include_router(admin_setup_router)
    dp.include_router(admin_ui_router)
    dp.include_router(admin_commerce_router)
    dp.include_router(commerce_router)
    dp.include_router(devices_router)
    dp.include_router(store_router)
    dp.include_router(seller_login_router)
    dp.include_router(engagement_router)
    dp.include_router(sales_router)
    dp.include_router(support_router)
    dp.include_router(setup_router)
    dp.include_router(common_router)

    await bot.delete_webhook(drop_pending_updates=False)
    notification_task = asyncio.create_task(
        expiration_notification_loop(
            bot,
            remnawave,
            interval_seconds=settings.notification_check_interval_seconds,
        )
    )
    payout_notice_task = asyncio.create_task(payout_notice_loop(bot))
    subscription_reminder_task = asyncio.create_task(subscription_reminder_loop(bot))
    from app.services.reseller_pricing import reseller_accounting_loop
    reseller_accounting_task = asyncio.create_task(reseller_accounting_loop())
    payment_recovery_task = asyncio.create_task(payment_recovery_loop(remnawave))
    housekeeping_task = asyncio.create_task(order_housekeeping_loop(interval_seconds=600))
    backup_task = asyncio.create_task(backup_scheduler_loop(bot, check_interval_seconds=300))
    control_task = asyncio.create_task(node_monitor_loop(bot, remnawave))
    campaign_task = asyncio.create_task(campaign_worker_loop(bot))

    web_app = create_web_app(bot, remnawave)
    web_server = uvicorn.Server(
        uvicorn.Config(
            web_app,
            host=settings.web_bind_host,
            port=settings.web_port,
            log_level="info",
            access_log=False,
        )
    )
    web_task = asyncio.create_task(web_server.serve())
    store_bots_task = asyncio.create_task(store_bots_loop(bot))

    try:
        await dp.start_polling(bot)
    finally:
        web_server.should_exit = True
        store_bots_task.cancel()
        notification_task.cancel()
        payout_notice_task.cancel()
        subscription_reminder_task.cancel()
        reseller_accounting_task.cancel()
        payment_recovery_task.cancel()
        housekeeping_task.cancel()
        backup_task.cancel()
        control_task.cancel()
        campaign_task.cancel()
        for task in (
            store_bots_task,
            notification_task,
            payout_notice_task,
            subscription_reminder_task,
            reseller_accounting_task,
            payment_recovery_task,
            housekeeping_task,
            backup_task,
            control_task,
            campaign_task,
            web_task,
        ):
            try:
                await task
            except asyncio.CancelledError:
                pass
        await close_message_cleanup()


if __name__ == "__main__":
    asyncio.run(main())
