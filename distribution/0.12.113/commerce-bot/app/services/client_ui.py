from __future__ import annotations

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from app.models.commerce import PaymentGateway, Plan
from app.models.vpn_account import VpnAccount
from app.services.ui import ui_button
from app.services.panel_links import customer_panel_url


def profile_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🧾 История оплат", callback_data="my_payments")],
        [InlineKeyboardButton(text="🎁 Бонусы и промокоды", callback_data="more")],
        [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
    ])


def panel_checkout_keyboard(*, back: str = "home", back_label: str = "В главное меню") -> InlineKeyboardMarkup:
    rows = []
    panel_url = customer_panel_url()
    if panel_url:
        rows.append([InlineKeyboardButton(text="Оплатить в панели PAUK ↗", url=panel_url, style="success")])
    else:
        rows.append([InlineKeyboardButton(text="🎧 Поддержка", callback_data="support")])
    rows.append([InlineKeyboardButton(text=f"⬅️ {back_label}", callback_data=back)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def back_home_keyboard(session, *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[[await ui_button(session, "client_back", callback_data="home", force_fallback=force_fallback)]])


async def subscription_keyboard(
    session,
    *,
    subscription_url: str | None,
    account_id: int | None,
    force_fallback: bool = False,
) -> InlineKeyboardMarkup:
    rows = []
    if subscription_url and subscription_url.startswith(("http://", "https://")):
        rows.append([await ui_button(session, "client_open_subscription", url=subscription_url, force_fallback=force_fallback)])
    rows.append([
        await ui_button(session, "setup_help", callback_data="setup_help", force_fallback=force_fallback),
        await ui_button(session, "client_devices", callback_data=(f"devices_account:{account_id}" if account_id else "devices"), force_fallback=force_fallback),
    ])
    panel_url = customer_panel_url()
    if panel_url:
        rows.append([await ui_button(session, "client_buy", url=panel_url, label_override="Продлить в панели", force_fallback=force_fallback)])
    rows.append([await ui_button(session, "client_back", callback_data="home", force_fallback=force_fallback)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def support_keyboard(session, support_url: str, *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    rows = []
    if support_url.startswith(("http://", "https://", "tg://")):
        rows.append([await ui_button(session, "client_support", url=support_url, force_fallback=force_fallback)])
    rows.append([await ui_button(session, "client_back", callback_data="home", force_fallback=force_fallback)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def setup_keyboard(session, *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [await ui_button(session, "my_subscription", callback_data="my_subscriptions", force_fallback=force_fallback)],
        [await ui_button(session, "client_support", callback_data="support", force_fallback=force_fallback)],
        [await ui_button(session, "client_back", callback_data="home", force_fallback=force_fallback)],
    ])


async def plans_keyboard(session, plans: list[Plan], *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    return panel_checkout_keyboard()


async def purchase_target_keyboard(session, plan_id: int, accounts: list[VpnAccount], *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    rows = []
    for i, account in enumerate(accounts, start=1):
        label = f"Продлить #{i} · {account.remnawave_username or account.remnawave_user_id}"
        rows.append([await ui_button(session, "client_extend_target", callback_data=f"purchase_target:{plan_id}:{account.id}", label_override=label, force_fallback=force_fallback)])
    rows.append([await ui_button(session, "client_new_target", callback_data=f"purchase_target:{plan_id}:new", force_fallback=force_fallback)])
    rows.append([await ui_button(session, "client_back_plans", callback_data="buy", force_fallback=force_fallback)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def payment_methods_keyboard(session, plan_id: int, target: str, gateways: list[PaymentGateway], *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    rows = []
    for gateway in gateways:
        key = "client_payment"
        if gateway.code == "YOOMONEY_RUB": key = "client_yoomoney"
        elif gateway.code == "TELEGRAM_STARS": key = "client_stars"
        label = gateway.display_name
        rows.append([await ui_button(session, key, callback_data=f"payment_select:{plan_id}:{target}:{gateway.code}", label_override=label, force_fallback=force_fallback)])
    rows.append([await ui_button(session, "client_back_plans", callback_data=f"plan:{plan_id}", label_override="К тарифу", force_fallback=force_fallback)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def stars_order_keyboard(session, order_id: int, *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [await ui_button(session, "client_stars", callback_data=f"pay_stars:{order_id}", force_fallback=force_fallback)],
        [await ui_button(session, "client_back_plans", callback_data="buy", force_fallback=force_fallback)],
    ])


async def yoomoney_order_keyboard(session, payment_url: str, *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [await ui_button(session, "client_yoomoney", url=payment_url, force_fallback=force_fallback)],
        [await ui_button(session, "client_back_plans", callback_data="buy", force_fallback=force_fallback)],
    ])


async def manual_order_keyboard(session, order_id: int, *, force_fallback: bool = False) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [await ui_button(session, "client_manual_paid", callback_data=f"manual_paid:{order_id}", force_fallback=force_fallback)],
        [await ui_button(session, "client_back_plans", callback_data="buy", force_fallback=force_fallback)],
    ])
