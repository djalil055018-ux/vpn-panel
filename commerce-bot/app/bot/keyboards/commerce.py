from __future__ import annotations

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from app.models.commerce import PaymentGateway, Plan
from app.models.vpn_account import VpnAccount


def plans_keyboard(plans: list[Plan]) -> InlineKeyboardMarkup:
    rows = [
        [
            InlineKeyboardButton(
                text=f"{p.name} · ⭐ {p.price_stars} · ₽ {p.price_rub}",
                callback_data=f"plan:{p.id}",
            )
        ]
        for p in plans
    ]
    rows.append([InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def purchase_target_keyboard(plan_id: int, accounts: list[VpnAccount]) -> InlineKeyboardMarkup:
    rows = []
    for i, account in enumerate(accounts, start=1):
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"🔄 Продлить подписку #{i}",
                    callback_data=f"purchase_target:{plan_id}:{account.id}",
                )
            ]
        )
    rows.append(
        [
            InlineKeyboardButton(
                text="➕ Создать новую подписку",
                callback_data=f"purchase_target:{plan_id}:new",
            )
        ]
    )
    rows.append([InlineKeyboardButton(text="⬅️ К тарифам", callback_data="buy")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def payment_methods_keyboard(plan_id: int, target: str, gateways: list[PaymentGateway]) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    for gateway in gateways:
        if gateway.code == "TELEGRAM_STARS":
            label = f"⭐ {gateway.display_name}"
        elif gateway.code == "YOOMONEY_RUB":
            label = f"💜 {gateway.display_name}"
        elif gateway.code == "MANUAL_RUB":
            label = f"🏦 {gateway.display_name}"
        else:
            label = f"💳 {gateway.display_name}"
        rows.append(
            [
                InlineKeyboardButton(
                    text=label,
                    callback_data=f"payment_select:{plan_id}:{target}:{gateway.code}",
                )
            ]
        )
    rows.append([InlineKeyboardButton(text="⬅️ К тарифу", callback_data=f"plan:{plan_id}")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def pay_keyboard(order_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="⭐ Оплатить Telegram Stars", callback_data=f"pay_stars:{order_id}")],
            [InlineKeyboardButton(text="⬅️ К тарифам", callback_data="buy")],
        ]
    )



def yoomoney_payment_keyboard(payment_url: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="💜 Оплатить через ЮMoney", url=payment_url)],
            [InlineKeyboardButton(text="⬅️ К тарифам", callback_data="buy")],
        ]
    )


def manual_payment_keyboard(order_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="✅ Я оплатил — отправить чек", callback_data=f"manual_paid:{order_id}")],
            [InlineKeyboardButton(text="⬅️ К тарифам", callback_data="buy")],
        ]
    )


def subscriptions_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="💳 Купить / продлить", callback_data="buy")],
            [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
        ]
    )
