from __future__ import annotations
from fastapi import HTTPException
from app.services.payment_preflight import require_payable_order, payment_block_message

from app.services.vpn_provider import create_vpn_client

from datetime import UTC, datetime
from html import escape

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, LabeledPrice, Message, PreCheckoutQuery
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.commerce import ManualPaymentProof, Order, PaymentGateway, Plan
from app.models.devices import DevicePurchase
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount
from app.services.commerce import apply_paid_order
from app.services.engagement import finalize_engagement_after_order
from app.services.affiliate import customer_subscription_url
from app.services.sales_notifications import notify_admins_sale
from app.services.system_control import sales_block_reason
from app.services.message_ui import asset_for_status, get_message_icons, payment_method_label, status_label
from app.services.client_ui import (back_home_keyboard, manual_order_keyboard, plans_keyboard, stars_order_keyboard, yoomoney_order_keyboard)
from app.services.ui import get_ui_text

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


class ManualProofState(StatesGroup):
    waiting_file = State()


def _traffic_text(plan: Plan) -> str:
    return "♾ Безлимит" if plan.traffic_limit_gb == 0 else f"{plan.traffic_limit_gb} ГБ"


def _money(amount: int, currency: str) -> str:
    if currency == "XTR":
        return f"⭐ {amount}"
    if currency == "RUB":
        return f"{amount} ₽"
    return f"{amount} {currency}"


PLAN_PERIODS = {
    "m1": "1 месяц",
    "m6": "6 месяцев",
    "m12": "12 месяцев",
    "other": "Другие сроки",
}


def _plan_period(plan: Plan) -> str:
    if 28 <= plan.duration_days <= 31:
        return "m1"
    if 168 <= plan.duration_days <= 195:
        return "m6"
    if 350 <= plan.duration_days <= 380:
        return "m12"
    return "other"


def _plan_savings(plan: Plan, plans: list[Plan]) -> str | None:
    if _plan_period(plan) != "m12" or plan.price_rub <= 0:
        return None
    monthly = next((item for item in plans if (
        _plan_period(item) == "m1"
        and item.device_limit == plan.device_limit
        and item.traffic_limit_gb == plan.traffic_limit_gb
        and list(item.squad_uuids or []) == list(plan.squad_uuids or [])
        and item.price_rub > 0
    )), None)
    if monthly is None:
        return None
    reference = monthly.price_rub * 12
    saved = reference - plan.price_rub
    if saved <= 0:
        return None
    percent = round(saved * 100 / reference)
    return f"💚 −{percent}% · экономия {saved} ₽"


async def _stars_kb(order_id: int):
    async with SessionFactory() as session:
        return await stars_order_keyboard(session, order_id)


async def _yoomoney_kb(url: str):
    async with SessionFactory() as session:
        return await yoomoney_order_keyboard(session, url)


async def _manual_kb(order_id: int):
    async with SessionFactory() as session:
        return await manual_order_keyboard(session, order_id)




@router.callback_query(F.data == "my_payments")
async def my_payments(callback: CallbackQuery):
    if not callback.message or not callback.from_user:
        return
    async with SessionFactory() as session:
        user = await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id == callback.from_user.id))
        if user is None:
            empty_kb = await back_home_keyboard(session)
            await callback.message.edit_text(
                "🧾 <b>История оплат</b>\n\nИстория платежей пока пуста.",
                reply_markup=empty_kb,
            )
            await callback.answer()
            return
        orders = (
            await session.execute(
                select(Order).where(Order.telegram_user_id == user.id).order_by(Order.id.desc()).limit(15)
            )
        ).scalars().all()
        device_purchases = (
            await session.execute(
                select(DevicePurchase)
                .where(DevicePurchase.telegram_user_id == user.id)
                .order_by(DevicePurchase.id.desc())
                .limit(15)
            )
        ).scalars().all()
        plan_ids = {o.plan_id for o in orders}
        plans = {}
        for plan_id in plan_ids:
            plan = await session.get(Plan, plan_id)
            if plan:
                plans[plan_id] = plan
        payment_icons = await get_message_icons(session, "payments", "paid", "warning", "error", "yoomoney")
        payments_back_kb = await back_home_keyboard(session)
    if not orders and not device_purchases:
        text = "🧾 <b>История оплат</b>\n\nИстория платежей пока пуста."
    else:
        blocks = []
        for o in orders:
            plan = plans.get(o.plan_id)
            when = o.paid_at or o.created_at
            when_text = when.strftime("%d.%m.%Y %H:%M") if when else "—"
            icon = payment_icons.get(asset_for_status(o.status), payment_icons.get("warning", "⚠️"))
            blocks.append(
                f"{icon} <b>#{o.id} · {escape(plan.name if plan else str(o.plan_id))}</b>\n"
                "<blockquote>"
                f"{escape(status_label(o.status))} · {_money(o.amount, o.currency)}\n"
                f"{when_text} · {escape(payment_method_label(o.payment_method))}"
                "</blockquote>"
            )
        if device_purchases:
            device_status = {
                "APPLIED": "✅ выполнен",
                "PAID": "💳 оплачен",
                "APPLY_FAILED": "⚠️ оплачен, применение ожидает",
                "WAITING_PAYMENT": "🕓 ожидает оплаты",
                "PAYMENT_MISMATCH": "⚠️ требует проверки",
                "CANCELED": "❌ отменён",
                "PAID_AFTER_CANCEL": "⚠️ оплачен после отмены",
            }
            blocks.append("<b>📱 Дополнительные устройства</b>")
            for purchase in device_purchases:
                when = purchase.paid_at or purchase.created_at
                when_text = when.strftime("%d.%m.%Y %H:%M") if when else "—"
                blocks.append(
                    f"{payment_icons.get(asset_for_status(purchase.status), payment_icons.get('warning', '⚠️'))} <b>+1 устройство · {purchase.old_limit} → {purchase.new_limit}</b>\n"
                    f"{escape(status_label(purchase.status))} · {purchase.amount_rub} ₽\n"
                    f"{when_text} · {payment_method_label('YOOMONEY_DEVICE')}"
                )
        text = f"{payment_icons['payments']} <b>История оплат</b>\n\n" + "\n\n".join(blocks)
    await callback.message.edit_text(
        text,
        reply_markup=payments_back_kb,
    )
    await callback.answer()


async def _render_plan_catalog(callback: CallbackQuery, period: str = "m1") -> None:
    if not callback.message:
        return
    async with SessionFactory() as session:
        blocked = await sales_block_reason(session)
        if blocked:
            await callback.message.edit_text(
                f"🛠 <b>VPN временно недоступен для покупки</b>\n\n{escape(blocked)}",
                reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")]]),
            )
            await callback.answer()
            return
        plans = (
            await session.execute(
                select(Plan).where(Plan.is_active.is_(True)).order_by(Plan.sort_order, Plan.id)
            )
        ).scalars().all()
        from app.services.reseller_pricing import customer_plans
        buyer=await session.scalar(select(TelegramUser).where(TelegramUser.telegram_id==callback.from_user.id))
        if buyer: plans,shop=await customer_plans(session,buyer.id,plans)
        buy_icons = await get_message_icons(session, "buy_vpn", "extend")
        available_periods = list(dict.fromkeys(_plan_period(plan) for plan in plans))
        if period not in available_periods and available_periods:
            period = "m1" if "m1" in available_periods else available_periods[0]
        filtered = [plan for plan in plans if _plan_period(plan) == period]
        plans_kb = await plans_keyboard(session, filtered)
        tab_row = [InlineKeyboardButton(
            text=(f"✓ {PLAN_PERIODS[key]}" if key == period else PLAN_PERIODS[key]),
            callback_data=f"plans_period:{key}",
            style="success" if key == period else None,
        ) for key in ("m1", "m6", "m12") if key in available_periods]
        tab_rows = [tab_row] if tab_row else []
        if "other" in available_periods:
            tab_rows.append([InlineKeyboardButton(
                text=(f"✓ {PLAN_PERIODS['other']}" if period == "other" else PLAN_PERIODS["other"]),
                callback_data="plans_period:other",
                style="success" if period == "other" else None,
            )])
    if not plans:
        async with SessionFactory() as session:
            empty_kb = await back_home_keyboard(session)
        await callback.message.edit_text(
            f"{buy_icons['buy_vpn']} <b>Подключение PAUK VPN</b>\n\nСейчас нет активных тарифов. Обратитесь в поддержку.",
            reply_markup=empty_kb,
        )
        await callback.answer()
        return
    plan_cards = []
    for plan in filtered[:10]:
        period_key = _plan_period(plan)
        term_label = PLAN_PERIODS[period_key] if period_key in {"m1", "m6", "m12"} else f"{plan.duration_days} дней"
        details = [
            f"✓ Срок: {term_label}",
            f"✓ Устройств: {plan.device_limit if plan.device_limit else 'без лимита'}",
            f"✓ Трафик: {_traffic_text(plan)}",
        ]
        prices = []
        if plan.price_rub > 0:
            prices.append(f"{plan.price_rub} ₽")
        if plan.price_stars > 0:
            prices.append(f"⭐ {plan.price_stars}")
        savings = _plan_savings(plan, list(plans))
        description = f"\n{escape(plan.description[:160])}" if plan.description else ""
        price_text = " · ".join(prices) if prices else "Цена уточняется"
        if savings:
            price_text += f" · {escape(savings)}"
        details_text = "\n".join(details)
        plan_cards.append(
            f"<b>{escape(plan.name)}</b> · <b>{price_text}</b>{description}\n"
            f"<blockquote>{details_text}</blockquote>"
        )
    if len(filtered) > 10:
        plan_cards.append(f"<i>Ещё тарифы: {len(filtered) - 10}. Полный список доступен в панели PAUK.</i>")
    if not filtered:
        plan_cards.append("Для этого срока пока нет активных планов. Выберите другой период.")
    keyboard_rows = [*tab_rows, *plans_kb.inline_keyboard]
    intro = (
        "Свобода для любых задач. Все тарифы с безлимитным трафиком."
        if all(plan.traffic_limit_gb == 0 for plan in plans)
        else "Срок, трафик и число устройств указаны на карточке."
    )
    await callback.message.edit_text(
        f"{buy_icons['buy_vpn']} <b>Тарифы и оплата</b>\n"
        f"PAUK VPN · {PLAN_PERIODS.get(period, 'Все сроки')}\n\n"
        + intro + "\n\n" + "\n\n".join(plan_cards)
        + "\n\nОплата и продление — в панели PAUK. Нажмите кнопку ниже и войдите через Telegram.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=keyboard_rows),
    )
    await callback.answer()


@router.callback_query(F.data == "buy")
async def buy(callback: CallbackQuery):
    await _render_plan_catalog(callback, "m1")


@router.callback_query(F.data.startswith("plans_period:"))
async def plans_period(callback: CallbackQuery):
    if not callback.data:
        return
    period = callback.data.split(":", 1)[1]
    await _render_plan_catalog(callback, period)


@router.callback_query(F.data.startswith("plan:"))
async def plan_details(callback: CallbackQuery):
    # Older messages may still carry native checkout callbacks.
    # Display the current catalogue and its panel payment link.
    await _render_plan_catalog(callback)


@router.callback_query(F.data.startswith("purchase_target:"))
async def purchase_target(callback: CallbackQuery):
    # Older messages may still carry native checkout callbacks.
    # Display the current catalogue and its panel payment link.
    await _render_plan_catalog(callback)


@router.callback_query(F.data.startswith("payment_select:"))
async def payment_select(callback: CallbackQuery):
    # Older messages may still carry native checkout callbacks.
    # Display the current catalogue and its panel payment link.
    await _render_plan_catalog(callback)


@router.callback_query(F.data.startswith("pay_stars:"))
async def pay_stars(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not callback.data:
        return
    try:
        order_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректный заказ.", show_alert=True)
        return

    async with SessionFactory() as session:
        order = await session.scalar(select(Order).where(Order.id==order_id).with_for_update())
        if not order:
            await callback.answer("Заказ не найден.", show_alert=True)
            return
        user = await session.get(TelegramUser, order.telegram_user_id)
        plan = await session.get(Plan, order.plan_id)
        gateway = await session.scalar(
            select(PaymentGateway).where(
                PaymentGateway.code == "TELEGRAM_STARS",
                PaymentGateway.is_active.is_(True),
            )
        )
        if not user or user.telegram_id != callback.from_user.id or not plan:
            await callback.answer("Нет доступа к заказу.", show_alert=True)
            return
        if not gateway:
            await callback.answer("Оплата Stars сейчас отключена.", show_alert=True)
            return
        if order.payment_method != "TELEGRAM_STARS" or order.currency != "XTR":
            await callback.answer("Для этого заказа выбран другой способ оплаты.", show_alert=True)
            return
        if order.status == "APPLIED":
            await callback.answer("Этот заказ уже выполнен.", show_alert=True)
            return
        if order.status not in {"PENDING", "PAYMENT_PENDING"}:
            await callback.answer("Этот заказ сейчас не ожидает оплаты. Откройте «Платежи» в панели и проверьте статус.", show_alert=True)
            return
        try:
            await require_payable_order(session,order,remnawave)
        except HTTPException as error:
            await callback.answer(payment_block_message(error),show_alert=True)
            return
        order.status = "PAYMENT_PENDING"
        await session.commit()

    await callback.bot.send_invoice(
        chat_id=callback.from_user.id,
        title=f"VPN · {plan.name}"[:32],
        description=f"VPN-подписка на {plan.duration_days} дней"[:255],
        payload=f"order:{order.public_id}",
        currency="XTR",
        prices=[LabeledPrice(label=plan.name[:32], amount=order.amount)],
        provider_token="",
    )
    await callback.answer()


@router.callback_query(F.data.startswith("manual_paid:"))
async def manual_paid(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not callback.data:
        return
    try:
        order_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректный заказ.", show_alert=True)
        return
    async with SessionFactory() as session:
        order = await session.get(Order, order_id)
        if not order:
            await callback.answer("Заказ не найден.", show_alert=True)
            return
        user = await session.get(TelegramUser, order.telegram_user_id)
        if not user or user.telegram_id != callback.from_user.id:
            await callback.answer("Нет доступа к заказу.", show_alert=True)
            return
        if order.payment_method != "MANUAL_RUB":
            await callback.answer("Для заказа выбран другой способ оплаты.", show_alert=True)
            return
        if order.status == "APPLIED":
            await callback.answer("Заказ уже выполнен.", show_alert=True)
            return
        if order.status == "PAYMENT_REVIEW":
            await callback.answer("Чек уже отправлен и ожидает проверки администратора.", show_alert=True)
            return
        if order.status == "CANCELED":
            await callback.answer("Заказ отменён. Если деньги уже списались, обратитесь в поддержку. Повторно оплачивать его не нужно.", show_alert=True)
            return
        if order.status not in {"WAITING_PROOF", "PAYMENT_REJECTED"}:
            await callback.answer("Этот заказ сейчас не ожидает чек. Откройте «Платежи» в панели и проверьте статус.", show_alert=True)
            return
    await state.set_state(ManualProofState.waiting_file)
    await state.update_data(order_id=order_id)
    await callback.message.edit_text(
        f"🧾 <b>Чек по заказу #{order_id}</b>\n\n"
        "Отправьте одним сообщением <b>фотографию или файл чека</b>.\n\n"
        "/cancel — отмена"
    )
    await callback.answer()


@router.message(ManualProofState.waiting_file)
async def manual_proof_file(message: Message, state: FSMContext):
    if not message.from_user:
        return
    if (message.text or "").strip() == "/cancel":
        await state.clear()
        await message.answer("Отменено.")
        return

    file_id: str | None = None
    file_type: str | None = None
    if message.photo:
        file_id = message.photo[-1].file_id
        file_type = "PHOTO"
    elif message.document:
        file_id = message.document.file_id
        file_type = "DOCUMENT"
    if not file_id or not file_type:
        await message.answer("❌ Нужна фотография или документ с чеком. Отправьте файл или /cancel.")
        return

    data = await state.get_data()
    order_id = int(data.get("order_id", 0))
    async with SessionFactory() as session:
        order = await session.scalar(select(Order).where(Order.id==order_id).with_for_update())
        if not order:
            await state.clear()
            await message.answer("Заказ не найден.")
            return
        user = await session.get(TelegramUser, order.telegram_user_id)
        if not user or user.telegram_id != message.from_user.id or order.payment_method != "MANUAL_RUB":
            await state.clear()
            await message.answer("Нет доступа к заказу.")
            return
        if order.status == "APPLIED":
            await state.clear()
            await message.answer("✅ Этот заказ уже выполнен.")
            return
        if order.status not in {"PENDING","PAYMENT_PENDING","WAITING_PAYMENT","WAITING_PROOF","PAYMENT_REJECTED"}:
            await state.clear()
            await message.answer("Этот заказ больше не ожидает чек. Если деньги списались, обратитесь в поддержку с номером заказа.")
            return
        existing=await session.scalar(select(ManualPaymentProof.id).where(ManualPaymentProof.order_id==order.id,ManualPaymentProof.status=="PENDING").limit(1))
        if existing is not None:
            await state.clear()
            await message.answer("Чек уже отправлен на проверку. Повторно платить или отправлять чек не нужно.")
            return
        proof = ManualPaymentProof(
            order_id=order.id,
            telegram_user_id=user.id,
            telegram_file_id=file_id,
            file_type=file_type,
            status="PENDING",
        )
        session.add(proof)
        order.status = "PAYMENT_REVIEW"
        await session.commit()
        await session.refresh(proof)
        plan = await session.get(Plan, order.plan_id)

    await state.clear()
    await message.answer(
        "✅ <b>Чек отправлен на проверку</b>\n\n"
        f"Заказ #{order_id}. После подтверждения администратором подписка будет активирована автоматически."
    )

    admin_kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="✅ Подтвердить", callback_data=f"manual_approve:{proof.id}"),
                InlineKeyboardButton(text="❌ Отклонить", callback_data=f"manual_reject:{proof.id}"),
            ]
        ]
    )
    caption = (
        f"🏦 <b>Ручная оплата #{order_id}</b>\n\n"
        f"Клиент: <code>{message.from_user.id}</code>\n"
        f"Тариф: <b>{escape(plan.name if plan else str(order.plan_id))}</b>\n"
        f"Сумма: <b>{_money(order.amount, order.currency)}</b>\n"
        f"Proof ID: <code>{proof.id}</code>"
    )
    for admin_id in settings.admin_ids:
        try:
            if file_type == "PHOTO":
                await message.bot.send_photo(admin_id, photo=file_id, caption=caption, reply_markup=admin_kb)
            else:
                await message.bot.send_document(admin_id, document=file_id, caption=caption, reply_markup=admin_kb)
        except Exception:
            continue


@router.pre_checkout_query()
async def pre_checkout(query: PreCheckoutQuery):
    payload = query.invoice_payload or ""
    if not payload.startswith("order:"):
        await query.answer(ok=False, error_message="Неизвестный заказ.")
        return
    public_id = payload.split(":", 1)[1]
    async with SessionFactory() as session:
        order = await session.scalar(select(Order).where(Order.public_id == public_id))
        if not order or order.status not in {"PENDING", "PAYMENT_PENDING"}:
            await query.answer(ok=False, error_message="Заказ уже закрыт или не найден.")
            return
        if order.payment_method != "TELEGRAM_STARS":
            await query.answer(ok=False, error_message="Для заказа выбран другой способ оплаты.")
            return
        user = await session.get(TelegramUser, order.telegram_user_id)
        if not user or user.telegram_id != query.from_user.id:
            await query.answer(ok=False, error_message="Этот заказ принадлежит другому пользователю.")
            return
        if query.currency != "XTR" or query.total_amount != order.amount:
            await query.answer(ok=False, error_message="Сумма заказа изменилась. Создайте заказ заново.")
            return
        try:
            await require_payable_order(session, order, remnawave)
        except HTTPException as error:
            await query.answer(ok=False, error_message=payment_block_message(error))
            return
    await query.answer(ok=True)


@router.message(F.successful_payment)
async def successful_payment(message: Message):
    if not message.from_user or not message.successful_payment:
        return
    payment = message.successful_payment
    payload = payment.invoice_payload or ""
    if not payload.startswith("order:"):
        return
    public_id = payload.split(":", 1)[1]

    async with SessionFactory() as session:
        order = await session.scalar(select(Order).where(Order.public_id == public_id).with_for_update())
        if not order:
            await message.answer("⚠️ Платёж получен, но заказ не найден. Обратитесь в поддержку.")
            return
        user = await session.get(TelegramUser, order.telegram_user_id)
        if not user or user.telegram_id != message.from_user.id:
            await message.answer("⚠️ Платёж получен, но владелец заказа не совпал. Обратитесь в поддержку.")
            return
        if order.status == "APPLIED":
            await message.answer("✅ Этот платёж уже был применён к подписке.")
            return
        if order.status in {"REFUNDED", "PAID_AFTER_CANCEL"}:
            await message.answer("↩️ Этот платёж уже возвращён или передан на проверку. Повторно оплачивать заказ не нужно.")
            return
        if order.payment_method != "TELEGRAM_STARS":
            await message.answer("⚠️ Заказ ожидал другой способ оплаты. Обратитесь в поддержку.")
            return
        if payment.currency != "XTR" or payment.total_amount != order.amount:
            order.status = "PAYMENT_MISMATCH"
            order.error_message = "Telegram Stars amount/currency mismatch"
            await session.commit()
            await message.answer("⚠️ Сумма платежа не совпала с заказом. Обратитесь в поддержку.")
            return

        if order.status == "CANCELED":
            order.telegram_payment_charge_id = payment.telegram_payment_charge_id
            order.provider_payment_charge_id = payment.provider_payment_charge_id or None
            order.paid_at = datetime.now(UTC)
            order.status = "PAID_AFTER_CANCEL"
            order.error_message = "Telegram Stars payment arrived after order cancellation"
            await session.commit()
            refunded = False
            try:
                refunded = bool(
                    await message.bot.refund_star_payment(
                        user_id=message.from_user.id,
                        telegram_payment_charge_id=payment.telegram_payment_charge_id,
                    )
                )
            except Exception:
                refunded = False
            if refunded:
                order.status = "REFUNDED"
                order.error_message = "Canceled order paid after cancellation; Stars refunded automatically"
                await session.commit()
                await message.answer(
                    "↩️ <b>Оплата пришла по отменённому заказу</b>\n\nTelegram Stars автоматически возвращены. VPN-подписка не изменялась."
                )
            else:
                await message.answer(
                    "⚠️ <b>Оплата пришла по отменённому заказу</b>\n\nVPN-подписка не изменялась. Администратор уведомлён — повторно платить не нужно."
                )
                for admin_id in settings.admin_ids:
                    try:
                        await message.bot.send_message(
                            admin_id,
                            f"⚠️ Stars: по отменённому заказу #{order.id} поступила оплата ⭐{order.amount}, "
                            "автовозврат не завершился. Проверьте заказ вручную.",
                        )
                    except Exception:
                        pass
            return
        order.telegram_payment_charge_id = payment.telegram_payment_charge_id
        order.provider_payment_charge_id = payment.provider_payment_charge_id or None
        order.paid_at = datetime.now(UTC)
        order.status = "PAID"
        await session.commit()

        try:
            rw_user = await apply_paid_order(session, order=order, remnawave=remnawave)
        except Exception as exc:
            await message.answer(
                "💳 <b>Оплата получена</b>, но автоматическое применение тарифа не завершилось.\n\n"
                "Заказ сохранён, повторно платить не нужно. Администратор сможет повторить применение.\n\n"
                f"<code>{escape(str(exc)[:400])}</code>"
            )
            return

        try:
            await finalize_engagement_after_order(session, order=order, remnawave=remnawave)
            if order.applied_remnawave_user_id:
                refreshed = await remnawave.get_user(order.applied_remnawave_user_id)
                if refreshed:
                    rw_user = refreshed
        except Exception:
            pass
        try:
            await notify_admins_sale(session, bot=message.bot, order=order, remnawave_user=rw_user)
        except Exception:
            pass
        success_icons = await get_message_icons(session, "paid")
        success_title = await get_ui_text(session, "payment_success_title", "Оплата прошла успешно")
        account = None
        if order.applied_remnawave_user_id:
            account = await session.scalar(
                select(VpnAccount).where(
                    VpnAccount.remnawave_user_id == order.applied_remnawave_user_id
                )
            )
        subscription_url = await customer_subscription_url(
            session,
            telegram_user_id=order.telegram_user_id,
            account=account,
            upstream_url=str(rw_user.get("subscriptionUrl") or ""),
        )

    await message.answer(
        f"{success_icons['paid']} <b>{escape(success_title)}</b>\n\n"
        "Подписка активирована/продлена.\n"
        f"Ссылка: <code>{escape(subscription_url or '—')}</code>"
    )
