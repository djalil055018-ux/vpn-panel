from __future__ import annotations
from app.services.payment_cancellation import cancel_payment
from fastapi import HTTPException

from app.services.vpn_provider import create_vpn_client

from datetime import UTC, datetime
from html import escape
from zoneinfo import ZoneInfo

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.session import SessionFactory
from app.models.commerce import ManualPaymentProof, Order, PaymentGateway, Plan
from app.services.commerce import apply_paid_order
from app.services.engagement import finalize_engagement_after_order
from app.services.affiliate import customer_subscription_url
from app.services.remnawave import RemnawaveClient
from app.services.sales_notifications import notify_admins_sale
from app.models.user import TelegramUser
from app.models.vpn_account import VpnAccount

router = Router()
settings = get_settings()
remnawave = create_vpn_client(settings)


class PlanEdit(StatesGroup):
    value = State()


class GatewayEdit(StatesGroup):
    value = State()


def _is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


def _plan_text(p: Plan) -> str:
    traffic = "♾ Безлимит" if p.traffic_limit_gb == 0 else f"{p.traffic_limit_gb} ГБ"
    squads = ", ".join(p.squad_uuids or []) or "не заданы"
    return (
        f"📦 <b>{escape(p.name)}</b>\n\n"
        f"Статус: {'✅ активен' if p.is_active else '⛔ выключен'}\n"
        f"Описание: {escape(p.description or '—')}\n"
        f"📅 Дней: <b>{p.duration_days}</b>\n"
        f"⭐ Stars: <b>{p.price_stars}</b>\n"
        f"💵 Цена переводом: <b>{p.price_rub} ₽</b>\n"
        f"📱 Устройств: <b>{p.device_limit}</b>\n"
        f"🌐 Трафик: <b>{traffic}</b>\n"
        f"🧩 Squads: <code>{escape(squads)}</code>"
    )


def _plan_kb(p: Plan) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="✅/⛔ Вкл./выкл.", callback_data=f"admin_plan_toggle:{p.id}")],
            [
                InlineKeyboardButton(text="✏️ Название", callback_data=f"admin_plan_edit:{p.id}:name"),
                InlineKeyboardButton(text="📝 Описание", callback_data=f"admin_plan_edit:{p.id}:description"),
            ],
            [
                InlineKeyboardButton(text="📅 Дни", callback_data=f"admin_plan_edit:{p.id}:duration_days"),
                InlineKeyboardButton(text="⭐ Stars", callback_data=f"admin_plan_edit:{p.id}:price_stars"),
            ],
            [
                InlineKeyboardButton(text="₽ Цена", callback_data=f"admin_plan_edit:{p.id}:price_rub"),
                InlineKeyboardButton(text="📱 Устройства", callback_data=f"admin_plan_edit:{p.id}:device_limit"),
            ],
            [
                InlineKeyboardButton(text="🌐 Трафик", callback_data=f"admin_plan_edit:{p.id}:traffic_limit_gb"),
                InlineKeyboardButton(text="🧩 Squads", callback_data=f"admin_plan_edit:{p.id}:squad_uuids"),
            ],
            [InlineKeyboardButton(text="🗑 Удалить", callback_data=f"admin_plan_delete:{p.id}")],
            [InlineKeyboardButton(text="⬅️ К тарифам", callback_data="admin_plans")],
        ]
    )


@router.callback_query(F.data == "admin_plans")
async def admin_plans(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        plans = (await session.execute(select(Plan).order_by(Plan.sort_order, Plan.id))).scalars().all()
    rows = [
        [InlineKeyboardButton(text=f"{'✅' if p.is_active else '⛔'} {p.name} · ⭐{p.price_stars}", callback_data=f"admin_plan:{p.id}")]
        for p in plans
    ]
    rows.append([InlineKeyboardButton(text="➕ Новый тариф", callback_data="admin_plan_new")])
    rows.append([InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")])
    await callback.message.edit_text(
        "📦 <b>Тарифы</b>\n\nЦена ⭐ используется для Telegram Stars, цена ₽ — для включённой ручной оплаты переводом.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_plan:"))
async def admin_plan(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    try:
        plan_id = int(callback.data.split(":")[1])
    except Exception:
        return
    async with SessionFactory() as session:
        p = await session.get(Plan, plan_id)
    if not p:
        await callback.answer("Тариф не найден.", show_alert=True)
        return
    await callback.message.edit_text(_plan_text(p), reply_markup=_plan_kb(p))
    await callback.answer()


@router.callback_query(F.data == "admin_plan_new")
async def admin_plan_new(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        p = Plan(
            name="Новый тариф",
            duration_days=30,
            price_stars=60,
            price_rub=200,
            device_limit=2,
            traffic_limit_gb=0,
            squad_uuids=[],
            is_active=False,
            sort_order=999,
        )
        session.add(p)
        await session.commit()
        await session.refresh(p)
    await callback.message.edit_text(
        "✅ Черновик тарифа создан. Настройте параметры и затем включите его.",
        reply_markup=_plan_kb(p),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_plan_toggle:"))
async def admin_plan_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    plan_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        p = await session.get(Plan, plan_id)
        if not p:
            return
        p.is_active = not p.is_active
        await session.commit()
        await session.refresh(p)
    await callback.message.edit_text(_plan_text(p), reply_markup=_plan_kb(p))
    await callback.answer("Сохранено")


@router.callback_query(F.data.startswith("admin_plan_edit:"))
async def admin_plan_edit(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    _, plan_id, field = callback.data.split(":", 2)
    allowed = {"name", "description", "duration_days", "price_stars", "price_rub", "device_limit", "traffic_limit_gb", "squad_uuids"}
    if field not in allowed:
        return
    await state.set_state(PlanEdit.value)
    await state.update_data(plan_id=int(plan_id), field=field)
    hints = {
        "name": "Введите новое название.",
        "description": "Введите описание или - чтобы очистить.",
        "duration_days": "Введите количество дней (минимум 1).",
        "price_stars": "Введите цену в Telegram Stars (целое число > 0).",
        "price_rub": "Введите цену для оплаты переводом в рублях (0 или больше).",
        "device_limit": "Введите лимит устройств (0 = без индивидуального лимита).",
        "traffic_limit_gb": "Введите трафик в ГБ (0 = безлимит).",
        "squad_uuids": "Введите UUID Squads через запятую или - чтобы очистить.",
    }
    await callback.message.edit_text(f"✏️ <b>Редактирование тарифа</b>\n\n{hints[field]}\n\n/cancel — отмена")
    await callback.answer()


@router.message(PlanEdit.value)
async def plan_edit_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    if (message.text or "").strip() == "/cancel":
        await state.clear()
        await message.answer("Отменено.")
        return
    data = await state.get_data()
    plan_id = int(data["plan_id"])
    field = str(data["field"])
    raw = (message.text or "").strip()
    try:
        if field in {"duration_days", "price_stars", "price_rub", "device_limit", "traffic_limit_gb"}:
            value = int(raw)
            minimum = 1 if field in {"duration_days", "price_stars"} else 0
            if value < minimum:
                raise ValueError
        elif field == "description":
            value = None if raw == "-" else raw
        elif field == "squad_uuids":
            value = [] if raw == "-" else [x.strip() for x in raw.split(",") if x.strip()]
        else:
            if not raw:
                raise ValueError
            value = raw
    except ValueError:
        await message.answer("❌ Некорректное значение. Попробуйте ещё раз или /cancel.")
        return

    async with SessionFactory() as session:
        p = await session.get(Plan, plan_id)
        if not p:
            await state.clear()
            await message.answer("Тариф больше не существует.")
            return
        setattr(p, field, value)
        await session.commit()
        await session.refresh(p)
    await state.clear()
    await message.answer(_plan_text(p), reply_markup=_plan_kb(p))


@router.callback_query(F.data.startswith("admin_plan_delete:"))
async def admin_plan_delete(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    plan_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        p = await session.get(Plan, plan_id)
        if not p:
            return
        used = await session.scalar(select(Order.id).where(Order.plan_id == plan_id).limit(1))
        if used is not None:
            p.is_active = False
            await session.commit()
            await callback.answer("Тариф использовался в заказах, поэтому он отключён, а не удалён.", show_alert=True)
        else:
            await session.delete(p)
            await session.commit()
            await callback.answer("Тариф удалён.")
    await callback.message.edit_text("Тарифы обновлены.", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="📦 Открыть тарифы", callback_data="admin_plans")]]))


@router.callback_query(F.data == "admin_orders")
async def admin_orders(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        orders = (await session.execute(select(Order).order_by(Order.id.desc()).limit(30))).scalars().all()
    rows = []
    for o in orders:
        amount_text = f"⭐{o.amount}" if o.currency == "XTR" else f"{o.amount} ₽" if o.currency == "RUB" else f"{o.amount} {o.currency}"
        rows.append([InlineKeyboardButton(text=f"#{o.id} · {o.status} · {amount_text}", callback_data=f"admin_order:{o.id}")])
    if not orders:
        text = "🧾 <b>Последние заказы</b>\n\nЗаказов пока нет."
    else:
        text = "🧾 <b>Последние заказы</b>\n\nНажмите на заказ, чтобы открыть карточку."
    rows.append([InlineKeyboardButton(text="🕓 Открытые", callback_data="admin_orders_open")])
    rows.append([InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")])
    await callback.message.edit_text(text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


def _order_time(value):
    if not value:
        return "—"
    try:
        tz = ZoneInfo(settings.admin_timezone)
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        value = value.astimezone(tz)
    except Exception:
        pass
    return value.strftime("%d.%m.%Y %H:%M")


@router.callback_query(F.data.startswith("admin_order:"))
async def admin_order_show(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    try:
        order_id = int(callback.data.rsplit(":", 1)[1])
    except Exception:
        return
    async with SessionFactory() as session:
        order = await session.get(Order, order_id)
        if not order:
            await callback.answer("Заказ не найден.", show_alert=True)
            return
        user = await session.get(TelegramUser, order.telegram_user_id)
        plan = await session.get(Plan, order.plan_id)
    amount = f"⭐{order.amount}" if order.currency == "XTR" else f"{order.amount} ₽" if order.currency == "RUB" else f"{order.amount} {order.currency}"
    action = "Продление" if order.target_vpn_account_id else "Новая подписка"
    text = (
        f"🧾 <b>Заказ #{order.id}</b>\n\n"
        f"Статус: <b>{escape(order.status)}</b>\n"
        f"Клиент: <code>{user.telegram_id if user else order.telegram_user_id}</code>\n"
        f"Username: {('@' + escape(user.username)) if user and user.username else '—'}\n"
        f"Тариф: <b>{escape(plan.name if plan else str(order.plan_id))}</b>\n"
        f"Операция: <b>{action}</b>\n"
        f"Сумма: <b>{amount}</b>\n"
        f"Способ: <code>{escape(order.payment_method)}</code>\n"
        f"Remnawave userId: <code>{order.applied_remnawave_user_id or '—'}</code>\n\n"
        f"Создан: {_order_time(order.created_at)}\n"
        f"Оплачен: {_order_time(order.paid_at)}\n"
        f"Применён: {_order_time(order.applied_at)}\n"
        f"Public ID: <code>{escape(order.public_id)}</code>"
    )
    if order.provider_payment_charge_id:
        text += f"\nPayment ID: <code>{escape(order.provider_payment_charge_id)}</code>"
    if order.error_message:
        text += f"\n\n⚠️ <code>{escape(order.error_message[:800])}</code>"
    rows = []
    if order.status == "APPLY_FAILED":
        rows.append([InlineKeyboardButton(text="🔁 Повторить применение", callback_data=f"admin_order_retry:{order.id}")])
    if order.status in {"PENDING", "PAYMENT_PENDING", "WAITING_PAYMENT", "WAITING_PROOF", "PAYMENT_REJECTED"}:
        rows.append([InlineKeyboardButton(text="🗑 Отменить неоплаченный", callback_data=f"admin_order_cancel:{order.id}")])
    rows.append([InlineKeyboardButton(text="⬅️ Заказы", callback_data="admin_orders")])
    await callback.message.edit_text(text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data.startswith("admin_order_cancel:"))
async def admin_order_cancel(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    order_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        order = await session.get(Order, order_id)
        if not order:
            await callback.answer("Заказ не найден.", show_alert=True)
            return
        try:
            await cancel_payment(order,telegram_user_id=order.telegram_user_id,actor="administrator")
        except HTTPException:
            await callback.answer("Этот заказ уже нельзя отменить как неоплаченный или он сейчас обновляется.",show_alert=True)
            return

    await callback.message.edit_text(
        f"✅ Заказ #{order_id} отменён до оплаты.",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🧾 К заказам", callback_data="admin_orders")]]),
    )
    await callback.answer("Заказ отменён.", show_alert=True)


@router.callback_query(F.data.startswith("admin_order_retry:"))
async def admin_order_retry(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    order_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        order = await session.get(Order, order_id)
        if not order or order.status != "APPLY_FAILED":
            await callback.answer("Заказ не требует повтора.", show_alert=True)
            return
        # It was paid already; reset only the application state.
        order.status = "PAID"
        order.error_message = None
        await session.commit()
        try:
            await apply_paid_order(session, order=order, remnawave=remnawave)
            try:
                await finalize_engagement_after_order(session, order=order, remnawave=remnawave)
            except Exception:
                pass
            try:
                await notify_admins_sale(session, bot=callback.bot, order=order, remnawave_user=rw_user)
            except Exception:
                pass
        except Exception as exc:
            await callback.answer(f"Ошибка: {str(exc)[:150]}", show_alert=True)
            return
    await callback.answer("Заказ успешно применён.", show_alert=True)
    await callback.message.edit_text("✅ Заказ применён.", reply_markup=InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="🧾 К заказам", callback_data="admin_orders")]]))


def _gateway_text(gateway: PaymentGateway) -> str:
    extra = ""
    if gateway.code == "YOOMONEY_RUB":
        secret_state = "✅ задан" if settings.yoomoney_notification_secret else "⛔ не задан"
        extra = (
            f"\n\nWebhook: <code>{escape(settings.public_base_url.rstrip('/') + '/yoomoney/webhook')}</code>"
            f"\nСекрет уведомлений: <b>{secret_state}</b>"
        )
    return (
        f"💳 <b>{escape(gateway.display_name)}</b>\n\n"
        f"Код: <code>{gateway.code}</code>\n"
        f"Статус: {'✅ включён' if gateway.is_active else '⛔ выключен'}\n"
        f"Валюта: <b>{gateway.currency}</b>\n\n"
        f"<b>Инструкция:</b>\n{escape(gateway.instructions or '—')}\n\n"
        f"<b>Реквизиты:</b>\n<code>{escape(gateway.requisites or '—')}</code>"
        f"{extra}"
    )


def _gateway_kb(gateway: PaymentGateway) -> InlineKeyboardMarkup:
    rows = [
        [InlineKeyboardButton(text="✅/⛔ Вкл./выкл.", callback_data=f"admin_gateway_toggle:{gateway.id}")],
        [InlineKeyboardButton(text="✏️ Название", callback_data=f"admin_gateway_edit:{gateway.id}:display_name")],
    ]
    if gateway.code == "MANUAL_RUB":
        rows.extend(
            [
                [InlineKeyboardButton(text="🏦 Реквизиты", callback_data=f"admin_gateway_edit:{gateway.id}:requisites")],
                [InlineKeyboardButton(text="📝 Инструкция", callback_data=f"admin_gateway_edit:{gateway.id}:instructions")],
            ]
        )
    elif gateway.code == "YOOMONEY_RUB":
        rows.extend(
            [
                [InlineKeyboardButton(text="💜 Номер кошелька", callback_data=f"admin_gateway_edit:{gateway.id}:requisites")],
                [InlineKeyboardButton(text="📝 Инструкция", callback_data=f"admin_gateway_edit:{gateway.id}:instructions")],
            ]
        )
    rows.append([InlineKeyboardButton(text="⬅️ Способы оплаты", callback_data="admin_payments")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


@router.callback_query(F.data == "admin_payments")
async def admin_payments(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    await state.clear()
    async with SessionFactory() as session:
        gateways = (
            await session.execute(select(PaymentGateway).order_by(PaymentGateway.sort_order, PaymentGateway.id))
        ).scalars().all()
        pending = int(
            await session.scalar(
                select(func.count()).select_from(ManualPaymentProof).where(ManualPaymentProof.status == "PENDING")
            )
            or 0
        )
    rows = [
        [
            InlineKeyboardButton(
                text=f"{'✅' if g.is_active else '⛔'} {g.display_name} · {g.currency}",
                callback_data=f"admin_gateway:{g.id}",
            )
        ]
        for g in gateways
    ]
    if pending:
        rows.append([InlineKeyboardButton(text=f"🧾 Чеки на проверке: {pending}", callback_data="admin_manual_queue")])
    rows.append([InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")])
    await callback.message.edit_text(
        "💳 <b>Способы оплаты</b>\n\n"
        "Telegram Stars, ЮMoney и ручной перевод можно включать независимо.\n"
        "Для ЮMoney укажите номер кошелька и секрет HTTP-уведомлений в .env.\n"
        "Для ручного перевода сначала укажите реквизиты.\n\n"
        f"Чеков на проверке: <b>{pending}</b>",
        reply_markup=InlineKeyboardMarkup(inline_keyboard=rows),
    )
    await callback.answer()


@router.callback_query(F.data.startswith("admin_gateway:"))
async def admin_gateway(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    try:
        gateway_id = int(callback.data.rsplit(":", 1)[1])
    except Exception:
        return
    async with SessionFactory() as session:
        gateway = await session.get(PaymentGateway, gateway_id)
    if not gateway:
        await callback.answer("Способ оплаты не найден.", show_alert=True)
        return
    await callback.message.edit_text(_gateway_text(gateway), reply_markup=_gateway_kb(gateway))
    await callback.answer()


@router.callback_query(F.data.startswith("admin_gateway_toggle:"))
async def admin_gateway_toggle(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    gateway_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        gateway = await session.get(PaymentGateway, gateway_id)
        if not gateway:
            return
        if gateway.code == "MANUAL_RUB" and not gateway.is_active:
            requisites = (gateway.requisites or "").strip()
            if not requisites or requisites.startswith("Укажите реквизиты"):
                await callback.answer("Сначала укажите реальные реквизиты для перевода.", show_alert=True)
                return
        if gateway.code == "YOOMONEY_RUB" and not gateway.is_active:
            wallet = (gateway.requisites or "").strip()
            if not wallet.isdigit() or not wallet.startswith("41001"):
                await callback.answer("Сначала укажите номер кошелька ЮMoney вида 41001...", show_alert=True)
                return
            if not settings.yoomoney_notification_secret:
                await callback.answer("Сначала добавьте YOOMONEY_NOTIFICATION_SECRET в .env и пересоздайте bot.", show_alert=True)
                return
        gateway.is_active = not gateway.is_active
        await session.commit()
        await session.refresh(gateway)
    await callback.message.edit_text(_gateway_text(gateway), reply_markup=_gateway_kb(gateway))
    await callback.answer("Сохранено")


@router.callback_query(F.data.startswith("admin_gateway_edit:"))
async def admin_gateway_edit(callback: CallbackQuery, state: FSMContext):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    _, gateway_id, field = callback.data.split(":", 2)
    if field not in {"display_name", "requisites", "instructions"}:
        return
    await state.set_state(GatewayEdit.value)
    await state.update_data(gateway_id=int(gateway_id), field=field)
    hints = {
        "display_name": "Введите название, которое увидит клиент.",
        "requisites": "Для ЮMoney введите только номер кошелька 41001...; для ручного перевода — реквизиты банка/получателя.",
        "instructions": "Введите инструкцию клиенту после создания заказа.",
    }
    await callback.message.edit_text(f"✏️ <b>Способ оплаты</b>\n\n{hints[field]}\n\n/cancel — отмена")
    await callback.answer()


@router.message(GatewayEdit.value)
async def admin_gateway_edit_value(message: Message, state: FSMContext):
    if not message.from_user or not _is_admin(message.from_user.id):
        return
    raw = (message.text or "").strip()
    if raw == "/cancel":
        await state.clear()
        await message.answer("Отменено.")
        return
    if not raw or len(raw) > 3000:
        await message.answer("Введите непустое значение до 3000 символов или /cancel.")
        return
    data = await state.get_data()
    gateway_id = int(data["gateway_id"])
    field = str(data["field"])
    async with SessionFactory() as session:
        gateway = await session.get(PaymentGateway, gateway_id)
        if not gateway:
            await state.clear()
            await message.answer("Способ оплаты не найден.")
            return
        setattr(gateway, field, raw)
        await session.commit()
        await session.refresh(gateway)
    await state.clear()
    await message.answer(_gateway_text(gateway), reply_markup=_gateway_kb(gateway))


@router.callback_query(F.data == "admin_manual_queue")
async def admin_manual_queue(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    async with SessionFactory() as session:
        proofs = (
            await session.execute(
                select(ManualPaymentProof).where(ManualPaymentProof.status == "PENDING").order_by(ManualPaymentProof.id)
            )
        ).scalars().all()
    rows = [
        [InlineKeyboardButton(text=f"🧾 Proof #{p.id} · заказ #{p.order_id}", callback_data=f"admin_manual_show:{p.id}")]
        for p in proofs[:30]
    ]
    rows.append([InlineKeyboardButton(text="⬅️ Способы оплаты", callback_data="admin_payments")])
    text = "🧾 <b>Чеки на проверке</b>\n\n" + (f"Ожидают: <b>{len(proofs)}</b>" if proofs else "Очередь пуста.")
    await callback.message.edit_text(text, reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))
    await callback.answer()


@router.callback_query(F.data.startswith("admin_manual_show:"))
async def admin_manual_show(callback: CallbackQuery):
    if not callback.message or not callback.from_user or not _is_admin(callback.from_user.id):
        return
    proof_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        proof = await session.get(ManualPaymentProof, proof_id)
        if not proof:
            await callback.answer("Чек не найден.", show_alert=True)
            return
        order = await session.get(Order, proof.order_id)
        plan = await session.get(Plan, order.plan_id) if order else None
        user = await session.get(TelegramUser, proof.telegram_user_id)
    if not order or not user:
        await callback.answer("Заказ или клиент не найден.", show_alert=True)
        return
    amount_text = f"{order.amount} ₽" if order.currency == "RUB" else f"{order.amount} {order.currency}"
    caption = (
        f"🏦 <b>Ручная оплата #{order.id}</b>\n\n"
        f"Клиент: <code>{user.telegram_id}</code>\n"
        f"Тариф: <b>{escape(plan.name if plan else str(order.plan_id))}</b>\n"
        f"Сумма: <b>{amount_text}</b>\n"
        f"Proof ID: <code>{proof.id}</code>\n"
        f"Статус: <b>{proof.status}</b>"
    )
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(text="✅ Подтвердить", callback_data=f"manual_approve:{proof.id}"),
            InlineKeyboardButton(text="❌ Отклонить", callback_data=f"manual_reject:{proof.id}"),
        ],
        [InlineKeyboardButton(text="⬅️ Очередь", callback_data="admin_manual_queue")],
    ])
    try:
        if proof.file_type == "WEB":
            from aiogram.types import BufferedInputFile
            from app.models.customer_portal import CustomerPaymentReceipt
            async with SessionFactory() as receipt_session:
                receipt = await receipt_session.get(CustomerPaymentReceipt, proof.id)
                if receipt is None:
                    await callback.answer("Файл чека не найден", show_alert=True)
                    return
                extension = {"image/png": "png", "image/jpeg": "jpg", "application/pdf": "pdf"}[receipt.media_type]
                document = BufferedInputFile(receipt.content, filename=f"receipt-{proof.id}.{extension}")
            await callback.bot.send_document(callback.from_user.id, document=document, caption=caption, reply_markup=kb)
        elif proof.file_type == "PHOTO":
            await callback.bot.send_photo(callback.from_user.id, photo=proof.telegram_file_id, caption=caption, reply_markup=kb)
        else:
            await callback.bot.send_document(callback.from_user.id, document=proof.telegram_file_id, caption=caption, reply_markup=kb)
        await callback.answer()
    except Exception as exc:
        await callback.answer(f"Не удалось показать файл: {str(exc)[:120]}", show_alert=True)


@router.callback_query(F.data.startswith("manual_approve:"))
async def manual_approve(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id):
        return
    proof_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        proof = await session.get(ManualPaymentProof, proof_id)
        if not proof:
            await callback.answer("Чек не найден.", show_alert=True)
            return
        order = await session.scalar(select(Order).where(Order.id==proof.order_id).with_for_update())
        await session.refresh(proof)
        user = await session.get(TelegramUser, proof.telegram_user_id)
        if not order or not user:
            await callback.answer("Заказ или клиент не найден.", show_alert=True)
            return
        if order.status in {"CANCELED","REFUNDED","PAID_AFTER_CANCEL"}:
            await callback.answer("Заказ закрыт. Проверьте оплату и возможный возврат вручную.",show_alert=True)
            return
        if proof.status == "APPROVED" and order.status == "APPLIED":
            await callback.answer("Этот чек уже подтверждён и применён.", show_alert=True)
            return
        if proof.status == "REJECTED":
            await callback.answer("Этот чек уже отклонён. Клиент должен отправить новый.", show_alert=True)
            return
        proof.status = "APPROVED"
        proof.reviewed_by_telegram_id = callback.from_user.id
        proof.reviewed_at = datetime.now(UTC)
        if order.paid_at is None:
            order.paid_at = datetime.now(UTC)
        order.status = "PAID"
        order.error_message = None
        await session.commit()
        try:
            rw_user = await apply_paid_order(session, order=order, remnawave=remnawave)
            try:
                await finalize_engagement_after_order(session, order=order, remnawave=remnawave)
            except Exception:
                pass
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
        except Exception as exc:
            try:
                await callback.bot.send_message(
                    user.telegram_id,
                    "💳 <b>Оплата подтверждена</b>, но автоматическая активация временно не завершилась. "
                    "Повторно платить не нужно — заказ сохранён для повторного применения администратором."
                )
            except Exception:
                pass
            await callback.answer(f"Оплата подтверждена, но Remnawave: {str(exc)[:120]}", show_alert=True)
            return

    try:
        await callback.bot.send_message(
            user.telegram_id,
            "✅ <b>Оплата подтверждена</b>\n\n"
            "Подписка активирована/продлена.\n"
            f"Ссылка: <code>{escape(subscription_url or '—')}</code>"
        )
    except Exception:
        pass
    await callback.answer("Оплата подтверждена и тариф применён.", show_alert=True)
    if callback.message:
        try:
            await callback.message.edit_reply_markup(reply_markup=None)
        except Exception:
            pass


@router.callback_query(F.data.startswith("manual_reject:"))
async def manual_reject(callback: CallbackQuery):
    if not callback.from_user or not _is_admin(callback.from_user.id):
        return
    proof_id = int(callback.data.rsplit(":", 1)[1])
    async with SessionFactory() as session:
        proof = await session.get(ManualPaymentProof, proof_id)
        if not proof:
            await callback.answer("Чек не найден.", show_alert=True)
            return
        order = await session.scalar(select(Order).where(Order.id==proof.order_id).with_for_update())
        await session.refresh(proof)
        user = await session.get(TelegramUser, proof.telegram_user_id)
        if not order or not user:
            await callback.answer("Заказ или клиент не найден.", show_alert=True)
            return
        if order.status in {"CANCELED","REFUNDED","PAID_AFTER_CANCEL"}:
            await callback.answer("Заказ закрыт. Проверьте оплату и возможный возврат вручную.",show_alert=True)
            return
        if proof.status == "APPROVED":
            await callback.answer("Подтверждённый чек нельзя отклонить.", show_alert=True)
            return
        if order.paid_at or order.applied_at or order.status in {"PAID","APPLIED","APPLY_FAILED","PAYMENT_MISMATCH"}:
            await callback.answer("По заказу уже зафиксирована оплата или нужна проверка. Статус не изменён.",show_alert=True)
            return
        if proof.status=="REJECTED":
            await callback.answer("Этот чек уже отклонён.",show_alert=True)
            return
        proof.status = "REJECTED"
        proof.reviewed_by_telegram_id = callback.from_user.id
        proof.reviewed_at = datetime.now(UTC)
        order.status = "PAYMENT_REJECTED"
        await session.commit()
    try:
        await callback.bot.send_message(
            user.telegram_id,
            f"❌ <b>Чек по заказу #{order.id} не подтверждён</b>\n\n"
            "Проверьте перевод и отправьте новый чек через заказ. Если считаете это ошибкой — обратитесь в поддержку."
        )
    except Exception:
        pass
    await callback.answer("Чек отклонён.", show_alert=True)
    if callback.message:
        try:
            await callback.message.edit_reply_markup(reply_markup=None)
        except Exception:
            pass
