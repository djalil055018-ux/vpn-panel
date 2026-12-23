from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup


def main_menu(is_admin: bool = False, devices_label: str = "📱 Устройства") -> InlineKeyboardMarkup:
    rows = [
        [InlineKeyboardButton(text="🚀 Купить VPN", callback_data="buy")],
        [InlineKeyboardButton(text="🔑 Моя подписка", callback_data="my_subscriptions")],
        [InlineKeyboardButton(text=devices_label, callback_data="devices")],
        [InlineKeyboardButton(text="🧾 Мои платежи", callback_data="my_payments")],
        [InlineKeyboardButton(text="🎁 Пробный период", callback_data="trial")],
        [
            InlineKeyboardButton(text="🎟 Промокод", callback_data="promo_enter"),
            InlineKeyboardButton(text="🤝 Партнёрская программа", callback_data="referral"),
        ],
        [
            InlineKeyboardButton(text="📱 Как подключить", callback_data="setup_help"),
            InlineKeyboardButton(text="💬 Поддержка", callback_data="support"),
        ],
    ]
    if is_admin:
        rows.append([InlineKeyboardButton(text="🛠 Админ-панель", callback_data="admin")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def admin_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="📊 Статистика", callback_data="admin_dashboard")],
            [InlineKeyboardButton(text="👥 Клиенты", callback_data="admin_clients")],
            [InlineKeyboardButton(text="💠 Sales & Retention", callback_data="admin_sales")],
            [InlineKeyboardButton(text="📦 Тарифы", callback_data="admin_plans")],
            [InlineKeyboardButton(text="🧾 Заказы", callback_data="admin_orders")],
            [InlineKeyboardButton(text="💳 Способы оплаты", callback_data="admin_payments")],
            [InlineKeyboardButton(text="🎟 Промокоды", callback_data="admin_promos")],
            [InlineKeyboardButton(text="🤝 Рефералы", callback_data="admin_referrals")],
            [InlineKeyboardButton(text="📣 Рассылка", callback_data="admin_broadcasts")],
            [InlineKeyboardButton(text="🔔 Уведомления", callback_data="admin_notifications")],
            [InlineKeyboardButton(text="📜 Журнал действий", callback_data="admin_audit")],
            [InlineKeyboardButton(text="🧰 Система", callback_data="admin_system")],
            [InlineKeyboardButton(text="🔄 Миграция клиентов", callback_data="admin_migration")],
            [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
        ]
    )


def migration_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="📦 Импорт SQL / CSV / JSON", callback_data="migration_upload")],
            [InlineKeyboardButton(text="📊 Последние миграции", callback_data="migration_runs")],
            [InlineKeyboardButton(text="⬅️ Админ-панель", callback_data="admin")],
        ]
    )


def migration_run_menu(run_id: int, allow_apply: bool) -> InlineKeyboardMarkup:
    rows = []
    if allow_apply:
        rows.append(
            [InlineKeyboardButton(text="✅ Применить миграцию", callback_data=f"migration_apply:{run_id}")]
        )
    rows.extend(
        [
            [InlineKeyboardButton(text="🔄 Миграция", callback_data="admin_migration")],
            [InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")],
        ]
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def migration_confirm_menu(run_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="⚠️ Да, применить", callback_data=f"migration_confirm:{run_id}"
                )
            ],
            [InlineKeyboardButton(text="❌ Отмена", callback_data="admin_migration")],
        ]
    )


def back_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[[InlineKeyboardButton(text="⬅️ В главное меню", callback_data="home")]]
    )
