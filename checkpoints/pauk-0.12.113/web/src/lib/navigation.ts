import type { AdminRole } from "@/lib/admin-types";
import type { NavIconName } from "@/components/ui/nav-icon";

type Item = { label: string; href: string; icon: NavIconName; owner?: boolean };
const groups: { name: string; items: Item[] }[] = [
  { name: "Рабочее пространство", items: [
    { label: "Обзор", href: "/dashboard", icon: "dashboard" },
    { label: "Серверы (Смартфоны)", href: "/nodes", icon: "nodes" },
    { label: "Клиенты", href: "/clients", icon: "clients" },
    { label: "Рассылки", href: "/broadcasts/subscription", icon: "activity", owner: true },
    { label: "Группы доступа", href: "/access-plans", icon: "shield" },
    { label: "Каскады", href: "/cascades", icon: "cascade" },
    { label: "Автоподключение", href: "/auto-profile", icon: "activity" },
    { label: "Биллинг", href: "/billing", icon: "billing" },
    { label: "Партнёры", href: "/partners", icon: "clients" },
  ] },
  { name: "Инфраструктура", items: [
    { label: "Резервные входы", href: "/ingress", icon: "shield", owner: true },
    { label: "Состояние системы", href: "/operations", icon: "activity" },
    { label: "Резервные копии", href: "/backups", icon: "recovery", owner: true },
    { label: "Обновления ядер", href: "/core-updates", icon: "core" },
    { label: "Шаблоны протоколов", href: "/protocol-templates", icon: "core" },
    { label: "Агенты серверов", href: "/agent-updates", icon: "nodes" },
    { label: "Развёртывания", href: "/deployments", icon: "deployments" },
    { label: "Сертификаты", href: "/certificates", icon: "shield" },
    { label: "Инциденты", href: "/incidents", icon: "activity" },
    { label: "Восстановление", href: "/recovery", icon: "recovery" },
  ] },
  { name: "Управление", items: [
    { label: "Оформление", href: "/branding", icon: "settings" },
    { label: "Лимиты", href: "/limits", icon: "settings" },
    { label: "Доступ к API", href: "/api-access", icon: "core" },
    { label: "Webhooks", href: "/webhooks", icon: "core" },
    { label: "Журнал действий", href: "/audit", icon: "deployments" },
    { label: "Администраторы", href: "/administrators", icon: "clients", owner: true },
    { label: "Перенос Remnawave", href: "/migrations/remnawave", icon: "deployments", owner: true },
    { label: "Настройки", href: "/settings", icon: "settings" },
  ] },
];

const shortcuts: Item[] = [
  { href: "/nodes?device=router", label: "Серверы для роутеров", icon: "nodes" },
  { href: "/account", label: "Мой аккаунт", icon: "shield" },
  { href: "/partners/stores", label: "Магазины и продавцы", icon: "clients", owner: true },
  { href: "/partners/referrals", label: "Реферальные выплаты", icon: "billing", owner: true },
];

const synonyms: Record<string, string> = {
  "/dashboard": "главная дашборд сеть",
  "/nodes": "ноды узлы смартфоны сервер",
  "/clients": "клиенты пользователь подписки устройства трафик telegram телеграм",
  "/auto-profile": "vip авто выбор",
  "/ingress": "резерв входы",
  "/operations": "диагностика мониторинг",
  "/billing": "оплата тарифы счета платежи",
  "/partners": "доступ партнёров",
  "/partners/stores": "продавцы магазины кабинеты",
  "/partners/referrals": "рефералы партнёры выплаты начисления",
  "/branding": "оформление логотип бренд",
  "/backups": "бэкап бекап backup копии",
  "/account": "пароль сеансы 2fa профиль",
  "/certificates": "сертификаты tls https",
  "/settings": "настройки объявления",
  "/audit": "история лог",
};

export function visibleSections(role: AdminRole) {
  if (role !== "owner" && role !== "admin") return [];
  return groups.map(group => ({
    ...group,
    items: group.items.filter(item => !item.owner || role === "owner"),
  }));
}

const normalize = (value: string) => value.toLocaleLowerCase("ru").replace(/ё/g, "е").trim();

export function searchSections(role: AdminRole, input: string) {
  const sections = visibleSections(role);
  if (!sections.length) return [];
  const terms = normalize(input).split(/\s+/).filter(Boolean);
  return [
    ...sections,
    { name: "Другие страницы", items: shortcuts.filter(item => !item.owner || role === "owner") },
  ].flatMap(group => group.items.map(item => ({ ...item, section: group.name })))
    .map(item => {
      const title = normalize(item.label);
      const extras = normalize([synonyms[item.href] || "", item.href, item.section].join(" "));
      const match = terms.every(term => title.includes(term) || extras.includes(term));
      const rank = terms.length === 0 || title.startsWith(terms.join(" ")) ? 0
        : terms.every(term => title.includes(term)) ? 1 : 2;
      return { item, match, rank };
    })
    .filter(row => row.match)
    .sort((a, b) => a.rank - b.rank)
    .map(row => row.item);
}
