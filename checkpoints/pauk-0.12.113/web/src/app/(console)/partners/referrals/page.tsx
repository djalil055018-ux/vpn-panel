import Link from "next/link";
import { notFound } from "next/navigation";
import { requireSession } from "@/lib/auth";
import { getDirectory } from "@/lib/store-directory";
import { randomUUID } from "node:crypto";
import { ReferralPayoutForm } from "@/components/referral-payout-form";

const headings = { balances: "К выплате", payments: "Оплаты", payouts: "Заявки и выплаты" } as const;
type View = keyof typeof headings;
type Person = { id: number; name: string; username: string | null; shop: string | null; telegram_id: string };
type Money = { currency: string; scale: number };
type Balance = Money & { partner: Person; earned: number; held: number; paid: number; reserved: number; due: number; available: number; outstanding: number };
type Payment = Money & { channel: "telegram" | "website"; order_id: string; partner: Person; buyer: Person; status: string; method: string; amount: number; plan: string; days: number; exact_days: boolean; paid_at: string; commission: number | null; commission_status: string | null; available_at: string | null; renewal: boolean };
type Payout = Money & { id: number; partner: Person; amount: number; status: string; requested_at: string; paid_at: string | null; manual: boolean };
type Rows = { balances: Balance; payments: Payment; payouts: Payout };
type Report<T> = { rows: T[]; total: number; size: number };

function formatMoney(value: number, currency: string, scale: number) {
  if (currency === "RUB") return new Intl.NumberFormat("ru-RU", { style: "currency", currency }).format(value / scale);
  return new Intl.NumberFormat("ru-RU").format(value / scale) + (currency === "XTR" ? " Stars" : " " + currency);
}

function date(value: string | null) {
  return value ? new Intl.DateTimeFormat("ru-RU", { timeZone: "Europe/Moscow", dateStyle: "short", timeStyle: "short" }).format(new Date(value)) : "—";
}

function person(item: Person) {
  const name = item.username ? `@${item.username}` : item.name || `Telegram ${item.telegram_id}`;
  return item.shop ? `${item.shop} · ${name}` : name;
}

function params(view: View, partner?: number, page = 0) {
  const result = new URLSearchParams({ view });
  if (partner) result.set("partner", String(partner));
  if (page) result.set("page", String(page));
  return result;
}

function href(view: View, partner?: number, page = 0) {
  return "/partners/referrals?" + params(view, partner, page);
}

function BalanceRow({ row }: { row: Balance }) {
  const money = (n: number) => formatMoney(n, row.currency, row.scale);
  return <article className="billing-item">
    <header><h3>{person(row.partner)}</h3><strong>К выплате {money(row.due)}</strong></header>
    <p>Начислено {money(row.earned)} · Уже выплачено {money(row.paid)}</p>
    <p>По заявкам {money(row.reserved)} · Без заявки {money(row.available)} · На удержании {money(row.held)}</p>
    <p>Всего осталось выплатить, включая удержание, {money(row.outstanding)}</p>
    <div className="plan-actions">
      <Link className="button ghost" href={href("payments", row.partner.id)}>Оплаты клиентов</Link>
      <Link className="button ghost" href={href("payouts", row.partner.id)}>История выплат</Link>
    </div>
    {(row.currency === "RUB" || row.currency === "XTR") &&
      <ReferralPayoutForm partner={row.partner.id} currency={row.currency} available={row.available > 0} requestID={randomUUID()} />}
  </article>;
}

const statuses: Record<string, string> = {
  APPLIED: "Подписка выдана", PAID: "Оплачено", APPLY_FAILED: "Оплачено, требуется активация",
  REFUNDED: "Возврат", CANCELED: "Отменено", REQUESTED: "Запрошено", APPROVED: "Одобрено", REJECTED: "Отклонено",
};
const methods: Record<string, string> = { YOOMONEY_RUB: "ЮMoney", MANUAL_RUB: "Перевод", TELEGRAM_STARS: "Telegram Stars" };

function PaymentRow({ row }: { row: Payment }) {
  const money = (n: number) => formatMoney(n, row.currency, row.scale);
  let commission = "Комиссия не начислена";
  if (row.commission !== null) {
    commission = row.commission_status === "CREDITED"
      ? `Комиссия ${money(row.commission)}${row.available_at ? ` · доступна с ${date(row.available_at)}` : ""}`
      : `Начисление отозвано · ${money(row.commission)}`;
  }
  return <article className="billing-item">
    <header><h3>{person(row.buyer)} через {person(row.partner)}</h3><strong>{money(row.amount)}</strong></header>
    <p>{row.renewal ? "Продление" : "Новая подписка"} · {row.plan} · {row.days} дн.{row.exact_days ? "" : " по текущему тарифу"}</p>
    <p>{date(row.paid_at)} · {row.channel === "website" ? "Сайт" : "Telegram"} · {methods[row.method] || row.method} · {statuses[row.status] || row.status}</p>
    <p>{commission} · Заказ <code>{row.order_id}</code></p>
  </article>;
}

function PayoutRow({ row }: { row: Payout }) {
  return <article className="billing-item">
    <header><h3>{person(row.partner)}</h3><strong>{formatMoney(row.amount, row.currency, row.scale)}</strong></header>
    <p>{row.manual ? "Выплата без заявки" : "Заявка"} №{row.id} · {date(row.requested_at)} · {row.status === "PAID" ? "Выплачено" : statuses[row.status] || row.status}</p>
    {row.paid_at && <p>Дата выплаты {date(row.paid_at)}</p>}
  </article>;
}

export const dynamic = "force-dynamic";

export default async function ReferralPage({ searchParams }: { searchParams: Promise<{ view?: string; partner?: string; page?: string }> }) {
  if ((await requireSession()).role !== "owner") notFound();
  const query = await searchParams;
  const view: View = query.view === "payments" || query.view === "payouts" ? query.view : "balances";
  const partnerID = Number(query.partner);
  const partner = Number.isInteger(partnerID) && partnerID > 0 && partnerID <= 2_147_483_647 ? partnerID : undefined;
  const page = query.page && /^[0-9]{1,4}$/.test(query.page) ? Number(query.page) : 0;
  let report: Report<Rows[View]> | null = null;
  try { report = await getDirectory("referrals", params(view, partner, page)); } catch { /* Show unavailable state. */ }
  return <>
    <header className="page-header"><div><h1>Реферальная программа</h1><p>Оплаты по приглашениям, комиссии и остатки к выплате.</p></div><Link className="button ghost" href="/partners">Партнёры</Link></header>
    <nav className="plan-actions" aria-label="Реферальный отчёт">
      {(Object.keys(headings) as View[]).map(tab => <Link key={tab} href={href(tab, partner)} aria-current={view === tab ? "page" : undefined} className={view === tab ? "button" : "button ghost"}>{headings[tab]}</Link>)}
      {partner && <Link href={href(view)} className="button ghost">Все партнёры</Link>}
    </nav>
    <section className="panel">
      <h2>{headings[view]}</h2>
      {!report ? <p role="alert" className="alert error">Отчёт бота временно недоступен.</p> : !report.rows.length ? <p>Записей пока нет.</p> :
        <div className="billing-list">{view === "balances" ? (report.rows as Balance[]).map(row => <BalanceRow key={`${row.partner.id}-${row.currency}`} row={row} />) :
          view === "payments" ? (report.rows as Payment[]).map(row => <PaymentRow key={`${row.channel}-${row.order_id}`} row={row} />) :
            (report.rows as Payout[]).map(row => <PayoutRow key={row.id} row={row} />)}</div>}
      {report && <nav className="plan-actions" aria-label="Страницы отчёта">
        {page > 0 && <Link className="button ghost" href={href(view, partner, page - 1)}>Назад</Link>}
        {(page + 1) * report.size < report.total && <Link className="button ghost" href={href(view, partner, page + 1)}>Далее</Link>}
      </nav>}
    </section>
  </>;
}
