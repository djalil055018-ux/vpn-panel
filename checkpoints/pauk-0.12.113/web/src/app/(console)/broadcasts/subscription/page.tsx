import Link from "next/link";
import { notFound } from "next/navigation";
import { requireSession } from "@/lib/auth";
import { getDirectory } from "@/lib/store-directory";
import { BroadcastRefresh } from "@/components/broadcast-refresh";
import { SubscriptionReminderForm } from "@/components/subscription-reminder-form";
import { randomUUID } from "node:crypto";

const tabs = { all: "Все получатели", sent: "Уже получили", waiting: "При следующем запуске" } as const;
type Status = keyof typeof tabs;
const migrations = { all: "Все адреса", current: "Новая ссылка", legacy: "Старая ссылка", both: "Оба адреса", unknown: "Нет данных" } as const;
type Migration = keyof typeof migrations;
type Transition = { status: Exclude<Migration, "all"> | "unavailable"; current_at: string | null; legacy_at: string | null };
type Report = {
  broadcast_id: number;
  text: string;
  created_at: string;
  updated_at: string;
  summary: { total: number; sent: number; waiting: number; other: number };
  migration: { available: boolean; started_at: string | null; summary: Record<Exclude<Migration,"all">, number> | null };
  reminders: { eligible: number; active: boolean; text: string; latest: {
    id: string; status: string; total: number; counts: Record<string, number>; created_at: string; completed_at: string | null; error: string | null;
  } | null };
  total: number;
  page: number;
  size: number;
  recipients: {
    id: number; telegram_id: string; username: string | null; name: string;
    status: "sent" | "waiting" | "other"; sent_at: string | null; reason: string | null;
    migration: Transition;
  }[];
};

function date(value: string | null) {
  if (!value || !Number.isFinite(Date.parse(value))) return "—";
  return new Intl.DateTimeFormat("ru-RU", { timeZone: "Europe/Moscow", dateStyle: "short", timeStyle: "medium" }).format(new Date(value));
}

function href(status: Status, page = 0, migration: Migration = "all") {
  return "/broadcasts/subscription?" + new URLSearchParams({ status, migration, page: String(page) });
}

function reason(value: string | null) {
  if (value === "CHAT_NOT_FOUND") return "Бот пока не может написать в этот чат";
  if (value === "BOT_UNAVAILABLE_FOR_RECIPIENT") return "Бот заблокирован пользователем или чат недоступен";
  if (value === "RATE_LIMIT") return "Telegram временно ограничил отправку";
  if (value === "TELEGRAM_REJECTED_MESSAGE") return "Telegram отклонил отправку";
  return value ? "Предыдущая отправка не подтверждена" : "Ожидает отправки";
}

export const dynamic = "force-dynamic";

export default async function SubscriptionBroadcastPage({ searchParams }: { searchParams: Promise<{ status?: string; migration?: string; page?: string }> }) {
  if ((await requireSession()).role !== "owner") notFound();
  const currentOrigin = process.env.VPN_PLATFORM_SUBSCRIPTION_URL || process.env.VPN_PLATFORM_PUBLIC_URL;
  let currentHost = "новый адрес";
  try { currentHost = new URL(currentOrigin || "").host || currentHost; } catch {}
  const query = await searchParams;
  const status: Status = query.status === "sent" || query.status === "waiting" ? query.status : "all";
  const migration: Migration = query.migration === "current" || query.migration === "legacy" || query.migration === "both" || query.migration === "unknown" ? query.migration : "all";
  const page = query.page && /^[0-9]{1,4}$/.test(query.page) ? Number(query.page) : 0;
  let report: Report | null = null;
  try { report = await getDirectory("subscription-notice", new URLSearchParams({ status, migration, page: String(page) })); }
  catch { /* Keep an unavailable report distinct from an empty audience. */ }

  return <div className="broadcast-report">
    <header className="page-header"><div><h1>Рассылка о новой подписке</h1>
      <p>Переход клиентов на новый адрес подписки. Статистика обновляется каждые 15 секунд.</p>
    </div><BroadcastRefresh /></header>
    {!report ? <section className="panel"><p role="alert" className="alert error">Статистика бота временно недоступна. Повторите обновление.</p></section> : <>
      <div className="metric-grid">
        <Link className="metric-card" href={href("all",0,migration)}><span>Всего получателей</span><strong>{report.summary.total}</strong><small>Рассылка №{report.broadcast_id}</small></Link>
        <Link className="metric-card" href={href("sent",0,migration)}><span>Уже получили</span><strong>{report.summary.sent}</strong><small>Telegram подтвердил отправку</small></Link>
        <Link className="metric-card" href={href("waiting",0,migration)}><span>При следующем запуске</span><strong>{report.summary.waiting}</strong><small>Ожидают повторной отправки</small></Link>
        {report.summary.other > 0 && <article className="metric-card"><span>В обработке</span><strong>{report.summary.other}</strong></article>}
      </div>
      <section className="panel">
        <h2>Переход на {currentHost}</h2>
        {report.migration.available && report.migration.summary ? <>
          <div className="metric-grid migration-metric-grid">
            {(["current","legacy","both","unknown"] as const).map(item => <Link className="metric-card" key={item} href={href(status,0,item)}>
              <span>{migrations[item]}</span><strong>{report.migration.summary?.[item]}</strong>
            </Link>)}
          </div>
          <p>Учёт с {date(report.migration.started_at)} МСК. Переход подтверждает успешное обновление профилей в приложении.</p>
          <p>«Новая ссылка» — последнее обновление через {currentHost}. «Оба адреса» — у клиента есть переход, но одна из его подписок позднее обновлялась по старой ссылке. Даты обоих обновлений показаны в таблице.</p>
        </> : <p role="status" className="alert error">Учёт переходов временно недоступен. Статистика доставки уведомлений доступна ниже.</p>}
      </section>
      <section className="panel">
        <h2>Напомнить о старой ссылке</h2>
        <p>Получатели — клиенты этой рассылки со статусом «Старая ссылка». Клиенты с обновлениями через {currentHost}, включая «Оба адреса», исключены. Статус проверяется повторно перед отправкой.</p>
        <SubscriptionReminderForm requestID={randomUUID()} eligible={report.reminders.eligible} available={report.migration.available} active={report.reminders.active} />
        <p>Доступно к отправке: {report.migration.available ? report.reminders.eligible : "учёт недоступен"}. После успешного напоминания повтор возможен, если клиент снова обновит подписку по старой ссылке.</p>
        <details><summary>Текст напоминания</summary><p style={{ whiteSpace: "pre-wrap" }}>{report.reminders.text}</p></details>
        {report.reminders.latest && <div role="status">
          <p>{report.reminders.latest.status === "COMPLETED" ? "Последнее напоминание завершено" : report.reminders.latest.status === "WAITING_ACTIVITY" ? "Ожидаем доступности учёта переходов" : "Напоминание в очереди или отправляется"} · {date(report.reminders.latest.created_at)} МСК</p>
          <p>Отправлено: {report.reminders.latest.counts.SENT || 0} · Пропущено после проверки: {report.reminders.latest.counts.SKIPPED || 0} · Ошибки доставки: {report.reminders.latest.counts.FAILED || 0} · Не подтверждено: {report.reminders.latest.counts.UNCONFIRMED || 0} · В очереди: {(report.reminders.latest.counts.PENDING || 0) + (report.reminders.latest.counts.SENDING || 0)}</p>
        </div>}
      </section>
      <section className="panel">
        <h2>Текст уведомления</h2><p style={{ whiteSpace: "pre-wrap" }}>{report.text}</p>
        <p>Создано {date(report.created_at)} · Данные на {date(report.updated_at)} МСК</p>
        <p>Ожидающие получат уведомление при нажатии «Запустить» или команде /start в боте. Для уже получивших повторная отправка отключена.</p>
      </section>
      <section className="panel">
        <h2>Получатели</h2>
        <nav className="plan-actions" aria-label="Статус доставки">
          {(Object.keys(tabs) as Status[]).map(tab => <Link key={tab} href={href(tab,0,migration)}
            aria-current={status === tab ? "page" : undefined} className={status === tab ? "button" : "button ghost"}>{tabs[tab]}</Link>)}
        </nav>
        {report.migration.available && <nav className="plan-actions" aria-label="Адрес подписки">
          {(Object.keys(migrations) as Migration[]).map(item => <Link key={item} href={href(status,0,item)} aria-current={migration === item ? "page" : undefined}
            className={migration === item ? "button" : "button ghost"}>{migrations[item]}</Link>)}
        </nav>}
        {report.recipients.length ? <div className="table-wrap"><table>
          <thead><tr><th>Клиент</th><th>Telegram ID</th><th>Уведомление</th><th>Отправлено, МСК</th><th>Переход</th><th>Новый адрес, МСК</th><th>Старый адрес, МСК</th><th>Последняя попытка</th></tr></thead>
          <tbody>{report.recipients.map(person => <tr key={person.id}>
            <td>{person.name || (person.username ? `@${person.username}` : "Без имени")}
              {person.name && person.username && <div className="muted">@{person.username}</div>}</td>
            <td><code>{person.telegram_id}</code></td>
            <td>{person.status === "sent" ? "Получено" : person.status === "waiting" ? "При следующем запуске" : "В обработке"}</td>
            <td>{person.status === "sent" ? date(person.sent_at) : "—"}</td>
            <td>{person.migration.status === "unavailable" ? "Недоступно" : migrations[person.migration.status]}</td>
            <td>{date(person.migration.current_at)}</td><td>{date(person.migration.legacy_at)}</td>
            <td>{person.status === "sent" ? "Успешно" : person.status === "waiting" ? reason(person.reason) : "Отправляется"}</td>
          </tr>)}</tbody>
        </table></div> : <p>Получателей с таким статусом на этой странице нет.</p>}
        <nav className="plan-actions" aria-label="Страницы получателей">
          {page > 0 && <Link className="button ghost" href={href(status, page - 1,migration)}>Назад</Link>}
          <span>Страница {page + 1} · Получателей: {report.total}</span>
          {(page + 1) * report.size < report.total && <Link className="button ghost" href={href(status, page + 1,migration)}>Далее</Link>}
        </nav>
      </section>
    </>}
  </div>;
}
