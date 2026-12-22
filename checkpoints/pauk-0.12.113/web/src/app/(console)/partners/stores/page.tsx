import Link from "next/link";
import {sellerAdminRequest} from "@/lib/seller-admin";
import {CreateSellerShop,SellerAdminDetails} from "@/components/seller-admin";
import { ArchiveShop } from "@/components/partner-retirement";
import "@/app/seller/seller.css";
import { notFound } from "next/navigation";
import { requireSession } from "@/lib/auth";
import { getStoreDirectory, type StoreDirectory } from "@/lib/store-directory";

const statuses: Record<string, string> = {
  ACTIVE: "Активен", ENABLED: "Активна", APPROVED: "Одобрен", PENDING: "На проверке",
  SUSPENDED: "Приостановлен", REJECTED: "Отклонён", DISABLED: "Отключена",
  EXPIRED: "Истекла", LIMITED: "Лимит исчерпан", ARCHIVED: "В архиве",
};

function date(value: string | null) {
  if (!value || !Number.isFinite(Date.parse(value))) return "—";
  return new Intl.DateTimeFormat("ru-RU", { timeZone: "Europe/Moscow" }).format(new Date(value));
}

function directoryURL(store: number | null, page = 0, archived = false) {
  const query = new URLSearchParams();
  if (store !== null) query.set("store", String(store));
  else if (archived) query.set("archive", "1");
  if (page > 0) query.set("page", String(page));
  return "/partners/stores" + (query.size ? "?" + query : "");
}

export const dynamic = "force-dynamic";

export default async function StoresPage({ searchParams }: { searchParams: Promise<{ store?: string; page?: string; archive?: string }> }) {
  if ((await requireSession()).role !== "owner") notFound();
  const query = await searchParams;
  const store = query.store && /^[1-9][0-9]{0,9}$/.test(query.store) && Number(query.store) <= 2_147_483_647 ? Number(query.store) : null;
  const page = query.page && /^[0-9]{1,5}$/.test(query.page) ? Number(query.page) : 0;
  const archive = !store && query.archive === "1";
  const [data, details]: [StoreDirectory | null, Awaited<ReturnType<typeof sellerAdminRequest>> | null] = await Promise.all([
    getStoreDirectory(store, page, archive).catch(() => null),
    store ? sellerAdminRequest(store, undefined, false, page).catch(() => null) : null,
  ]);
  const archived = data?.shop?.status === "ARCHIVED" || details?.shop.status === "ARCHIVED";
  const shop = data?.shop || details?.shop;
  const shops = data?.shops?.filter(item => (item.status === "ARCHIVED") === archive);
  return <>
    <header className="page-header">
      <div><h1>{shop?.name || (archive ? "Архив магазинов" : "Магазины Telegram")}</h1>
        <p>{shop ? `№ ${shop.id} · ${archived ? "В архиве" : statuses[shop.status] || shop.status}${data ? " · Клиентов — " + data.total : ""}` :
          archive ? "Сохранённые клиенты, подписки и расчёты закрытых магазинов." : "Партнёрские магазины, клиенты и подписки."}</p>
      </div>
      <div className="plan-actions">
        {!store && <Link className="button ghost" href={directoryURL(null, 0, !archive)}>{archive ? "Магазины Telegram" : "Архив"}</Link>}
        <Link className="button ghost" href={store ? directoryURL(null, 0, archived) : "/partners"}>{store ? (archived ? "Архив" : "Все магазины") : "Партнёры"}</Link>
      </div>
    </header>
    {!store && !archive && <CreateSellerShop/>}
    {archived && <p role="status" className="alert">Магазин в архиве. Вход продавца и новые продажи закрыты. Подписки и история выплат сохранены.</p>}
    {details && (!archived || details.shop.status === "ARCHIVED") && <SellerAdminDetails key={details.shop.id} {...details}/>}
    {store&&!details&&<p className="alert error">Расчёты продавца временно недоступны.</p>}
    {shop && !archived && <section className="panel portal-card"><ArchiveShop key={shop.id} shop={shop} /></section>}
    <section className="panel">
      {!data ? <p role="alert" className="alert error">Данные бота временно недоступны.</p> : data.shop ? <>
        {data.clients?.length ? <div className="billing-list">{data.clients.map(client => <article className="billing-item" key={client.id}>
          <h3>{client.name || (client.username ? `@${client.username}` : client.telegram_id ? `Telegram ${client.telegram_id}` : "Покупатель с сайта")}</h3>
          <p>{client.username ? `@${client.username} · ` : ""}{client.telegram_id ? `Telegram ID ${client.telegram_id}` : client.email || "Покупатель с сайта"}{client.referred_at ? ` · Пришёл ${date(client.referred_at)}` : ""}</p>
          {client.subscriptions.length ? <ul>{client.subscriptions.map(subscription => <li key={subscription.account_id}>
            <strong>{subscription.name || `Подписка №${subscription.account_id}`}</strong>
            {" · "}{subscription.status ? (statuses[subscription.status] || subscription.status) : "Статус недоступен"}
            {" · Срок до "}{date(subscription.expires_at)}
            {" · Устройства "}{subscription.device_limit === 0 ? "без лимита" : (subscription.device_limit ?? "—")}
          </li>)}</ul> : <p>У магазина нет подписок этого клиента.</p>}
        </article>)}</div> : <p>На этой странице нет клиентов.</p>}
      </> : shops?.length ? <div className="billing-list shop-directory">{shops.map(shop => {
        const active = ["ACTIVE", "APPROVED"].includes(shop.status);
        const decision = !archive && (shop.bot_status === "REQUESTED" || shop.bot_status === "PENDING");
        const cabinet = `/partners/stores/${shop.id}/cabinet`;
        const channels = `${cabinet}?section=channels`;
        return <article className="billing-item shop-entry" key={shop.id}>
          <header>
            <div className="shop-entry-title">
              <h3><Link href={directoryURL(shop.id)}>{shop.name}</Link></h3>
              <span className={`status ${active ? "success" : "neutral"}`}>{statuses[shop.status] || shop.status}</span>
            </div>
            {decision && <Link href={channels} className="status warning shop-decision"
              title={shop.bot_status === "PENDING" ? "Сверить имя бота и принять решение" : "Рассмотреть заявку продавца"}>
              Заявка на бота <span aria-hidden="true">→</span>
            </Link>}
          </header>
          <p className="shop-entry-info">
            <span>Владелец <strong>{shop.owner_username ? `@${shop.owner_username} · ` : ""}{shop.owner_id || "—"}</strong></span>
            <span>Клиентов <strong>{shop.client_count ?? 0}</strong></span>
          </p>
          <div className="shop-entry-actions">
            <div className="plan-actions">
              <Link href={directoryURL(shop.id)} className="button ghost">{archive ? "Клиенты и расчёты" : "Клиенты, цены и расчёты"}</Link>
              {!archive && <Link href={cabinet} className="button ghost">Кабинет продавца</Link>}
              {active && <Link href={channels} className="button ghost">Бот и сайт</Link>}
            </div>
            {!archive && <ArchiveShop shop={shop}/>}
          </div>
        </article>;
      })}</div> : <p className="shop-directory-empty">На этой странице нет магазинов.</p>}
      {data && (page > 0 || data.size < data.total) && <nav className="plan-actions shop-directory-pages" aria-label="Страницы">
        {page > 0 && <Link className="button ghost" href={directoryURL(store, page - 1, archive)}>Назад</Link>}
        {(page + 1) * data.size < data.total && <Link className="button ghost" href={directoryURL(store, page + 1, archive)}>Далее</Link>}
      </nav>}
    </section>
  </>;
}
