import Link from "next/link";
import {sellerAdminRequest} from "@/lib/seller-admin";
import {CreateSellerShop,SellerAdminDetails} from "@/components/seller-admin";
import "@/app/seller/seller.css";
import { notFound } from "next/navigation";
import { requireSession } from "@/lib/auth";
import { getStoreDirectory, type StoreDirectory } from "@/lib/store-directory";

const statuses: Record<string, string> = {
  ACTIVE: "Активен", ENABLED: "Активна", APPROVED: "Одобрен", PENDING: "На проверке",
  SUSPENDED: "Приостановлен", REJECTED: "Отклонён", DISABLED: "Отключена",
  EXPIRED: "Истекла", LIMITED: "Лимит исчерпан",
};

function date(value: string | null) {
  if (!value || !Number.isFinite(Date.parse(value))) return "—";
  return new Intl.DateTimeFormat("ru-RU", { timeZone: "Europe/Moscow" }).format(new Date(value));
}

function directoryURL(store: number | null, page = 0) {
  const query = new URLSearchParams();
  if (store !== null) query.set("store", String(store));
  if (page > 0) query.set("page", String(page));
  return "/partners/stores" + (query.size ? "?" + query : "");
}

export const dynamic = "force-dynamic";

export default async function StoresPage({ searchParams }: { searchParams: Promise<{ store?: string; page?: string }> }) {
  if ((await requireSession()).role !== "owner") notFound();
  const query = await searchParams;
  const store = query.store && /^[1-9][0-9]{0,9}$/.test(query.store) && Number(query.store) <= 2_147_483_647 ? Number(query.store) : null;
  const page = query.page && /^[0-9]{1,5}$/.test(query.page) ? Number(query.page) : 0;
  let data: StoreDirectory | null = null;
  try { data = await getStoreDirectory(store, page); } catch { /* Show the unavailable state. */ }

  let details: Awaited<ReturnType<typeof sellerAdminRequest>> | null=null;
  if(store)try{details=await sellerAdminRequest(store,undefined,false,page);}catch{}
  return <>
    <header className="page-header">
      <div><h1>{data?.shop?.name || "Магазины Telegram"}</h1><p>{data?.shop ? `${statuses[data.shop.status] || data.shop.status} · Клиентов: ${data.total}` : "Партнёрские магазины, клиенты и подписки."}</p></div>
      <Link className="button ghost" href={store ? directoryURL(null) : "/partners"}>{store ? "Все магазины" : "Партнёры"}</Link>
    </header>
    {!store&&<CreateSellerShop/>}
    {details&&<SellerAdminDetails {...details}/>}
    {store&&!details&&<p className="alert error">Расчёты продавца временно недоступны.</p>}
    <section className="panel">
      {!data ? <p role="alert" className="alert error">Данные бота временно недоступны.</p> : data.shop ? <>
        {data.clients?.length ? <div className="billing-list">{data.clients.map(client => <article className="billing-item" key={client.id}>
          <h3>{client.name || (client.username ? `@${client.username}` : `Telegram ${client.telegram_id}`)}</h3>
          <p>{client.username ? `@${client.username} · ` : ""} Telegram ID {client.telegram_id}{client.referred_at ? ` · Пришёл ${date(client.referred_at)}` : ""}</p>
          {client.subscriptions.length ? <ul>{client.subscriptions.map(subscription => <li key={subscription.account_id}>
            <strong>{subscription.name || `Подписка №${subscription.account_id}`}</strong>
            {" · "}{subscription.status ? (statuses[subscription.status] || subscription.status) : "Статус недоступен"}
            {" · Срок до "}{date(subscription.expires_at)}
            {" · Устройства "}{subscription.device_limit === 0 ? "без лимита" : (subscription.device_limit ?? "—")}
          </li>)}</ul> : <p>У магазина нет подписок этого клиента.</p>}
        </article>)}</div> : <p>На этой странице нет клиентов.</p>}
      </> : data.shops?.length ? <div className="billing-list">{data.shops.map(shop => <article className="billing-item" key={shop.id}>
        <h3><Link href={directoryURL(shop.id)}>{shop.name}</Link></h3>
        <p>{statuses[shop.status] || shop.status} · Клиентов: {shop.client_count ?? 0}</p>
        <p>Владелец {shop.owner_username ? `@${shop.owner_username} · ` : ""}{shop.owner_id || "—"}</p>
        <Link href={directoryURL(shop.id)} className="button ghost">Клиенты, цены и расчёты</Link>
        {" · "}<Link href={`/partners/stores/${shop.id}/cabinet`} className="button ghost">Кабинет продавца</Link>
      </article>)}</div> : <p>На этой странице нет магазинов.</p>}
      {data && <nav className="plan-actions" aria-label="Страницы">
        {page > 0 && <Link className="button ghost" href={directoryURL(store, page - 1)}>Назад</Link>}
        {(page + 1) * data.size < data.total && <Link className="button ghost" href={directoryURL(store, page + 1)}>Далее</Link>}
      </nav>}
    </section>
  </>;
}
