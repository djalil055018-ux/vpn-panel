"use client";

import {useCallback, useEffect, useRef, useState} from "react";
import {ThemeSwitch} from "@/components/theme-switch";
import {PaukMark} from "@/components/ui/pauk-mark";
import {NavIcon, type NavIconName} from "@/components/ui/nav-icon";
import {SellerReportView, SellerPriceRow, sellerMoney} from "@/components/seller-parts";
import type {SellerShop, SellerPlan, SellerReport, SellerClientPage} from "@/lib/seller-types";

import {SellerChannels} from "@/components/seller-channels";
type Tab = "overview" | "clients" | "prices" | "sales" | "channels";
const sections: {id: Tab; label: string; icon: NavIconName; description: string}[] = [
  {id: "overview", label: "Обзор", icon: "dashboard", description: "Ваш магазин и последние продажи"},
  {id: "clients", label: "Клиенты", icon: "clients", description: "Подписки, сроки и устройства"},
  {id: "prices", label: "Тарифы и цены", icon: "settings", description: "Стоимость для ваших покупателей"},
  {id: "sales", label: "Продажи и баланс", icon: "billing", description: "Начисления, удержания и выплаты"},
  {id: "channels", label: "Бот и сайт", icon: "shield", description: "Название VPN, витрина и Telegram-бот"},
];
const date = (value: string | null) => value && Number.isFinite(Date.parse(value))
  ? new Date(value).toLocaleString("ru-RU", {timeZone: "Europe/Moscow"}) : "—";
const statuses: Record<string, string> = {CREDITED: "Начислено", REVERSED: "Возврат", ACTIVE: "Активна", EXPIRED: "Истекла", DISABLED: "Выключена", LIMITED: "Лимит трафика"};

async function api(path: string, method = "GET", data?: unknown, ownerShopId?: number, signal?: AbortSignal) {
  const prefix = ownerShopId ? `/partners/stores/${ownerShopId}/api/` : "/seller/api/";
  const response = await fetch(prefix + path, {method, signal, cache: "no-store", headers: {"Content-Type": "application/json", "X-Pauk-Seller": "1"}, ...(data === undefined ? {} : {body: JSON.stringify(data)})});
  const body = await response.json();
  if (!response.ok) throw Object.assign(new Error(body.error || "Не удалось получить данные"), {status: response.status});
  return body;
}

function Badge({value}: {value: string | null}) {
  const tone = value === "ACTIVE" || value === "CREDITED" ? "success" : value === "EXPIRED" || value === "REVERSED" ? "danger" : "warning";
  return <span className={`status ${tone}`}>{value ? statuses[value] || value : "Статус недоступен"}</span>;
}

function ClientDirectory({data}: {data: SellerClientPage}) {
  const [query, setQuery] = useState("");
  const clients = data.clients.filter(client => `${client.name} ${client.username || ""} ${client.telegram_id || client.email || "Сайт"}`.toLocaleLowerCase("ru").includes(query.trim().toLocaleLowerCase("ru")));
  return <section className="panel seller-directory"><div className="panel-header"><div><h2>Клиенты магазина <span className="inline-count">{data.total}</span></h2><p>Подписки, сроки и количество устройств</p></div><label className="seller-search"><NavIcon name="search" width={17} height={17}/><span className="seller-sr-only">Найти клиента на этой странице</span><input type="search" placeholder="Найти на странице" value={query} onChange={event => setQuery(event.target.value)}/></label></div>
    <div className="seller-table-wrap"><table className="seller-client-table"><caption className="seller-sr-only">Клиенты и подписки этого магазина</caption><thead><tr><th scope="col">Клиент</th><th scope="col">Подписка</th><th scope="col">Статус</th><th scope="col">Срок и устройства</th></tr></thead><tbody>{clients.map(client => (client.subscriptions.length ? client.subscriptions : [null]).map((account, index) => <tr key={`${client.id}-${account?.account_id || "empty"}`}>
      {index === 0 && <td rowSpan={Math.max(client.subscriptions.length, 1)}><div className="seller-person"><span className="client-avatar">{(client.name || client.username || "К").slice(0, 1).toUpperCase()}</span><div><strong>{client.name || client.username || "Клиент"}</strong><small>{client.username ? `@${client.username}` : client.telegram_id ? "Telegram" : "Сайт"}</small><small>{client.telegram_id || client.email}</small></div></div></td>}
      <td>{account ? <><strong>{account.name || "Подписка"}</strong>{account.traffic_limit_bytes != null && <small>Трафик: {new Intl.NumberFormat("ru-RU", {maximumFractionDigits: 2}).format((account.used_traffic_bytes || 0) / 1024 ** 3)} / {account.traffic_limit_bytes ? `${new Intl.NumberFormat("ru-RU", {maximumFractionDigits: 2}).format(account.traffic_limit_bytes / 1024 ** 3)} ГБ` : "без лимита"}</small>}</> : <span className="seller-muted">Подписок пока нет</span>}</td><td>{account ? <Badge value={account.status}/> : "—"}</td><td>{account ? <>{date(account.expires_at)} МСК<small>Устройств: {account.device_limit === 0 ? "без лимита" : account.device_limit ?? "—"}</small></> : "—"}</td>
    </tr>))}</tbody></table>{!clients.length && <div className="empty-state"><NavIcon name="clients" width={30} height={30}/><h3>{query ? "Клиент не найден на этой странице" : "Клиентов пока нет"}</h3><p>{query ? "Измените запрос или перейдите на другую страницу." : "Поделитесь ссылкой магазина с покупателями."}</p></div>}</div></section>;
}

export function SellerCabinet({slug, ownerShopId, embedded = false, openChannels = false}: {slug?: string; ownerShopId?: number; embedded?: boolean; openChannels?:boolean}) {
  const cabinetApi = useCallback((path: string, method = "GET", data?: unknown, signal?: AbortSignal) => api(path, method, data, ownerShopId, signal), [ownerShopId]);
  const [shop, setShop] = useState<SellerShop | null>(null), [ready, setReady] = useState(false), [error, setError] = useState(""), [message, setMessage] = useState("");
  const [login, setLogin] = useState<{id: string; bot_url: string; expires_at: string} | null>(null);
  const [busy, setBusy] = useState(false), [tab, setTab] = useState<Tab>(openChannels?"channels":"overview"), [page, setPage] = useState(0), [menu, setMenu] = useState(false), [copied, setCopied] = useState(false);
  const [channelReload,setChannelReload]=useState(0);
  const [clients, setClients] = useState<SellerClientPage | null>(null), [plans, setPlans] = useState<SellerPlan[]>([]), [report, setReport] = useState<SellerReport | null>(null);
  const request = useRef<AbortController | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    void cabinetApi(`session${slug ? `?slug=${encodeURIComponent(slug)}` : ""}`, "GET", undefined, controller.signal)
      .then(value => {if (!controller.signal.aborted) setShop(value.shop);})
      .catch(err => {if (!controller.signal.aborted && err.status !== 401) setError(err.message);})
      .finally(() => {if (!controller.signal.aborted) setReady(true);});
    return () => controller.abort();
  }, [slug, cabinetApi]);
  useEffect(() => {
    if (!login || shop) return;
    let active = true, checking = false;
    const controller = new AbortController();
    const timer = setInterval(async () => {
      if (checking || !active) return;
      if (Date.now() > Date.parse(login.expires_at)) {setError("Время входа истекло. Начните заново"); setLogin(null); return;}
      checking = true;
      try {const value = await cabinetApi("login/poll", "POST", {id: login.id}, controller.signal); if (!value.pending && active) {setShop(value.shop); setLogin(null); setError("");}}
      catch (err) {if (active) {setError((err as Error).message); setLogin(null);}}
      finally {checking = false;}
    }, 2500);
    return () => {active = false; controller.abort(); clearInterval(timer);};
  }, [login, shop, cabinetApi]);
  const refresh = useCallback(async (manual=false) => {
    if (!shop) return;
    request.current?.abort(); const controller = new AbortController(); request.current = controller;
    setBusy(true); setError("");
    try {
      if(tab==="channels"){if(manual)setChannelReload(i=>i+1);return;}
      if (tab === "overview") {
        const values = await Promise.allSettled([
          cabinetApi("clients?page=0", "GET", undefined, controller.signal),
          cabinetApi("sales?page=0", "GET", undefined, controller.signal),
          cabinetApi("session", "GET", undefined, controller.signal),
        ]);
        if (controller.signal.aborted) return;
        const currentShop = values[2].status === "fulfilled" ? values[2].value.shop : null;
        if (currentShop && currentShop.id !== shop.id) {
          setShop(null); setClients(null); setReport(null); setPlans([]); return;
        }
        if (shop.purchase_url !== currentShop?.purchase_url) {
          setShop({...shop, purchase_url: currentShop?.purchase_url}); setCopied(false);
        }
        setClients(values[0].status === "fulfilled" ? values[0].value : null); setReport(values[1].status === "fulfilled" ? values[1].value : null);
        const failure = values.find(value => value.status === "rejected"); if (failure?.status === "rejected") throw failure.reason;
      } else {
        const value = await cabinetApi(tab === "prices" ? "plans" : `${tab}?page=${page}`, "GET", undefined, controller.signal);
        if (controller.signal.aborted) return;
        if (tab === "clients") setClients(value); else if (tab === "prices") setPlans(value.plans); else setReport(value);
      }
    } catch (err) {
      if (!controller.signal.aborted) {setError((err as Error).message); if ((err as {status?: number}).status === 401) {setShop(null); setClients(null); setPlans([]); setReport(null);}}
    } finally {if (!controller.signal.aborted) setBusy(false);}
  }, [shop, tab, page, cabinetApi]);
  useEffect(() => {void refresh(); return () => request.current?.abort();}, [refresh]);
  async function begin() {setBusy(true); setError(""); try {setLogin(await cabinetApi("login/challenge", "POST", {slug: slug || null}));} catch (err) {setError((err as Error).message);} finally {setBusy(false);}}
  async function logout() {
    setBusy(true);
    try {await cabinetApi("logout", "POST", {}); request.current?.abort(); setShop(null); setClients(null); setPlans([]); setReport(null); setMessage(""); setError(""); setTab("overview"); setPage(0);}
    catch (err) {setError((err as Error).message);} finally {setBusy(false);}
  }
  async function save(plan: SellerPlan, rub: number, stars: number) {
    if (!Number.isSafeInteger(rub) || !Number.isSafeInteger(stars) || rub < 0 || stars < 0 || rub > 2147483647 || stars > 2147483646 || stars % 2) {setError("Рубли — целое число, Stars — чётное целое число. 0 отключает способ оплаты."); return;}
    setBusy(true); setError(""); setMessage("");
    try {const value = await cabinetApi(`plans/${plan.id}`, "PATCH", {price_rub: rub, price_stars: stars, version: plan.version}); setPlans(value.plans); setMessage(ownerShopId ? "Цена сохранена. Изменение записано как действие владельца панели." : "Цена сохранена для новых заказов. Созданные счета сохраняют прежние условия.");}
    catch (err) {setError((err as Error).message);} finally {setBusy(false);}
  }
  function navigate(next: Tab) {setTab(next); setPage(0); setMenu(false); setMessage(""); setError("");}
  if (!ready) return <div className="seller-loading" role="status"><PaukMark/><p>Загружаем кабинет…</p></div>;
  if (!shop && ownerShopId) return <section className="seller-card seller-login-error"><h1>Кабинет магазина</h1><p role="alert">{error || "Данные магазина временно недоступны"}</p><a className="button ghost" href="/partners/stores">Все магазины</a></section>;
  if (!shop) return <div className="login-screen seller-login-screen"><div className="login-story"><div className="brand"><span className="brand-mark"><PaukMark/></span><div className="brand-copy"><strong>PAUK<span className="brand-period">.</span></strong><span>Кабинет продавца</span></div></div><h2>Ваш магазин.<br/>Всё под контролем.</h2><p>Клиенты, подписки, свои цены и начисления — в одном кабинете.</p><div className="login-story-lines"><PaukMark/></div><p className="login-story-footer">Партнёрская программа PAUK · 50% от продаж</p></div>
    <div className="seller-login-side"><div className="seller-login-theme"><ThemeSwitch/></div><section className="login-card"><div className="login-mark"><PaukMark/></div><div><p className="eyebrow">ДОБРО ПОЖАЛОВАТЬ</p><h1>Кабинет продавца</h1><p>Войдите с Telegram-аккаунта, к которому привязан ваш магазин.</p></div>{error && <p className="seller-error" role="alert">{error}</p>}{login ? <><a className="button primary" href={login.bot_url} target="_blank" rel="noreferrer">Подтвердить в Telegram ↗</a><p role="status">Нажмите «Подтвердить вход» в боте и вернитесь в эту вкладку. Ждём подтверждения…</p><button className="button ghost" disabled={busy} onClick={() => void begin()}>Начать вход заново</button></> : <button className="button primary" disabled={busy} onClick={() => void begin()}>{busy ? "Подготовка входа…" : "Войти через Telegram"}</button>}</section></div></div>;
  const ownerMode = !!ownerShopId, current = sections.find(section => section.id === tab)!;
  const nav = <>{sections.map(section => <button type="button" key={section.id} className={`nav-item${tab === section.id ? " active" : ""}`} aria-current={tab === section.id ? "page" : undefined} onClick={() => navigate(section.id)}><span className="nav-icon"><NavIcon name={section.icon} width={19} height={19}/></span><span className="nav-label">{section.label}</span></button>)}</>;
  const buyerLink = <section className="seller-card seller-purchase"><div className="seller-card-heading"><div><p className="eyebrow">ВАШ МАГАЗИН</p><h2>Ссылка для покупателей</h2></div><NavIcon name="shield" width={24} height={24}/></div><p>Клиент выбирает ваш тариф и оплачивает подписку через бота.</p>
    {shop.purchase_url ? <div className="seller-copy"><a href={shop.purchase_url} target="_blank" rel="noreferrer">{shop.purchase_url}</a><button className="button ghost" type="button" onClick={async () => {try {await navigator.clipboard.writeText(shop.purchase_url!); setCopied(true);} catch {setMessage("Скопируйте ссылку магазина вручную.");}}}>{copied ? "Скопировано" : "Копировать"}</button></div> : <p className="seller-muted">Ссылка временно недоступна. Обновите кабинет позже.</p>}
    <div className="seller-revenue"><span><strong>50%</strong>{ownerMode ? "продавцу" : "ваша доля"}</span><span><strong>50%</strong>{ownerMode ? "вам" : "владельцу VPN"}</span><p>Оплата поступает владельцу VPN. Начисления появляются после выдачи подписки.</p></div></section>;
  const total = tab === "clients" ? clients?.total : report?.total, size = tab === "clients" ? clients?.size : report?.size;
  const rub = report?.balances.find(row => row.currency === "RUB"), stars = report?.balances.find(row => row.currency === "XTR");
  const content = <>
    {!embedded && <div className="workspace-toolbar"><span>Рабочее пространство <span aria-hidden="true">/</span> <strong>{shop.name}</strong></span><ThemeSwitch/></div>}
    <header className="page-header"><div><p className="eyebrow">{ownerMode ? "РЕЖИМ ВЛАДЕЛЬЦА" : "КАБИНЕТ ПРОДАВЦА"}</p><h1>{tab === "overview" ? shop.name : current.label}</h1><p>{ownerMode ? "Клиенты и расчёты магазина. Вы вошли как владелец панели." : "Ваши клиенты, подписки и доход от продаж"}</p></div><button className="button ghost" disabled={busy} onClick={() => void refresh(true)}><NavIcon name="recovery" width={16} height={16}/>{busy ? "Обновление…" : "Обновить"}</button></header>
    {embedded && <nav className="seller-tabs" aria-label="Разделы кабинета">{nav}</nav>}
    <div className="seller-feedback" aria-live="polite">{error && <p className="seller-error" role="alert">{error}</p>}{message && <p className="seller-ok" role="status">{message}</p>}</div>
    <div className="seller-view" aria-busy={busy}>{busy && <p className="seller-loading-note" role="status">Загружаем данные…</p>}
      {tab === "overview" && <><div className="metric-grid seller-metrics">{[
        {title: "Клиенты", value: clients?.total ?? "—", note: "Всего в вашем магазине", icon: "clients" as const},
        {title: "Продажи", value: report?.total ?? "—", note: "Оплаченные подписки", icon: "billing" as const},
        {title: "Доступно к выплате", value: report ? sellerMoney(rub?.available || 0, rub?.scale || 100, "RUB") : "—", note: stars ? `Stars: ${sellerMoney(stars.available, stars.scale, "XTR")}` : "После завершения удержания", icon: "activity" as const},
        {title: ownerMode ? "Доля продавца" : "Ваша доля", value: "50%", note: "От оплаченной суммы после скидки", icon: "shield" as const},
      ].map(metric => <article className="metric-card" key={metric.title}><div className="metric-top"><span>{metric.title}</span><NavIcon name={metric.icon} width={20} height={20}/></div><strong>{metric.value}</strong><small>{metric.note}</small></article>)}</div>
        <div className="seller-overview-grid">{buyerLink}<section className="panel seller-quick"><div className="panel-header"><h2>Управление магазином</h2></div>{sections.slice(1).map(section => <button type="button" className="quick-action" key={section.id} onClick={() => navigate(section.id)}><span className="quick-symbol"><NavIcon name={section.icon} width={19} height={19}/></span><span><strong>{section.label}</strong><small>{section.description}</small></span><span aria-hidden="true">↗</span></button>)}</section></div>
        <section className="panel seller-recent"><div className="panel-header"><div><h2>Последние продажи</h2><p>Последние оплаты покупателей вашего магазина</p></div><button className="seller-text-button" onClick={() => navigate("sales")}>Все продажи →</button></div>{report?.sales.length ? report.sales.slice(0, 5).map(sale => <div className="seller-recent-row" key={sale.id}><span className="client-avatar">{(sale.buyer?.name || "К").slice(0, 1).toUpperCase()}</span><div><strong>{sale.buyer?.name || "Клиент"}</strong><small>{sale.plan} · {sale.days} дн. · {date(sale.paid_at)} МСК</small></div><span className="seller-recent-amount">{sellerMoney(sale.seller, sale.scale, sale.currency)}<small>доля продавца</small></span><Badge value={sale.status}/></div>) : <div className="empty-state"><NavIcon name="billing" width={30} height={30}/><h3>{report ? "Продаж пока нет" : "Данные продаж временно недоступны"}</h3><p>{report ? "Поделитесь ссылкой магазина с первым покупателем." : "Попробуйте обновить кабинет."}</p></div>}</section></>}
      {tab === "channels" && <SellerChannels owner={ownerMode} reload={channelReload} api={cabinetApi} shopName={shop.name}/>}
      {tab === "clients" && clients?.page === page && <ClientDirectory key={page} data={clients}/>}
      {tab === "prices" && <><p className="seller-section-note">Установите свои цены для новых заказов. Сроки подписок и лимиты устройств сохраняются.</p><div className="seller-grid seller-prices">{plans.map(plan => <SellerPriceRow key={plan.id} plan={plan} busy={busy} ownerMode={ownerMode} onSave={(p, r, s) => void save(p, r, s)}/>)}</div>{!busy && !plans.length && !error && <section className="panel empty-state"><h3>Тарифов пока нет</h3><p>Владелец VPN ещё не добавил доступные тарифы.</p></section>}</>}
      {tab === "sales" && report?.page === page && <><SellerReportView report={report}/><p className="seller-section-note">{ownerMode ? <a href="/partners/referrals">Общий учёт и отметка выплат →</a> : "Выплаты и заявки доступны в разделе «Баланс и вознаграждения» бота."}</p></>}
      {(tab === "clients" || tab === "sales") && <nav className="seller-pager" aria-label="Страницы списка"><span>{total === undefined ? "" : `Всего: ${total}`}</span><div><button className="button ghost" disabled={busy || page === 0} onClick={() => setPage(page - 1)}>Назад</button><span>Страница {page + 1}</span><button className="button ghost" disabled={busy || total === undefined || size === undefined || (page + 1) * size >= total} onClick={() => setPage(page + 1)}>Далее</button></div></nav>}
    </div>
  </>;
  if (embedded) return <div className="seller-embedded">{content}</div>;
  return <div className="app-shell seller-workspace"><a className="seller-skip" href="#seller-content">К содержимому</a><aside className={`sidebar${menu ? " is-open" : ""}`}><div className="sidebar-heading"><a className="brand" href={shop.cabinet_url} aria-label={`${shop.name} — обзор`}><div className="brand-mark"><PaukMark/></div><div className="brand-copy"><strong>PAUK<span className="brand-period">.</span></strong><span>Кабинет продавца</span></div></a><button type="button" className="mobile-menu" aria-expanded={menu} aria-controls="seller-navigation" onClick={() => setMenu(!menu)}>{menu ? "Закрыть" : "Меню"}<span aria-hidden="true">{menu ? "×" : "☰"}</span></button></div>
    <nav id="seller-navigation" className="nav" aria-label="Навигация продавца"><div className="nav-group"><p className="nav-heading">Рабочее пространство</p>{nav}</div>{ownerMode && <div className="nav-group"><p className="nav-heading">Владелец панели</p><a className="nav-item" href="/partners/stores"><span className="nav-icon"><NavIcon name="dashboard" width={19} height={19}/></span><span>Все магазины</span></a></div>}</nav>
    <div className="sidebar-bottom"><div className="user-box"><span className="user-avatar">{shop.name.slice(0, 1).toUpperCase()}</span><div className="user-copy"><strong>{shop.name}</strong><span>{ownerMode ? "Владелец панели" : "Продавец"}</span></div></div>{ownerMode ? <a className="sidebar-signout" href="/dashboard">Вернуться в панель</a> : <button type="button" className="sidebar-signout" disabled={busy} onClick={() => void logout()}>Выйти из аккаунта</button>}</div>
  </aside><main className="content seller-content" id="seller-content">{content}</main></div>;
}
