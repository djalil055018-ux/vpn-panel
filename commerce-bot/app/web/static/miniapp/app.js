(() => {
  "use strict";

  const tg = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;
  const preview = new URLSearchParams(window.location.search).get("preview") === "1";
  const screen = document.getElementById("screen");
  const toast = document.getElementById("toast");
  const nav = document.querySelector(".bottom-nav");
  const state = {
    initData: tg && tg.initData ? tg.initData : "",
    data: null,
    route: new URLSearchParams(window.location.search).get("screen") || "home",
    serverFilter: "all",
    selectedNode: "",
    period: "all",
    toastTimer: null,
    busy: false,
  };

  const DEMO = {
    profile: { name: "Алексей", username: "alexey", language: "ru", trial_used: false },
    subscriptions: [{
      id: 1, name: "PAUK VPN", status: "ACTIVE", expires_at: "2026-12-08T00:00:00Z",
      used_traffic_bytes: 2952790016, traffic_limit_bytes: 53687091200, device_limit: 5,
      devices: [
        { model: "iPhone 15 Pro", platform: "iOS", os_version: "18" },
        { model: "MacBook Pro", platform: "macOS", os_version: "15" },
        { model: "Windows PC", platform: "Windows", os_version: "11" },
      ],
    }],
    plans: [
      { id: 1, name: "STANDARD", description: "Базовая свобода", days: 30, rub: 299, stars: 0, devices: 3, traffic_gb: 0 },
      { id: 2, name: "PRO", description: "Максимальные возможности", days: 180, rub: 1490, stars: 0, devices: 5, traffic_gb: 0 },
      { id: 3, name: "FAMILY", description: "Для всей семьи", days: 360, rub: 2790, stars: 0, devices: 10, traffic_gb: 0 },
    ],
    nodes: [
      { uuid: "demo-de", name: "Германия · Frankfurt", country_code: "DE", connected: true, tags: [] },
      { uuid: "demo-nl", name: "Нидерланды · Amsterdam", country_code: "NL", connected: true, tags: ["streaming"] },
      { uuid: "demo-us", name: "США · New York", country_code: "US", connected: true, tags: [] },
      { uuid: "demo-gb", name: "Великобритания · London", country_code: "GB", connected: true, tags: ["streaming"] },
      { uuid: "demo-fr", name: "Франция · Paris", country_code: "FR", connected: false, tags: [] },
      { uuid: "demo-tr", name: "Турция · Istanbul", country_code: "TR", connected: true, tags: [] },
      { uuid: "demo-sg", name: "Сингапур · Singapore", country_code: "SG", connected: true, tags: [] },
    ],
    favorites: ["demo-de", "demo-nl"],
    favorite_counts: { "demo-de": 31, "demo-nl": 19, "demo-us": 8 },
    features: { trial_available: false, support_url: "" },
  };

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (char) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[char]);
  }

  function money(value) {
    const amount = Number(value);
    if (!Number.isFinite(amount)) return "—";
    return `${new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 0 }).format(amount)} ₽`;
  }

  function prettyDate(value) {
    if (!value) return "не указана";
    const date = new Date(value);
    if (!Number.isFinite(date.getTime())) return "не указана";
    return new Intl.DateTimeFormat("ru-RU", { day: "numeric", month: "short", year: "numeric" }).format(date);
  }

  function traffic(value) {
    const bytes = Number(value);
    if (!Number.isFinite(bytes) || bytes < 0) return "—";
    const gb = bytes / (1024 ** 3);
    return `${new Intl.NumberFormat("ru-RU", { maximumFractionDigits: gb < 10 ? 1 : 0 }).format(gb)} ГБ`;
  }

  function countryFlag(code) {
    const upper = String(code || "").toUpperCase();
    if (/^[A-Z]{2}$/.test(upper)) {
      return String.fromCodePoint(...[...upper].map((char) => 0x1f1e6 + char.charCodeAt(0) - 65));
    }
    return "🌐";
  }

  function activeSubscriptions() {
    return (state.data.subscriptions || []).filter((item) => ["ACTIVE", "LIMITED"].includes(String(item.status).toUpperCase()));
  }

  function showToast(message) {
    toast.textContent = message;
    toast.classList.add("visible");
    window.clearTimeout(state.toastTimer);
    state.toastTimer = window.setTimeout(() => toast.classList.remove("visible"), 2600);
  }

  function setPage(title, subtitle, eyebrow = "PAUK VPN · ЛИЧНЫЙ КАБИНЕТ") {
    return `<header class="page-head"><span class="eyebrow">${esc(eyebrow)}</span><h1>${title}</h1><p>${esc(subtitle)}</p></header>`;
  }

  function actionButton(label, action, extraClass = "primary-button") {
    return `<button class="${extraClass}" type="button" data-action="${esc(action)}">${esc(label)} <span aria-hidden="true">›</span></button>`;
  }

  function routeButton(title, subtitle, symbol, route) {
    return `<button class="quick-card" type="button" data-route="${esc(route)}"><span class="quick-icon">${symbol}</span><span class="quick-copy"><b>${esc(title)}</b><small>${esc(subtitle)}</small></span></button>`;
  }

  function renderHome() {
    const subscriptions = activeSubscriptions();
    const connectedCount = (state.data.nodes || []).filter((item) => item.connected).length;
    const deviceCount = subscriptions.reduce((total, item) => total + (item.devices || []).length, 0);
    const statusLabel = subscriptions.length ? "ПОДПИСКА АКТИВНА" : "АККАУНТ PAUK VPN";
    return `${setPage("Свобода <span>всегда рядом</span>", "Официальный бот PAUK — подключение, серверы, тарифы и управление устройствами.", "SECURE · PRIVATE · BORDERLESS")}
      <section class="hero-panel home-hero">
        <span class="eyebrow"><span class="status-dot"></span>${statusLabel}</span>
        <h2>Больше<br><span>чем VPN</span></h2>
        <p>Открытый интернет. Ваши устройства и подписка — в одном месте.</p>
        ${actionButton(subscriptions.length ? "Открыть подписку" : "Подключиться", "connect")}
      </section>
      <div class="quick-grid">
        ${routeButton("Серверы", `${connectedCount} доступны`, "◎", "servers")}
        ${routeButton("Тарифы", "Выберите свой план", "♕", "tariffs")}
        ${routeButton("Мои устройства", `${deviceCount} подключено`, "▣", "devices")}
        ${routeButton("Мой профиль", "Подписка и помощь", "♙", "profile")}
      </div>
      <div class="info-card"><div><div class="info-label">ПРИВАТНОСТЬ</div><div class="info-value">Ваши данные под защитой</div></div><span class="info-icon">♢</span></div>
      <div class="quote-card"><span class="quote-mark">“</span>Открытый интернет — это не привилегия. Это право. <span class="lime">PAUK</span></div>`;
  }

  function isStreaming(node) {
    const tags = Array.isArray(node.tags) ? node.tags : [];
    const labels = tags.map((tag) => String(tag).toLowerCase()).concat(String(node.name || "").toLowerCase());
    return labels.some((item) => ["stream", "youtube", "netflix", "video", "стрим"].some((marker) => item.includes(marker)));
  }

  function visibleNodes() {
    const nodes = state.data.nodes || [];
    const favorites = new Set(state.data.favorites || []);
    if (state.serverFilter === "favorites") return nodes.filter((node) => favorites.has(node.uuid));
    if (state.serverFilter === "popular") return nodes.filter((node) => Number(state.data.favorite_counts?.[node.uuid] || 0) > 0)
      .sort((a, b) => Number(state.data.favorite_counts?.[b.uuid] || 0) - Number(state.data.favorite_counts?.[a.uuid] || 0));
    if (state.serverFilter === "streaming") return nodes.filter(isStreaming);
    return nodes;
  }

  function renderServerDetails(node) {
    const online = Boolean(node.connected);
    const tags = Array.isArray(node.tags) ? node.tags : [];
    return `${setPage("Сервер <span>PAUK</span>", "Информация о выбранной локации.", "PAUK VPN · ЛОКАЦИЯ")}
      <section class="detail-card server-detail"><span class="flag detail-flag">${countryFlag(node.country_code)}</span><span class="status-chip ${online ? "" : "offline-chip"}"><span class="status-dot"></span>${online ? "Узел доступен" : "Узел недоступен"}</span><h2>${esc(node.name || "VPN-сервер")}</h2><p>Статус узла: <b>${online ? "онлайн" : "оффлайн"}</b></p>
        ${tags.length ? `<p>Метки панели: ${tags.map((tag) => `<span class="tag-chip">${esc(tag)}</span>`).join(" ")}</p>` : ""}
        <p>Локацию можно выбрать в VPN-приложении после добавления ссылки подписки.</p>
        ${actionButton("Открыть подписку", "subscriptions")}
        <button class="secondary-button" type="button" data-back-servers="1">К списку серверов</button>
      </section>`;
  }

  function renderServers() {
    const selected = (state.data.nodes || []).find((node) => node.uuid === state.selectedNode);
    if (selected) return renderServerDetails(selected);
    const filters = [["all", "Все"], ["popular", "Популярные"], ["streaming", "Стриминг"], ["favorites", "Избранное"]];
    const tabs = filters.map(([key, label]) => `<button type="button" class="filter-tab ${state.serverFilter === key ? "active" : ""}" data-filter="${key}">${label}</button>`).join("");
    const nodes = visibleNodes();
    const favoriteSet = new Set(state.data.favorites || []);
    const cards = nodes.map((node) => {
      const favorite = favoriteSet.has(node.uuid);
      const online = Boolean(node.connected);
      const tags = Array.isArray(node.tags) ? node.tags : [];
      return `<article class="node-card">
        <button class="node-open" type="button" data-node="${esc(node.uuid)}"><span class="flag">${countryFlag(node.country_code)}</span>
        <span class="node-copy"><b>${esc(node.name || "VPN-сервер")}</b><small>${esc(node.country_code || "Локация")} · ${online ? "Узел доступен" : "Узел недоступен"}${tags.length ? ` · ${esc(tags.slice(0, 1).join(""))}` : ""}</small></span></button>
        <span class="node-status ${online ? "" : "offline"}"><span class="status-dot"></span>${online ? "Онлайн" : "Оффлайн"}</span>
        <button class="favorite-button ${favorite ? "active" : ""}" type="button" data-favorite="${esc(node.uuid)}" aria-label="${favorite ? "Убрать из избранного" : "Добавить в избранное"}">${favorite ? "★" : "☆"}</button>
      </article>`;
    }).join("");
    let emptyText = "";
    if (!nodes.length && state.serverFilter === "favorites") emptyText = "Сохранённых локаций пока нет. Нажмите ☆ рядом с сервером во вкладке «Все».";
    else if (!nodes.length && state.serverFilter === "popular") emptyText = "Пока нет статистики популярных локаций. Добавьте серверы в избранное.";
    else if (!nodes.length && state.serverFilter === "streaming") emptyText = "Серверы для стриминга пока не отмечены. Посмотрите доступные локации во вкладке «Все».";
    else if (!nodes.length) emptyText = "Список серверов временно недоступен. Попробуйте обновить позже.";
    return `${setPage("Выберите <span>сервер</span>", "Доступные локации с актуальным статусом узлов.", "PAUK VPN · ЛОКАЦИИ")}
      <div class="filter-tabs">${tabs}</div>
      <div class="section-label">Список серверов <small>${nodes.length} локаций</small></div>
      <div class="node-list">${cards || `<div class="empty-card">${esc(emptyText)}</div>`}</div>
      <div class="sticky-action">${actionButton("Подключиться", "connect")}</div>`;
  }

  function planMatchesPeriod(plan) {
    const days = Number(plan.days || 0);
    if (state.period === "month") return days <= 45;
    if (state.period === "six") return days >= 150 && days <= 240;
    if (state.period === "year") return days >= 330;
    return true;
  }

  function renderPlans() {
    const periods = [["month", "1 месяц"], ["six", "6 месяцев"], ["year", "12 месяцев"], ["all", "Все"]];
    const tabs = periods.map(([key, label]) => `<button type="button" class="period-tab ${state.period === key ? "active" : ""}" data-period="${key}">${label}</button>`).join("");
    const plans = (state.data.plans || []).filter(planMatchesPeriod);
    const cards = plans.map((plan, index) => {
      const days = Number(plan.days || 0);
      const months = Math.max(1, days / 30);
      const perMonth = Number(plan.rub || 0) / months;
      const features = [
        plan.devices ? `До ${plan.devices} устройств` : "Подключение устройств",
        plan.traffic_gb ? `${plan.traffic_gb} ГБ трафика` : "Высокая скорость и стабильность",
        days >= 150 ? "Гибкая подписка" : "Доступ к серверам PAUK",
      ];
      const featured = String(plan.name || "").toUpperCase().includes("PRO") || (!plans.some((item) => String(item.name || "").toUpperCase().includes("PRO")) && index === 1);
      return `<article class="plan-card ${featured ? "featured" : ""}">
        ${featured ? `<span class="plan-badge">Популярный выбор</span>` : ""}
        <div class="plan-top"><div><h2>${esc(plan.name || "Тариф PAUK")}</h2><p class="plan-desc">${esc(plan.description || "Свобода в интернете")}</p></div><div class="plan-price">${money(plan.rub)}<small>${days ? `за ${days} дней` : "тариф"}</small></div></div>
        <ul class="plan-features">${features.map((feature) => `<li>${esc(feature)}</li>`).join("")}</ul>
        <div class="plan-savings">≈ ${money(perMonth)} / месяц</div>
        ${actionButton("Выбрать тариф", "tariffs", "primary-button plan-cta")}
      </article>`;
    }).join("");
    return `${setPage("Подберите <span>тариф</span>", "Гибкие планы для одного устройства или всей семьи.", "PAUK VPN · ПОДПИСКА")}
      <div class="period-tabs">${tabs}</div>
      <div class="plan-list">${cards || `<div class="empty-card">Для этого периода сейчас нет активных тарифов.<br><button class="inline-link" type="button" data-period="all">Показать все тарифы</button></div>`}</div>
      <p class="subtle-note">Оплата и активация продолжатся в защищённом чате PAUK VPN.</p>`;
  }

  function renderDevices() {
    const subscriptions = state.data.subscriptions || [];
    const devices = subscriptions.flatMap((subscription) => (subscription.devices || []).map((device) => ({ ...device, subscription })));
    const cards = devices.map((device, index) => {
      const model = device.model || device.platform || "Устройство";
      const symbol = /iphone|ipad/i.test(model) ? "▯" : /android/i.test(model) ? "◉" : /windows|mac|pc|book/i.test(model) ? "▣" : "▯";
      return `<article class="device-card"><div class="device-card-head"><span class="device-symbol">${symbol}</span><span class="device-copy"><b>${esc(model)}</b><small>${esc(device.platform || "Устройство PAUK VPN")}${device.os_version ? ` · ${esc(device.os_version)}` : ""}</small></span><span class="status-chip">Активно</span></div></article>`;
    }).join("");
    const maxLimit = subscriptions.map((item) => Number(item.device_limit)).filter((value) => Number.isFinite(value) && value > 0).reduce((a, b) => Math.max(a, b), 0);
    return `${setPage("Мои <span>устройства</span>", "Управляйте подключениями и проверяйте активные устройства.", "PAUK VPN · МОИ УСТРОЙСТВА")}
      <div class="info-card"><div><div class="info-label">ПОДКЛЮЧЕНО</div><div class="info-value">${devices.length}${maxLimit ? ` из ${maxLimit}` : " устройств"}</div></div><span class="info-icon">▣</span></div>
      <div class="section-label">Список устройств <small>${devices.length}</small></div>
      <div class="device-list">${cards || `<div class="empty-card">Пока нет подключённых устройств.<br>Добавьте ссылку подписки в VPN-приложение.</div>`}</div>
      ${actionButton("Управлять устройствами", "devices")}
      <p class="subtle-note">Удаление или перевыпуск ключа выполняется с подтверждением в чате.</p>`;
  }

  function renderSubscriptions() {
    const subscriptions = state.data.subscriptions || [];
    if (!subscriptions.length) return `<div class="empty-card">У вас пока нет активной VPN-подписки.<br>${actionButton("Выбрать тариф", "tariffs")}</div>`;
    return subscriptions.map((item) => {
      const status = String(item.status || "UNKNOWN").toUpperCase();
      const active = status === "ACTIVE" || status === "LIMITED";
      const used = Number(item.used_traffic_bytes);
      const limit = Number(item.traffic_limit_bytes);
      const hasTraffic = Number.isFinite(used) && Number.isFinite(limit) && limit > 0;
      const percent = hasTraffic ? Math.max(0, Math.min(100, (used / limit) * 100)) : 0;
      return `<article class="subscription-card">
        <div class="subscription-head"><div><div class="info-label">VPN-ПОДПИСКА</div><div class="info-value">${esc(item.name || "PAUK VPN")}</div></div><span class="status-chip"><span class="status-dot"></span>${active ? "Активна" : "Не активна"}</span></div>
        <div class="facts-grid"><div class="fact"><small>Действует до</small><b>${esc(prettyDate(item.expires_at))}</b></div><div class="fact"><small>Устройства</small><b>${(item.devices || []).length}${item.device_limit ? ` / ${esc(item.device_limit)}` : ""}</b></div></div>
        ${hasTraffic ? `<div class="traffic-row"><div class="section-label">Использовано <small>${traffic(used)} из ${traffic(limit)}</small></div><div class="traffic-track"><span style="width:${percent.toFixed(1)}%"></span></div></div>` : ""}
      </article>`;
    }).join("");
  }

  function renderProfile() {
    const user = state.data.profile || {};
    const name = user.name || "Пользователь PAUK";
    const username = user.username ? `@${user.username}` : "Официальный аккаунт";
    const subscriptions = activeSubscriptions();
    const status = subscriptions.length ? `Активна до ${prettyDate(subscriptions[0].expires_at)}` : "Подписка не активна";
    const initial = [...String(name).trim()][0] || "P";
    const languageNames = { ru: "Русский", en: "English", uk: "Українська", de: "Deutsch" };
    const languageCode = String(user.language || "ru").toLowerCase().split("-")[0];
    const language = languageNames[languageCode] || languageCode.toUpperCase();
    const trialAvailable = Boolean(state.data.features?.trial_available);
    const trialUsed = Boolean(user.trial_used);
    return `${setPage("Мой <span>профиль</span>", "Личная информация, статус подписки и помощь.", "PAUK VPN · АККАУНТ")}
      <section class="profile-card"><div class="profile-person"><span class="avatar">${esc(initial.toUpperCase())}</span><div><h2>${esc(name)}</h2><small>${esc(username)}</small></div><span class="pro-badge">PAUK</span></div>
        <div class="profile-row"><span class="row-icon">▣</span><span class="row-copy">Подписка<small>${esc(status)}</small></span></div>
        <button type="button" class="profile-row" data-route="devices"><span class="row-icon">♙</span><span class="row-copy">Мои устройства<small>${state.data.subscriptions.reduce((total, item) => total + (item.devices || []).length, 0)} подключено</small></span><span class="chevron">›</span></button>
        <button type="button" class="profile-row" data-route="tariffs"><span class="row-icon">♕</span><span class="row-copy">Тарифы и оплата<small>Продлить или выбрать план</small></span><span class="chevron">›</span></button>
        ${trialAvailable ? `<button type="button" class="profile-row" data-action="trial"><span class="row-icon">✦</span><span class="row-copy">Пробный период<small>Доступен для вашего аккаунта</small></span><span class="chevron">›</span></button>` : `<div class="profile-row"><span class="row-icon">✦</span><span class="row-copy">Пробный период<small>${trialUsed ? "Уже использован" : "Сейчас недоступен"}</small></span></div>`}
        <div class="profile-row"><span class="row-icon">文</span><span class="row-copy">Язык<small>${esc(language)}</small></span></div>
        <button type="button" class="profile-row" data-route="faq"><span class="row-icon">?</span><span class="row-copy">FAQ — частые вопросы<small>Ответы и помощь</small></span><span class="chevron">›</span></button>
        <button type="button" class="profile-row" data-action="support"><span class="row-icon">⌕</span><span class="row-copy">Поддержка<small>Написать команде PAUK</small></span><span class="chevron">›</span></button>
      </section>
      ${renderSubscriptions()}
      <div class="quote-card"><span class="quote-mark">“</span>Ваши данные под защитой. <span class="lime">Без границ. Без лишнего.</span></div>`;
  }

  function renderSupport() {
    const supportUrl = String(state.data.features?.support_url || "").trim();
    return `${setPage("Поддержка <span>PAUK</span>", "Поможем с подключением, оплатой и настройкой VPN.", "PAUK VPN · НА СВЯЗИ")}
      <section class="detail-card"><span class="eyebrow">ПОДДЕРЖКА 24/7</span><h2>Мы рядом, если нужна помощь</h2><p>Опишите вопрос оператору. Действие откроется в защищённом чате PAUK VPN.</p>${actionButton("Написать в поддержку", "support")}</section>
      ${supportUrl.startsWith("https://") ? `<a class="secondary-link" href="${esc(supportUrl)}" target="_blank" rel="noopener noreferrer">Открыть страницу поддержки <span>↗</span></a>` : ""}
      <div class="section-label">Быстрые ответы</div>
      <button class="profile-row" type="button" data-route="faq"><span class="row-icon">?</span><span class="row-copy">Открыть FAQ<small>Подключение и тарифы</small></span><span class="chevron">›</span></button>`;
  }

  function renderFaq() {
    const faqs = [
      ["Как подключиться к VPN?", "Выберите тариф, оплатите его в чате PAUK VPN, затем откройте ссылку подписки в VPN-приложении на своём устройстве."],
      ["Как выбрать сервер?", "Список показывает доступные локации и состояние узлов. Выбор сервера выполняется в VPN-приложении после добавления ссылки подписки."],
      ["Сколько устройств можно подключить?", "Лимит зависит от вашего тарифа. Текущие устройства и доступный лимит можно посмотреть в разделе «Мои устройства»."],
      ["Как продлить подписку?", "Откройте «Тарифы и оплата» в профиле или выберите тариф. Бот покажет доступные варианты и способы оплаты."],
      ["Где получить помощь?", "Нажмите «Поддержка» в профиле. Бот откроет чат с командой PAUK VPN."],
    ];
    return `${setPage("Частые <span>вопросы</span>", "Короткие ответы о работе PAUK VPN.", "PAUK VPN · FAQ")}
      ${faqs.map(([question, answer]) => `<details class="faq-card"><summary>${esc(question)}</summary><p>${esc(answer)}</p></details>`).join("")}
      ${actionButton("Написать в поддержку", "support")}`;
  }

  const renderers = { home: renderHome, servers: renderServers, tariffs: renderPlans, devices: renderDevices, profile: renderProfile, support: renderSupport, faq: renderFaq };

  function render() {
    const route = renderers[state.route] ? state.route : "home";
    state.route = route;
    screen.innerHTML = renderers[route]();
    document.querySelectorAll(".nav-item").forEach((item) => {
      const selected = item.dataset.route === route || (route === "support" || route === "faq") && item.dataset.route === "profile";
      item.classList.toggle("active", selected);
      item.setAttribute("aria-current", selected ? "page" : "false");
    });
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function navigate(route) {
    if (!renderers[route]) return;
    state.route = route;
    render();
  }

  async function toggleFavorite(uuid, button) {
    if (preview) {
      const favorites = new Set(state.data.favorites || []);
      if (favorites.has(uuid)) favorites.delete(uuid); else favorites.add(uuid);
      state.data.favorites = [...favorites];
      render();
      showToast(favorites.has(uuid) ? "Добавлено в избранное" : "Удалено из избранного");
      return;
    }
    if (!state.initData || !uuid || button.disabled) return;
    button.disabled = true;
    const favorite = !(state.data.favorites || []).includes(uuid);
    try {
      const response = await fetch("/api/telegram-miniapp/favorite", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ init_data: state.initData, node_uuid: uuid, favorite }),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || "Не удалось обновить избранное");
      const favorites = new Set(state.data.favorites || []);
      if (favorite) favorites.add(uuid); else favorites.delete(uuid);
      state.data.favorites = [...favorites];
      if (favorite) state.data.favorite_counts[uuid] = Number(state.data.favorite_counts?.[uuid] || 0) + 1;
      else state.data.favorite_counts[uuid] = Math.max(0, Number(state.data.favorite_counts?.[uuid] || 0) - 1);
      render();
      showToast(favorite ? "Добавлено в избранное" : "Удалено из избранного");
    } catch (error) {
      button.disabled = false;
      showToast(error.message || "Не удалось обновить избранное");
    }
  }

  const actionCopy = {
    connect: "Открываю подключение в боте…", servers: "Открываю выбор сервера…", tariffs: "Открываю тарифы в боте…",
    devices: "Открываю управление устройствами…", profile: "Открываю профиль в боте…", support: "Открываю поддержку…",
    faq: "Открываю FAQ в боте…", subscriptions: "Открываю ваши подписки…", trial: "Открываю пробный период…",
  };

  async function sendAction(action, button) {
    if (!Object.prototype.hasOwnProperty.call(actionCopy, action) || state.busy) return;
    if (preview) {
      showToast(`Демо: ${actionCopy[action]}`);
      return;
    }
    if (!state.initData) {
      showToast("Откройте PAUK Mini App из меню бота");
      return;
    }
    state.busy = true;
    if (button) button.disabled = true;
    try { if (tg?.HapticFeedback) tg.HapticFeedback.impactOccurred("light"); } catch (_error) { /* Haptics are optional. */ }
    try {
      const response = await fetch("/api/telegram-miniapp/action", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ init_data: state.initData, action }),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || "Не удалось открыть действие");
      if (tg) tg.close();
      else showToast(actionCopy[action]);
    } catch (error) {
      state.busy = false;
      if (button) button.disabled = false;
      showToast(error.message || "Не удалось связаться с ботом");
    }
  }

  screen.addEventListener("click", (event) => {
    const target = event.target.closest("button");
    if (!target) return;
    if (target.dataset.reload) { window.location.reload(); return; }
    if (target.dataset.route) navigate(target.dataset.route);
    else if (target.dataset.filter) { state.serverFilter = target.dataset.filter; render(); }
    else if (target.dataset.period) { state.period = target.dataset.period; render(); }
    else if (target.dataset.favorite) toggleFavorite(target.dataset.favorite, target);
    else if (target.dataset.node) { state.selectedNode = target.dataset.node; render(); }
    else if (target.dataset.backServers) { state.selectedNode = ""; render(); }
    else if (target.dataset.action) sendAction(target.dataset.action, target);
  });

  nav.addEventListener("click", (event) => {
    const button = event.target.closest("[data-route]");
    if (button) navigate(button.dataset.route);
  });

  function showFatal(message) {
    screen.innerHTML = `<div class="empty-card fatal-card"><span class="eyebrow">PAUK VPN</span><h2>Откройте приложение из Telegram</h2><p>${esc(message)}</p><button class="secondary-button" type="button" data-reload="1">Попробовать снова</button></div>`;
    nav.hidden = true;
  }

  async function loadData() {
    if (preview) {
      document.body.classList.add("is-preview");
      state.data = DEMO;
      document.getElementById("connection-label").textContent = "ПРЕДПРОСМОТР ДИЗАЙНА";
      render();
      return;
    }
    if (!tg || !state.initData) {
      showFatal("Для проверки аккаунта откройте PAUK VPN кнопкой внутри чата бота.");
      return;
    }
    try {
      const response = await fetch("/api/telegram-miniapp/overview", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ init_data: state.initData }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Не удалось загрузить профиль PAUK VPN");
      state.data = data;
      render();
    } catch (error) {
      showFatal(error.message || "Проверьте подключение и откройте приложение ещё раз.");
    }
  }

  if (tg) {
    try {
      tg.ready();
      tg.expand();
      if (tg.setHeaderColor) tg.setHeaderColor("#090b09");
      if (tg.setBackgroundColor) tg.setBackgroundColor("#090b09");
    } catch (_error) { /* Continue with the regular web view. */ }
  }

  loadData();
})();
