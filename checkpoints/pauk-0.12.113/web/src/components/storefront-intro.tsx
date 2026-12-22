import type { Storefront } from "@/lib/storefront";
import { days, deviceLabel, money } from "@/components/customer-commerce";

export function StoreBadge({ name }: { name: string }) {
  return <span aria-hidden="true" className="store-badge">{Array.from(name.trim())[0]?.toLocaleUpperCase("ru")}</span>;
}

export function StorefrontIntro({ store, selected, onSelect }: {
  store: Storefront; selected: number; onSelect: (id: number) => void;
}) {
  return <div className="store-intro">
    <p className="subscription-kicker">ПОДПИСКА VPN</p>
    <h1>{store.name}</h1>
    <p className="store-description">{store.description || "Выберите срок подключения. После оплаты ссылка на подписку появится в вашем кабинете."}</p>
    <h2>Выберите тариф</h2>
    <div className="store-offers">
      {store.plans.map(plan => <a key={plan.id} className="store-offer" href="#shop-account"
        onClick={() => onSelect(plan.id)} aria-current={plan.id === selected ? "true" : undefined}>
        <span className="store-radio" aria-hidden="true" />
        <span className="store-offer-title"><strong>{plan.name}</strong>
          <small>{days(plan.days)} · {plan.devices ? deviceLabel(plan.devices) : "Без лимита устройств"} · {plan.traffic_gb ? `${plan.traffic_gb} ГБ` : "Безлимитный трафик"}</small>
        </span>
        <strong className="store-amount">{money(plan.rub)}</strong>
      </a>)}
      {!store.plans.length && <p>Пока нет доступных тарифов. Войдите, чтобы открыть действующие подписки.</p>}
    </div>
    <p className="customer-note">Оплата через ЮMoney. Перед оплатой вы сможете проверить тариф и сумму заказа.</p>
  </div>;
}
