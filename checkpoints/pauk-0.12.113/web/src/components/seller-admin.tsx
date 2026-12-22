"use client";
import {useActionState} from "react";
import {createSellerShop,changeSellerStatus} from "@/app/seller-admin-actions";
import {SellerReportView,sellerMoney} from "@/components/seller-cabinet";
import type {SellerShop,SellerPlan,SellerReport} from "@/lib/seller-types";

export function CreateSellerShop() {
  const [state, action, pending] = useActionState(createSellerShop, {});
  return <section className="panel shop-setup" aria-labelledby="create-seller-title">
    <h2 id="create-seller-title">Добавить магазин продавца</h2>
    <p>Сначала продавец должен запустить вашего Telegram-бота. Оплата поступает вам, продавцу начисляется 50% от каждой продажи.</p>
    <form action={action} className="portal-form shop-setup-form" aria-busy={pending}>
      <label>Telegram ID продавца
        <input name="telegram_id" inputMode="numeric" autoComplete="off" maxLength={16} required
          pattern="[1-9][0-9]{0,15}" placeholder="Числовой ID" />
      </label>
      <label>Название магазина
        <input name="name" autoComplete="off" required minLength={2} maxLength={64} placeholder="От 2 до 64 символов" />
      </label>
      <button className="button ghost" type="submit" disabled={pending}>
        {pending ? "Создаём кабинет…" : "Создать кабинет"}
      </button>
    </form>
    {state.message && <p role="status" className={state.ok ? "plan-feedback" : "plan-feedback error"}>{state.message}</p>}
  </section>;
}

export function SellerAdminDetails({shop,plans,report}:{shop:SellerShop;plans:SellerPlan[];report:SellerReport}){
 const [state,action,pending]=useActionState(changeSellerStatus,{}),active=["ACTIVE","APPROVED"].includes(shop.status);
 if(shop.status==="ARCHIVED")return <section className="panel portal-card">
   <h2>Расчёты продавца</h2>
   <div className="seller-shell" style={{padding:0}}><SellerReportView report={report}/></div>
   <p><a href="/partners/referrals">Общий баланс, история выплат и «Отметить выплату» →</a></p>
 </section>;
 return <section className="panel"><h2>Кабинет и расчёты продавца</h2><p><a href={`/partners/stores/${shop.id}/cabinet`}>Управлять кабинетом продавца →</a> · вход под вашей учётной записью владельца, без Telegram продавца.</p>{active&&shop.purchase_url&&<p>Ссылка магазина для покупателей: <a href={shop.purchase_url} target="_blank" rel="noreferrer">{shop.purchase_url}</a></p>}<p>Вся сумма поступает вам. Доли новых продаж: вам 50%, продавцу 50%. Прежние реферальные начисления и выплаты сохранены в общем балансе.</p><form action={action}><input type="hidden" name="profile" value={shop.id}/><input type="hidden" name="status" value={active?"SUSPENDED":"ACTIVE"}/><button className="button ghost" disabled={pending}>{active?"Приостановить магазин":"Включить магазин"}</button></form>{state.message&&<p role="status">{state.message}</p>}<h3>Цены продавца</h3><div className="table-wrap"><table><thead><tr><th>Тариф / срок</th><th>Цена</th><th>Вам 50%</th><th>Продавцу 50%</th></tr></thead><tbody>{plans.map(p=><tr key={p.id}><td>{p.name} · {p.days} дн.<small>{p.devices||"Без лимита"} устройств</small></td><td>{sellerMoney(p.rub*100,100,"RUB")} / {p.stars} ★</td><td>{sellerMoney(p.rub*50,100,"RUB")} / {p.stars%2===0?p.stars/2:"Цена Stars требует изменения"} ★</td><td>{sellerMoney(p.rub*50,100,"RUB")} / {p.stars%2===0?p.stars/2:"—"} ★</td></tr>)}</tbody></table></div><div className="seller-shell" style={{padding:0}}><SellerReportView report={report}/></div><p><a href="/partners/referrals">Общий баланс, история выплат и «Отметить выплату» →</a></p></section>;
}
