"use client";
import {useEffect,useState} from "react";
import type {SellerPlan,SellerReport} from "@/lib/seller-types";

export const sellerMoney=(minor:number,scale:number,currency:string)=>`${new Intl.NumberFormat("ru-RU",{maximumFractionDigits:2}).format(minor/scale)} ${currency==="XTR"?"★":"₽"}`;
const date=(s:string|null)=>s&&Number.isFinite(Date.parse(s))?new Date(s).toLocaleString("ru-RU",{timeZone:"Europe/Moscow"}):"—";
const status:Record<string,string>={CREDITED:"Начислено",REVERSED:"Возврат",ACTIVE:"Активна",EXPIRED:"Истекла",DISABLED:"Выключена",LIMITED:"Лимит трафика"};
export function SellerReportView({report}:{report:SellerReport}){
  return <>{!!report.pending_accounting&&<p className="seller-error" role="status">Покупок в ожидании начисления: {report.pending_accounting}. Учёт будет восстановлен автоматически; повторная оплата не нужна.</p>}<div className="seller-grid">{report.balances.map(row=><article className="seller-card" key={row.currency}><h3>{row.currency==="XTR"?"Telegram Stars":"Рубли"}</h3><p>Доступно к выплате</p><div className="seller-money">{sellerMoney(row.available,row.scale,row.currency)}</div><p>Начислено: {sellerMoney(row.earned,row.scale,row.currency)}<br/>На удержании: {sellerMoney(row.held,row.scale,row.currency)}<br/>Выплачено: {sellerMoney(row.paid,row.scale,row.currency)}<br/>В заявках: {sellerMoney(row.reserved,row.scale,row.currency)}</p></article>)}</div>
    <div className="seller-card"><h3>Продажи и начисления</h3><p className="seller-note">Доли считаются от полной оплаченной суммы после скидки. Начисление появляется после оплаты и выдачи подписки. Срок удержания указан в продаже; возвраты снимают начисление.</p><div className="seller-table-wrap"><table><thead><tr><th>Клиент / тариф</th><th>Оплачено</th><th>Владельцу 50%</th><th>Продавцу 50%</th><th>Статус / доступно</th></tr></thead><tbody>{report.sales.map(sale=><tr key={sale.id}><td>{sale.buyer?.name||"Клиент"}<small>{sale.buyer?.username?`@${sale.buyer.username} · `:""}{sale.buyer?.telegram_id}</small><small>{sale.plan} · {sale.days} дн.</small><small>{date(sale.paid_at)} МСК</small></td><td>{sellerMoney(sale.gross,sale.scale,sale.currency)}</td><td>{sellerMoney(sale.owner,sale.scale,sale.currency)}</td><td>{sellerMoney(sale.seller,sale.scale,sale.currency)}</td><td>{status[sale.status]||sale.status}<small>{date(sale.available_at)} МСК</small></td></tr>)}</tbody></table>{!report.sales.length&&<p>Оплаченных продаж пока нет.</p>}</div></div></>;
}

export function SellerPriceRow({plan,onSave,busy,ownerMode=false}:{plan:SellerPlan;onSave:(plan:SellerPlan,rub:number,stars:number)=>void;busy:boolean;ownerMode?:boolean}){
  const [rub,setRub]=useState(String(plan.rub)),[stars,setStars]=useState(String(plan.stars));
  useEffect(()=>{setRub(String(plan.rub));setStars(String(plan.stars));},[plan.rub,plan.stars,plan.version]);
  return <form className="seller-card" onSubmit={event=>{event.preventDefault();onSave(plan,Number(rub),Number(stars));}}><h3>{plan.name}</h3><p>{plan.days} дней · {plan.devices||"Без лимита"} устройств · {plan.traffic_gb?`${plan.traffic_gb} ГБ`:"Трафик без лимита"}</p>{plan.description&&<p>{plan.description}</p>}<label>Цена для клиента, ₽<input required type="number" min="0" max="2147483647" step="1" value={rub} onChange={e=>setRub(e.target.value)}/></label><small>{ownerMode?"Продавцу":"Вам"} {sellerMoney(Number(rub)*50,100,"RUB")} · {ownerMode?"вам":"владельцу"} столько же</small><label>Цена для клиента, Stars<input required type="number" min="0" max="2147483646" step="2" value={stars} onChange={e=>setStars(e.target.value)}/></label><small>{ownerMode?"Продавцу":"Вам"} {Number(stars)%2===0?`${Number(stars)/2} ★`:"нужна чётная цена"} · {ownerMode?"вам":"владельцу"} столько же</small><p className="seller-note">0 отключает покупку этим способом. Срок, трафик и устройства определяет владелец.</p><button className="button primary" disabled={busy}>Сохранить цену</button></form>;
}



