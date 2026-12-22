"use client";

import {useEffect, useRef, useState, type FormEvent} from "react";
import {NavIcon} from "@/components/ui/nav-icon";

type Status = "NONE"|"REQUESTED"|"PENDING"|"ACTIVE"|"REJECTED"|"DISCONNECTED";
type Channel = {
  slug:string; site_url:string; site_enabled:boolean; can_edit:boolean;
  name:string; accent:string; description:string; status:Status;
  username:string|null; version:number; reviewed_at:string|null;
};
type Request = (path:string,method?:string,body?:unknown,signal?:AbortSignal)=>Promise<Channel>;
type Decision = "reject"|"disconnect";
const labels:Record<Status,string> = {
  NONE:"Не подключён", REQUESTED:"Заявка продавца", PENDING:"Ждёт решения",
  ACTIVE:"Одобрен", REJECTED:"Отказано", DISCONNECTED:"Отключён",
};
const names:Record<string,string> = {
  publish:"Оформление и настройки сайта сохранены.",
  request:"Заявка отправлена владельцу. Передайте ему токен отдельно.",
  submit:"Бот проверен. Сверьте имя перед подтверждением.",
  approve:"Подключение одобрено. Бот запустится автоматически.",
  reject:"Заявка отклонена. Токен удалён из настроек магазина.",
  disconnect:"Бот отключён. Клиенты и подписки сохранены.",
};

export function SellerChannels({owner,api,reload,shopName}:{owner:boolean;api:Request;reload:number;shopName:string}){
  const [data,setData]=useState<Channel|null>(null);
  const [error,setError]=useState(""), [note,setNote]=useState("");
  const [busy,setBusy]=useState(false), [decision,setDecision]=useState<Decision|null>(null);
  const [name,setName]=useState(""), [description,setDescription]=useState("");
  const [accent,setAccent]=useState("#36DEC1"), [visible,setVisible]=useState(false);
  const [handle,setHandle]=useState("");
  const secret=useRef<HTMLInputElement>(null);
  const pending=useRef(false);
  const refresh=useRef(0);

  function apply(value:Channel){
    setData(value);setName(value.name);setDescription(value.description);
    setAccent(value.accent);setVisible(value.site_enabled);
    setHandle("");setDecision(null);
  }
  useEffect(()=>{
    if(pending.current)return;
    const controller=new AbortController();
    const id=++refresh.current;
    setError("");setNote("");setBusy(true);
    if(secret.current)secret.current.value="";
    void api("channels","GET",undefined,controller.signal).then(result=>{
      if(!controller.signal.aborted&&id===refresh.current)apply(result);
    }).catch(err=>{if(!controller.signal.aborted)setError(err.message);})
      .finally(()=>{if(!controller.signal.aborted&&id===refresh.current)setBusy(false);});
    return ()=>controller.abort();
  },[api,reload]);

  async function change(action:string, fields:Record<string,unknown>={}){
    if(!data||pending.current||busy||!data.can_edit)return;
    pending.current=true;
    ++refresh.current;
    setBusy(true);setError("");setNote("");
    try{
      const updated=await api("channels","PATCH",{version:data.version,action,...fields});
      if(action==="publish")apply(updated);
      else {setData(updated);setDecision(null);setHandle("");}
      setNote(names[action]);
    }catch(err){setError((err as Error).message);}
    finally{pending.current=false;setBusy(false);}
  }
  function submitToken(event:FormEvent){
    event.preventDefault();
    if(!secret.current)return;
    const token=secret.current.value.trim();
    secret.current.value="";
    if(token)void change("submit",{token});
  }
  if(!data)return <section className="seller-card" role="status">{error||"Загружаем настройки магазина…"}</section>;
  const canStart=["NONE","REJECTED","DISCONNECTED"].includes(data.status);
  const ready=!!data.username&&data.status==="ACTIVE";
  const locked=busy||!data.can_edit;
  return <div className="sc-wrap" aria-busy={busy}>
    <div aria-live="polite">
      {error&&<p role="alert" className="seller-error">{error}</p>}
      {note&&<p role="status" className="seller-ok">{note}</p>}
      {!data.can_edit&&<p className="seller-section-note">Магазин неактивен. Продажи и изменение настроек недоступны.</p>}
    </div>
    <div className="sc-grid">
      <section className="seller-card sc-channel">
        <header><span className="sc-symbol"><NavIcon name="shield" width={21} height={21}/></span>
          <div><h2>Telegram-бот</h2><p>{shopName}</p></div>
          <span className={`status ${ready?"success":"warning"}`}>{labels[data.status]}</span>
        </header>
        {data.username&&<div className="sc-identity">
          <span className="client-avatar">{data.username[0].toUpperCase()}</span>
          <div><strong>@{data.username}</strong><small>{ready?"Бот магазина":"Бот продавца"}</small></div>
          {ready&&<a href={`https://t.me/${data.username}`} target="_blank" rel="noreferrer">Открыть ↗</a>}
        </div>}
        {owner?<>
          {(canStart||data.status==="REQUESTED")&&<form onSubmit={submitToken} autoComplete="off">
            <p>Продавец создаёт бота в BotFather и передаёт вам токен. Проверка покажет имя бота. Для запуска понадобится ваше подтверждение.</p>
            <label>Токен от BotFather
              <input ref={secret} type="password" required autoComplete="new-password" spellCheck={false} autoCapitalize="none" maxLength={128} disabled={locked} placeholder="Вставьте токен продавца"/>
            </label>
            <div className="sc-actions">
              <button type="submit" className="button primary" disabled={locked}>Проверить бота</button>
              {data.status==="REQUESTED"&&<button type="button" className="button ghost" disabled={locked} onClick={()=>setDecision("reject")}>Отказать</button>}
            </div>
          </form>}
          {data.status==="PENDING"&&<div className="sc-resolution">
            <strong>Подключить @{data.username} к магазину «{shopName}»?</strong>
            <p>До решения бот выключен. Только продавец этого магазина сможет открыть его меню управления.</p>
            <div className="sc-actions">
              <button type="button" className="button primary" disabled={locked||!!decision} onClick={()=>void change("approve")}>Подтвердить</button>
              <button type="button" className="button ghost" disabled={locked} onClick={()=>setDecision("reject")}>Отказать</button>
            </div>
          </div>}
          {ready&&<div className="sc-actions"><button className="button ghost" disabled={locked} onClick={()=>setDecision("disconnect")}>Отключить бота</button></div>}
          {decision&&<div role="group" aria-label="Подтверждение решения" className="sc-resolution">
            <strong>{decision==="reject"?"Отказать в подключении":"Отключить"} @{data.username}?</strong>
            <p>Токен будет удалён из настроек магазина. Доступ клиентов к подпискам сохранится.</p>
            <div className="sc-actions">
              <button className="button ghost sc-danger" disabled={locked} onClick={()=>void change(decision)}>{decision==="reject"?"Отклонить заявку":"Подтвердить отключение"}</button>
              <button className="button ghost" disabled={busy} onClick={()=>setDecision(null)}>Отмена</button>
            </div>
          </div>}
        </>:<>
          {canStart?<form onSubmit={e=>{e.preventDefault();void change("request",{username:handle.trim()});}}>
            <p>Создайте отдельного бота командой <code>/newbot</code> в <a href="https://t.me/BotFather" target="_blank" rel="noreferrer">@BotFather ↗</a>. Укажите здесь только имя бота. Токен передайте владельцу панели по защищённому каналу.</p>
            <label>Имя бота в Telegram<input type="text" required autoComplete="off" maxLength={33} value={handle} placeholder="@myshop_bot" disabled={locked} onChange={event=>setHandle(event.target.value)} /></label>
            <button type="submit" className="button primary" disabled={locked}>Отправить заявку</button>
          </form>:!ready&&<p>Заявка ожидает решения владельца. После подтверждения бот запустится автоматически.</p>}
        </>}
        {data.reviewed_at&&<p className="sc-date">Решение от {new Date(data.reviewed_at).toLocaleString("ru-RU")}</p>}
        <div className="sc-foot"><strong>Права продавца</strong><p>Свои клиенты, тарифы, продажи и баланс. Покупатели видят только витрину и способы подключения.</p></div>
      </section>
      <section className="seller-card sc-channel">
        <header><span className="sc-symbol"><NavIcon name="dashboard" width={21} height={21}/></span>
          <div><h2>Сайт магазина</h2><p>Подключение без Telegram</p></div>
          <span className={`status ${data.site_enabled?"success":"warning"}`}>{data.site_enabled?"Опубликован":"Скрыт"}</span>
        </header>
        <form onSubmit={event=>{event.preventDefault();void change("publish",{name:name.trim(),description:description.trim(),accent,site_enabled:visible});}}>
          <div className="sc-brand"><label>Название VPN<input value={name} onChange={e=>setName(e.target.value)} required minLength={2} maxLength={64} disabled={locked}/></label>
            <label>Цвет<input type="color" aria-label="Цвет магазина" value={accent} onChange={e=>setAccent(e.target.value)} disabled={locked}/></label>
          </div>
          <label>Описание для клиентов<textarea rows={3} value={description} onChange={e=>setDescription(e.target.value)} maxLength={240} placeholder="Расскажите о вашем VPN" disabled={locked}/></label>
          <div className="sc-preview" style={{borderLeftColor:accent}}>
            <small>Предпросмотр</small>
            <strong>{name.trim()||shopName}</strong>
            <p>{description.trim()||"Выберите тариф и войдите по электронной почте."}</p>
          </div>
          <label className="sc-toggle"><input type="checkbox" checked={visible} disabled={locked} onChange={e=>setVisible(e.target.checked)}/>Опубликовать сайт для покупателей</label>
          <div className="sc-actions"><button type="submit" disabled={locked} className="button primary">{visible&&!data.site_enabled?"Опубликовать сайт":!visible&&data.site_enabled?"Скрыть сайт":"Сохранить настройки"}</button></div>
        </form>
        {data.site_enabled&&<div className="seller-copy"><a href={data.site_url} target="_blank" rel="noreferrer">{data.site_url}</a><button type="button" className="button ghost" onClick={async()=>{try{await navigator.clipboard.writeText(data.site_url);setNote("Ссылка скопирована.");}catch{setNote("Скопируйте адрес вручную.");}}}>Копировать</button></div>}
        <div className="sc-foot"><strong>Оплата и выдача</strong><p>Цены задаются в разделе «Тарифы и цены». Платёж поступает владельцу VPN. Доля продавца составляет 50%.</p></div>
      </section>
    </div>
  </div>;
}
