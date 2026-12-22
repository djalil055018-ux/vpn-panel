"use client";

import { useActionState, useRef, type ReactNode } from "react";
import { archiveShopAction, removePartnerAction } from "@/app/partner-retirement";
import "./partner-retirement.css";

type Result = { error?: string };
type Confirmation = {
  title: string;
  submit: string;
  phrase: string;
  consent: string;
  action: (state: Result, form: FormData) => Promise<Result>;
  children: ReactNode;
};

function ConfirmRemoval({ title, submit, phrase, consent, action, children }: Confirmation) {
  const box = useRef<HTMLDetailsElement>(null);
  const [state, send, pending] = useActionState(action, {});
  return <details ref={box} className="partner-removal">
    <summary className="button danger">{title}</summary>
    <form className="portal-form" action={send}>
      {children}
      <label>Для подтверждения введите «{phrase}»
        <input required name="confirmation" autoComplete="off" maxLength={100} spellCheck={false} />
      </label>
      <label className="plan-check">
        <input type="checkbox" name="confirm" value="yes" required />{consent}
      </label>
      {state.error && <p className="alert error" role="alert">{state.error}</p>}
      <div className="plan-actions">
        <button type="submit" className="button danger" disabled={pending}>{pending ? "Сохраняем…" : submit}</button>
        <button type="reset" className="button ghost" disabled={pending} onClick={() => {
          if (box.current) box.current.open = false;
        }}>Отмена</button>
      </div>
    </form>
  </details>;
}

export function ArchiveShop({ shop }: { shop: { id: number; slug: string; name: string; status: string } }) {
  if (shop.status === "ARCHIVED") return null;
  return <ConfirmRemoval title="Удалить магазин" submit="Перенести в архив" action={archiveShopAction}
    phrase={`УДАЛИТЬ ${shop.id}`} consent="Закрыть продавцу доступ и остановить продажи магазина">
    <input type="hidden" name="id" value={shop.id} />
    <input type="hidden" name="slug" value={shop.slug} />
    <input type="hidden" name="expected_name" value={shop.name} />
    <input type="hidden" name="status" value={shop.status} />
    <h3>Перенести «{shop.name}» в архив?</h3>
    <p>Продавец выйдет из кабинета на всех устройствах. Бот и ссылки магазина перестанут принимать новые заказы. Вернуть магазин кнопкой «Включить» будет нельзя.</p>
    <p>Клиенты сохранят ключи и подписки. Продления пройдут через основной магазин. Ранее оформленные заказы можно оплатить на прежних условиях. История продаж, начисления и выплаты сохранятся.</p>
  </ConfirmRemoval>;
}

export function RemovePartner({ tenant, ids }: { tenant: { id: string; name: string }; ids: string[] }) {
  if (!ids.length) return null;
  return <ConfirmRemoval title="Удалить партнёра" submit="Отозвать партнёрский доступ" action={removePartnerAction}
    phrase={tenant.name} consent="Подтверждаю отзыв партнёрских и выданных через них ключей API">
    <input type="hidden" name="tenant" value={tenant.id} />
    <input type="hidden" name="keys" value={ids.join(",")} />
    <h3>Отключить партнёра «{tenant.name}»?</h3>
    <p>Действующих ключей API с ролью «Партнёр» — {ids.length}. После отзыва перестанут работать и все ключи API вложенных владельцев, которые выдал партнёр. Прежние ключи API восстановить нельзя.</p>
    <p>Карточки владельцев, клиенты, ключи VPN, подписки и счета сохранятся. Другие ключи администратора и магазины Telegram останутся без изменений.</p>
  </ConfirmRemoval>;
}
