import Link from "next/link";
import { requireSession } from "@/lib/auth";
import { getTenants, getPartnerChildren, getTenantAPICredentials } from "@/lib/control-plane";
import { PartnerOwnerCreate } from "@/components/reseller-management";
import { RemovePartner } from "@/components/partner-retirement";
import { activePartnerKeyIDs, type ResellerChild } from "@/lib/reseller-values";

export const dynamic = "force-dynamic";

export default async function PartnersPage({ searchParams }: { searchParams: Promise<{ tenant?: string }> }) {
  const session = await requireSession();
  const owner = session.role === "owner";
  const [tenants, query] = await Promise.all([getTenants(), searchParams]);
  const tenant = tenants.find(t => t.id === query.tenant) ?? tenants[0];
  const [children, keys] = await Promise.all([
    tenant ? getPartnerChildren(tenant.id).catch(() => null) : null,
    tenant && owner ? getTenantAPICredentials(tenant.id).catch(() => null) : null,
  ]);
  const ids = keys && tenant ? activePartnerKeyIDs(keys, tenant.id, Date.now()) : [];
  const previous = keys?.some(key => key.role === "reseller" && key.tenant_id === tenant.id);
  return <>
    <header className="page-header">
      <div><h1>Партнёры</h1><p>Владельцы, партнёрский доступ и ключи API.</p></div>
      {owner && <div className="plan-actions">
        <Link href="/partners/referrals" className="button">Реферальная программа</Link>
        <Link href="/partners/stores" className="button ghost">Магазины Telegram</Link>
      </div>}
    </header>
    <PartnerOwnerCreate />
    {tenant && <>
      <form className="plan-tenant" method="get">
        <label>Владелец партнёра<select name="tenant" defaultValue={tenant.id}>
          {tenants.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
        </select></label>
        <button className="button ghost">Показать</button>
      </form>
      <section className="panel portal-card">
        <h2>{tenant.name}</h2>
        {owner && <p role="status">{keys === null ? "Не удалось проверить доступ партнёра." :
          ids.length ? `Партнёр активен · действующих ключей API — ${ids.length}` :
          previous ? "Партнёрский доступ отключён. История и клиенты сохранены." : "Партнёрский доступ ещё не выдавался."}</p>}
        <p>Партнёр может создавать вложенных владельцев и выдавать им ключи. Ноды и сервисы настраивает администратор.</p>
        <Link href={`/api-access?tenant=${tenant.id}`} className="button ghost">Ключи партнёра</Link>
        {owner && <RemovePartner key={tenant.id} tenant={tenant} ids={ids} />}
      </section>
      <section className="panel">
        <div className="panel-header"><h2>Вложенные владельцы</h2></div>
        <div className="billing-list">
          {children === null ? <p>Список временно недоступен.</p> :
            !children.length ? <p className="plan-muted">Вложенных владельцев пока нет.</p> :
              children.map((child: ResellerChild) => <article className="billing-item" key={child.id}>
                <h3>{child.name}</h3>
                <p>Клиентов — {child.client_count} · Сервисов — {child.service_count}</p>
                <div className="plan-actions">
                  <Link href={`/limits?tenant=${child.id}`} className="button ghost">Лимиты</Link>
                  <Link href={`/api-access?tenant=${child.id}`} className="button ghost">Ключи владельца</Link>
                  <Link href={`/billing?tenant=${child.id}`} className="button ghost">Счета</Link>
                  <Link href={`/branding?tenant=${child.id}`} className="button ghost">Оформление</Link>
                </div>
              </article>)}
        </div>
      </section>
    </>}
  </>;
}
