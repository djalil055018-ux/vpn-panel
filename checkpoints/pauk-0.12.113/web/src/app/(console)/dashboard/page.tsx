import Link from "next/link";
import { StatusPill } from "@/components/status-pill";
import { NavIcon } from "@/components/ui/nav-icon";
import { SpiderWeb } from "@/components/ui/spider-web";
import { getControlPlaneHealth, getLifecycle, getNodes } from "@/lib/control-plane";
import { affectedNodes } from "@/lib/node-issues";
import { runtimeLabel } from "@/lib/node-runtime";

export const dynamic = "force-dynamic";

const actions = [
  ["clients", "Клиенты", "Подписки и сроки", "/clients"],
  ["shield", "Группы доступа", "Сервисы и правила", "/access-plans"],
  ["core", "Обновления", "Версии VPN-ядер", "/core-updates"],
] as const;

function OpenArrow() {
  return <svg className="pauk-arrow" viewBox="0 0 20 20" fill="none" stroke="currentColor"
    strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" width="18" height="18" aria-hidden="true">
    <path d="M5 15 15 5M5 5h10v10" />
  </svg>;
}

export default async function DashboardPage() {
  const [health, nodes] = await Promise.all([getControlPlaneHealth(), getNodes()]);
  const lifecycle = await Promise.all(nodes.map(node => getLifecycle(node.id).catch(() => null)));
  const online = lifecycle.filter(item => item?.online).length;
  const unknown = lifecycle.filter(item => !item).length;
  const issues = affectedNodes(lifecycle);
  const known = nodes.length - unknown;
  const offline = known - online;
  const percent = known && !unknown ? Math.round(100 * online / known) : null;

  return <div className="pauk-overview">
    <header className="page-header">
      <h1>Обзор сети</h1>
      <Link className="button primary" href="/nodes/new"><span aria-hidden="true">＋</span> Добавить сервер</Link>
    </header>

    <section className="pauk-overview-board" aria-label="Состояние сети">
      <div className="pauk-network">
        <SpiderWeb />
        <div className="pauk-network-copy">
          <div className="pauk-caption"><NavIcon name="activity" width={19} height={19} /> PAUK NETWORK</div>
          <h2>{nodes.length ? known
            ? <><b>{online}</b> из {nodes.length} на связи</>
            : "Ожидаем данные"
            : "Подключите первый сервер"}</h2>
          {nodes.length > 0 && <div className="pauk-ratio">
            {percent !== null && <span className="pauk-percent">{percent}%</span>}
            <div className="pauk-track" aria-hidden="true">
              <i style={{ flexGrow: online }} />
              <i style={{ flexGrow: offline }} />
              <i style={{ flexGrow: unknown }} />
            </div>
          </div>}
          {unknown > 0 && <p>Нет данных по серверам · {unknown}</p>}
          <Link className="pauk-network-action" href={nodes.length ? "/operations" : "/nodes/new"}>
            {nodes.length ? "Состояние системы" : "Перейти к настройке"} <OpenArrow />
          </Link>
        </div>
      </div>
      <div className="pauk-readings" aria-label="Показатели сети">
        <div><NavIcon name="nodes" /><div>Всего серверов<strong>{nodes.length}</strong></div></div>
        <div className="pauk-okay"><NavIcon name="activity" /><div>Без замечаний<strong>{nodes.length - issues.length}</strong></div></div>
        <div className={issues.length ? "pauk-watch" : ""}><NavIcon name="shield" /><div>Требуют внимания<strong>{issues.length}</strong></div></div>
        <div><NavIcon name="core" /><div>Контроллер<strong className="pauk-version">{health.version} <StatusPill value={health.status} /></strong></div></div>
      </div>
    </section>

    <div className="pauk-columns">
      <section className="panel pauk-fleet">
        <div className="pauk-heading"><h2>Серверы</h2><Link href="/nodes">Все серверы <OpenArrow /></Link></div>
        {nodes.slice(0, 6).map((node, index) => <Link className="pauk-item" key={node.id} href={"/nodes/" + node.id}>
          <span className="pauk-server-icon"><NavIcon name="nodes" width={20} height={20} /></span>
          <div className="pauk-row-name"><strong>{node.name}</strong>
            <small>{runtimeLabel(node.runtime_core ?? "xray")} · {node.os_name ?? "Ожидает подключения"}</small></div>
          {lifecycle[index] ? <StatusPill value={lifecycle[index].state} /> : <span className="status neutral">Нет данных</span>}
          <OpenArrow />
        </Link>)}
        {!nodes.length && <div className="pauk-empty">После подключения здесь появятся серверы и их состояние.</div>}
      </section>
      {nodes.length > 0 && <section className="panel pauk-issues" aria-labelledby="needs-attention">
        <div className="pauk-heading"><h2 id="needs-attention">Требуют внимания</h2><span className={issues.length ? "pauk-total pending" : "pauk-total"}>{issues.length}</span></div>
        {issues.length > 0 ? <div className="pauk-issue-scroll">
          {issues.map(({index, tone, message}) => <Link key={nodes[index].id} className={"pauk-item pauk-issue " + tone} href={"/nodes/" + nodes[index].id}>
            <span className="pauk-warning-icon" aria-hidden="true">{tone === "pending" ? "…" : "!"}</span>
            <div className="pauk-row-name"><strong>{nodes[index].name}</strong><small>{message}</small></div>
            <OpenArrow />
          </Link>)}
        </div> : <div className="pauk-clear"><NavIcon name="shield" width={22} height={22} /> Все серверы работают штатно</div>}
      </section>}
      <section className="panel pauk-actions">
        <div className="pauk-heading"><h2>Быстрые действия</h2></div>
        {actions.map(([icon, name, hint, href]) => <Link className="pauk-item" key={href} href={href}>
          <NavIcon name={icon} width={19} height={19} />
          <div className="pauk-row-name"><strong>{name}</strong><small>{hint}</small></div>
          <OpenArrow />
        </Link>)}
      </section>
    </div>
  </div>;
}
