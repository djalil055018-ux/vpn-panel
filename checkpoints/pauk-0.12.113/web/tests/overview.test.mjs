import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync, existsSync } from "node:fs";
import { affectedNodes, nodeIssue } from "../src/lib/node-issues.ts";
import { visibleSections, searchSections } from "../src/lib/navigation.ts";

const good = { online: true, registered: true, health_present: true, health_fresh: true, healthy: true,
  active_recovery: false, state: "online", desired_generation: 20, applied_generation: 20 };

test("server attention is based on actual health and generation", () => {
  assert.equal(nodeIssue(good), null);
  const mismatch = { ...good, desired_generation: 21, state: "updating" };
  assert.match(nodeIssue(mismatch).message, /не применена/);
  assert.match(nodeIssue({ ...mismatch, latest_deployment_status: "applying" }).message, /Применяется/);
  assert.equal(nodeIssue({ ...mismatch, latest_deployment_status: "failed" }).tone, "danger");
  assert.match(nodeIssue({ ...good, health_present: false, health_fresh: false }).message, /Нет отчёта/);
  assert.match(nodeIssue({ ...good, health_fresh: false }).message, /устарели/);
  assert.equal(nodeIssue({ ...good, healthy: false }).tone, "danger");
  assert.match(nodeIssue({ ...good, state: "updating" }).message, /обновление/);
});

test("lifecycle changes and missing data have distinct causes", () => {
  assert.match(nodeIssue(null).message, /Нет данных/);
  assert.match(nodeIssue({ ...good, online: false, registered: false }).message, /первое подключение/);
  assert.match(nodeIssue({ ...good, state: "recovering", healthy: false }).message, /восстановление/);
  assert.match(nodeIssue({ ...good, state: "decommissioning" }).message, /отключается/);
  assert.match(nodeIssue({ ...good, state: "retired", online: false }).message, /выведен/);
  assert.equal(nodeIssue({ ...good, state: "unexpected" }).tone, "warning");
  const failed = { ...good, online: false, state: "offline", health_fresh: false };
  assert.match(nodeIssue(failed).message, /Агент/);
});

test("sorted alerts retain the correct card, including entries past the first six", () => {
  const values = [good, null, { ...good, registered: false }, good, good, good, good,
    { ...good, online: false }, { ...good, healthy: false }];
  assert.deepEqual(affectedNodes(values).map(item => item.index), [7, 8, 1, 2]);
  assert.deepEqual(affectedNodes([]), []);
  assert.deepEqual(affectedNodes([good,good]), []);
  assert.equal(values[1], null);
});

test("the palette points to working panel routes and contains all allowed sidebar links", () => {
  for (const role of ["owner", "admin"]) {
    const pages = searchSections(role, "");
    const hrefs = new Set(pages.map(page => page.href));
    assert.equal(hrefs.size, pages.length);
    for (const section of visibleSections(role)) {
      for (const item of section.items) assert(hrefs.has(item.href));
    }
    for (const item of pages) {
      assert.match(item.href, /^\/[a-z][a-z0-9/-]*(?:\?device=router)?$/);
      const path = item.href.split("?")[0];
      assert(["../src/app/(console)", "../src/app"].some(dir =>
        existsSync(new URL(dir + path + "/page.tsx", import.meta.url))), item.href);
    }
  }
});

test("only owner gets owner entries, including subpages and aliases", () => {
  const hidden = ["/administrators","/ingress","/backups","/broadcasts/subscription","/migrations/remnawave",
    "/partners/referrals","/partners/stores"];
  const owner = searchSections("owner", "");
  assert.deepEqual(owner.filter(p => p.owner).map(p => p.href).sort(), hidden.sort());
  for (const term of ["","РаСсылки","выплаты","резерв","бэкап","вход","магазин","администратор","/partners"]) {
    assert(searchSections("admin", term).every(item => !hidden.includes(item.href)));
    for (const role of ["monitor","",null,"other"]) assert.deepEqual(searchSections(role, term), []);
  }
});

test("Russian aliases, spaces and multiple terms refine quick search", () => {
  for (const [q,url] of [["  паРТнеРы  ","/partners"],["серверы роутер","/nodes?device=router"],
    ["наСТРОЙКИ","/settings"],["ПрОдавЦы","/partners/stores"],["VIP","/auto-profile"],
    ["телеграм клиент","/clients"],["бэкап","/backups"],["реферальные","/partners/referrals"]]) {
    assert.equal(searchSections("owner",q)[0]?.href,url,q);
  }
  assert.deepEqual(searchSections("owner","несуществующий запрос"),[]);
  const component = readFileSync(new URL("../src/components/command-search.tsx",import.meta.url),"utf8");
  assert.doesNotMatch(component,/fetch\(|localStorage|sessionStorage|document\.cookie/);
});
