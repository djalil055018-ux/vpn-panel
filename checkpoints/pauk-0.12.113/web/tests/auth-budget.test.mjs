import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";
import { createAuthBudget } from "../src/lib/auth-budget.ts";

const client = (ip) => new Headers({ "X-Real-IP": ip });

test("burst allowance, steady refill and complete expiry per operation", () => {
  let now = 0;
  const admit = createAuthBudget(() => now);
  const h = client("192.0.2.1");
  for (const [scope, count, interval] of [["admin", 9, 6000], ["seller", 13, 2000], ["customer", 21, 1000]]) {
    for (let i=0; i<count; i++) assert.equal(admit(scope, h), 0);
    assert.equal(admit(scope, h), interval / 1000);
    now += interval - 1;
    assert.equal(admit(scope, h), 1);
    now++;
    assert.equal(admit(scope, h), 0);
    assert.equal(admit(scope, h), interval / 1000);
    now += 60_000;
    for (let i=0; i<count; i++) assert.equal(admit(scope, h), 0);
  }
});

test("only one canonical trusted IP counts, independent of operation, cookies and forwarded chains", () => {
  const admit = createAuthBudget(() => 0);
  for (let i=0; i<9; i++) {
    const h = client(i % 2 ? "::FFFF:192.0.2.7" : "192.0.2.7");
    h.set("X-Forwarded-For", "192.0.2." + i);
    h.set("Cookie", "session=" + i);
    assert.equal(admit("admin", h), 0);
  }
  assert.equal(admit("admin", client("::ffff:c000:207")), 6);
  assert.equal(admit("admin", client("192.0.2.8")), 0);
  assert.equal(admit("seller", client("192.0.2.7")), 0);
  for (let i=0; i<9; i++) assert.equal(admit("admin", client("2001:db8::1")), 0);
  assert.equal(admit("admin", client("2001:0DB8:0:0:0:0:0:1")), 6);
  for (const raw of ["", "invalid", "fe80::1%lo", "192.0.2.7:80", "192.0.2.7, 192.0.2.8"]) {
    const h = new Headers({ "X-Forwarded-For": "192.0.2.7" });
    if (raw) h.set("X-Real-IP", raw);
    for (let i=0; i<30; i++) assert.equal(admit("customer", h), 0);
  }
});

test("memory is bounded by a separate eviction queue for each operation", () => {
  const admit = createAuthBudget(() => 0);
  const h = client("192.0.2.11");
  for (let i=0; i<9; i++) assert.equal(admit("admin", h), 0);
  for (let i=0; i<13; i++) assert.equal(admit("seller", h), 0);
  for (let i=1; i<=4096; i++) admit("seller", client("2001:db8::" + i.toString(16)));
  assert.equal(admit("seller", h), 0);
  assert.equal(admit("admin", h), 6);
});

// Use the real server-only handlers without running Next or sending any requests.
const nextStub = "data:text/javascript," + encodeURIComponent(`
  export const cache = fn => fn;
  export const redirect = url => { throw new Error(url); };
  export const headers = () => new Headers({"X-Real-IP": "192.0.2.23"});
  export const NextResponse = Response;
  let serial = 0;
  export const cookies = () => ({
    get: () => ({ value: String(++serial).padStart(40, "a") }),
    set: () => {},
  });
`);
const hooks = registerHooks({ resolve(specifier, context, next) {
  if (["server-only", "react", "next/headers", "next/navigation", "next/server"].includes(specifier))
    return { shortCircuit: true, url: nextStub };
  if (specifier.startsWith("@/lib/"))
    return next(new URL("../src/" + specifier.slice(2) + ".ts", import.meta.url).href, context);
  return next(specifier, context);
} });
const { loginAdmin } = await import("../src/lib/auth.ts");
const { customerBridge } = await import("../src/lib/customer-bridge.ts");
const { sellerBridge } = await import("../src/lib/seller-bridge.ts");
hooks.deregister();

test("admin login stops before bootstrap, propagates both throttle redirects and keeps invalid login generic", async t => {
  t.mock.method(performance, "now", () => 1000);
  process.env.CONTROL_PLANE_URL = "http://127.0.0.1:8080";
  process.env.CONTROL_PLANE_ADMIN_TOKEN = "test";
  process.env.WEB_ADMIN_USER = "fixture";
  process.env.WEB_ADMIN_PASSWORD_HASH = "fixture";
  let status = 429;
  const calls = t.mock.method(globalThis, "fetch", async url =>
    Response.json({}, {status: String(url).endsWith("/login") ? status : 200}));
  await assert.rejects(loginAdmin("first", "fixture"), {message: "/login?error=rate_limit"});
  status = 401;
  for (let i=0; i<8; i++) assert.equal(await loginAdmin("user"+i, "fixture"), null);
  assert.equal(calls.mock.callCount(), 18);
  await assert.rejects(loginAdmin("other", "fixture"), {message: "/login?error=rate_limit"});
  assert.equal(calls.mock.callCount(), 18);
});

test("portal and seller sign-in budgets ignore rotating cookies and preserve Telegram polling", async t => {
  t.mock.method(performance, "now", () => 1000);
  const panel = "https://panel.example.test", shop = "https://shop.example.test";
  const sub = "https://subscription.example.test";
  process.env.VPN_PLATFORM_PUBLIC_URL = panel;
  process.env.VPN_PLATFORM_SUBSCRIPTION_URL = sub;
  process.env.CUSTOMER_COMMERCE_ORIGIN = shop;
  process.env.PAUK_STORE_DIRECTORY_KEY = "x".repeat(32);
  const calls = t.mock.method(globalThis,"fetch",async () => Response.json({ok:true}));
  function post(seller, path, ip = "192.0.2.42") {
    const site = seller ? panel : sub;
    const request = new Request(site + (seller ? "/seller/api/" : "/sub/api/") + path, {
      method:"POST", body:"{}", headers:{
        "Content-Type":"application/json", Origin:site, "X-Real-IP":ip,
        [seller ? "X-Pauk-Seller" : "X-Pauk-Customer"]:"1",
      },
    });
    return (seller ? sellerBridge : customerBridge)(request,path.split("/"));
  }
  const routes = ["login", "register", "telegram/challenge"];
  for (let i=0; i<21; i++) assert.equal((await post(false,routes[i%3])).status,200);
  for (const path of routes) {
    const blocked = await post(false,path);
    assert.equal(blocked.status,429);
    assert.equal(blocked.headers.get("Retry-After"),"1");
    assert.match((await blocked.json()).error,/попыток входа/);
  }
  assert.equal(calls.mock.callCount(),21);
  for (let i=0; i<13; i++) assert.equal((await post(true,"login/challenge")).status,200);
  const seller = await post(true,"login/challenge");
  assert.equal(seller.status,429);
  assert.equal(seller.headers.get("Retry-After"),"2");
  assert.equal(calls.mock.callCount(),34);
  assert.equal((await post(true,"login/poll")).status,200);
  assert.equal((await post(false,"telegram/poll/"+"a".repeat(32))).status,200);
  assert.equal((await post(false,"login","192.0.2.43")).status,200);
  assert.equal(calls.mock.callCount(),37);
});
