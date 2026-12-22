import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

const fixture = `
  export const state = {};
  export const requireSession = async () => ({ role: state.role });
  export const getTenants = async () => [state.tenant];
  export const getTenantAPICredentials = async () => state.tokens;
  export const revokeTenantAPICredential = async id => {
    if (id === state.fail) throw new Error('test interruption');
    state.revoked.push(id);
    state.tokens.find(t => t.id === id).revoked_at = '2026-03-01T10:00:00Z';
  };
  export const archiveSellerShop = async (id, payload) => {
    state.archives.push({id, payload});
    return state.archiveResult;
  };
  export const revalidatePath = path => state.paths.push(path);
  export const redirect = path => { throw new Error('redirect ' + path); };
`;
const hooks = registerHooks({
  resolve(name, context, next) {
    if (name === "@/lib/reseller-values") {
      return { shortCircuit: true, url: new URL("../src/lib/reseller-values.ts", import.meta.url).href };
    }
    if (["next/cache", "next/navigation", "@/lib/auth", "@/lib/control-plane", "@/lib/seller-admin"].includes(name)) {
      return { shortCircuit: true, url: "data:text/javascript," + encodeURIComponent(fixture) };
    }
    return next(name, context);
  },
});
const { archiveShopAction, removePartnerAction } = await import("../src/app/partner-retirement.ts");
const { state } = await import("@/lib/auth");
hooks.deregister();

const tenant = { id: "00000000-0000-4000-8000-000000000001", name: "Test partner" };
const merchant = { id: 11, name: "Test shop", slug: "demo", status: "APPROVED", confirmation: "УДАЛИТЬ 11" };
const partner = { tenant: tenant.id, keys: "a,b", confirmation: tenant.name };

function request(data) {
  const form = new FormData();
  for (const [k,v] of Object.entries({ confirm: "yes", ...data })) form.set(k, String(v));
  return form;
}

test.beforeEach(() => {
  const token = { role: "reseller", tenant_id: tenant.id, revoked_at: null, expires_at: "2100-01-01T00:00:00Z" };
  Object.assign(state, { tenant, role: "owner", archiveResult: true, revoked: [], archives: [], paths: [], fail: null, tokens: [
    { ...token, id: "b" }, { ...token, id: "a" }, { ...token, id: "c", role: "operator" },
    { ...token, id: "d", role: "viewer" }, { ...token, id: "e", revoked_at: "2025-01-01" },
    { ...token, id: "f", expires_at: "2025-01-01" }, { ...token, id: "g", tenant_id: "other" },
  ] });
});

test("only owner can archive stores or remove partner access", async () => {
  for (const role of ["monitor", "admin"]) {
    state.role = role;
    assert.ok((await archiveShopAction({}, request(merchant))).error);
    assert.ok((await removePartnerAction({}, request(partner))).error);
  }
  assert.deepEqual([state.archives, state.revoked, state.paths], [[], [], []]);
});

test("confirmation must identify the displayed shop", async () => {
  for (const change of [{ confirm: "no" }, { id: 12 }, { confirmation: "" }]) {
    assert.ok((await archiveShopAction({}, request({ ...merchant, ...change }))).error);
  }
  assert.deepEqual(state.archives, []);
  state.archiveResult = false;
  assert.ok((await archiveShopAction({}, request(merchant))).error);
  state.archiveResult = true;
  await assert.rejects(archiveShopAction({}, request(merchant)), /redirect .*store=11/);
  assert.deepEqual(state.archives.at(-1), { id: 11, payload: { expected_name: merchant.name,
    expected_slug: merchant.slug, expected_status: merchant.status, confirmation: merchant.confirmation } });
});

test("revocation checks the current tenant, active keys and explicit confirmation", async () => {
  for (const change of [{ confirmation: "unknown" }, { confirm: "" }, { keys: "a" }, { keys: "a,b,c" }]) {
    assert.ok((await removePartnerAction({}, request({ ...partner, ...change }))).error);
  }
  assert.deepEqual(state.revoked, []);
  await assert.rejects(removePartnerAction({}, request(partner)), /redirect .*tenant=/);
  assert.deepEqual(state.revoked, ["a", "b"]);
  assert.ok(state.paths.includes("/api-access"));
});

test("partial revocation reports interruption and permits a fresh confirmation", async () => {
  state.fail = "b";
  assert.ok((await removePartnerAction({}, request(partner))).error);
  assert.deepEqual(state.revoked, ["a"]);
  assert.ok(state.paths.includes("/partners"));
  state.fail = null;
  await assert.rejects(removePartnerAction({}, request({ ...partner, keys: "b" })), /redirect .*tenant=/);
  assert.deepEqual(state.revoked, ["a", "b"]);
});
