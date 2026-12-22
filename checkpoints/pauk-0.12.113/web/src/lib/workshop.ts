import "server-only";
import { createHash, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { cookies, headers } from "next/headers";
import { createAuthBudget } from "@/lib/auth-budget";

// The native deployment uses one Next standalone process. A restart, credential
// rotation or explicit logout invalidates this additional, process-local session.
const COOKIE = "__Host-workshop";
const WAIT = 5 * 60;
const LIFE = 8 * 60 * 60;
const MAX_RECORDS = 1024;
type Entry = { expires: number; session: string | null };
type Jar = Awaited<ReturnType<typeof cookies>>;
const makeState = () => ({
  entries: new Map<string, Entry>(), budget: createAuthBudget(), recent: [] as number[], busy: false,
});
const global = globalThis as typeof globalThis & { __workshopV1?: ReturnType<typeof makeState> };
const state = (global.__workshopV1 ??= makeState());
const options = { httpOnly: true, secure: true, sameSite: "strict", path: "/" } as const;

export function workshopEnabled() {
  // A partial configuration must never silently remove the extra requirement.
  return process.env.PAUK_WORKSHOP_REQUIRED !== undefined || process.env.PAUK_WORKSHOP_HASH !== undefined;
}

function fingerprint(input: string) {
  return createHash("sha256").update(input).digest("base64url");
}

function lookup(jar: Jar) {
  const value = jar.get(COOKIE)?.value;
  if (!value || !/^[a-zA-Z0-9_-]{43}$/.test(value)) return;
  const key = fingerprint(value);
  const rec = state.entries.get(key);
  if (!rec) return;
  if (rec.expires <= Date.now()) {
    state.entries.delete(key);
    return;
  }
  return rec;
}

export async function waitingForPanel() {
  return !workshopEnabled() || lookup(await cookies())?.session === null;
}

export function acceptsPanelSession(jar: Jar, token: string | undefined) {
  if (!workshopEnabled()) return true;
  return !!token && token.length <= 2048 && lookup(jar)?.session === fingerprint(token);
}

function discard(jar: Jar) {
  const id = jar.get(COOKIE)?.value;
  if (id) state.entries.delete(fingerprint(id));
}

export function clearWorkshop(jar: Jar) {
  if (workshopEnabled() || jar.has(COOKIE)) {
    discard(jar);
    jar.set(COOKIE, "", { ...options, maxAge: 0 });
  }
}

function issue(jar: Jar, entry: Entry) {
  const now = Date.now();
  if (entry.expires <= now) return false;
  discard(jar);
  for (const [k,v] of state.entries) if (v.expires <= now) state.entries.delete(k);
  if (state.entries.size >= MAX_RECORDS) return false;
  const id = randomBytes(32).toString("base64url");
  state.entries.set(fingerprint(id), entry);
  jar.set(COOKIE, id, { ...options, maxAge: Math.ceil((entry.expires - now) / 1000) });
  return true;
}

export function startWorkshop(jar: Jar) {
  return workshopEnabled() && issue(jar, { expires: Date.now() + WAIT * 1000, session: null });
}

// Consume the first login once, then bind it to this specific administrator
// session. An account security change may replace that session without
// extending the original workshop deadline.
export function bindWorkshop(jar: Jar, token: string, exp: number, previous?: string) {
  if (!workshopEnabled()) return true;
  const current = lookup(jar);
  // The controller returns RFC 3339 timestamps with subsecond precision.
  // Keep the millisecond deadline used by the panel's own cookie.
  const expiresAt = Math.floor(exp * 1000);
  if (!current || !Number.isSafeInteger(expiresAt) || expiresAt <= Date.now()) return false;
  const deadline = previous ? current.expires : Date.now() + LIFE * 1000;
  if (current.session !== (previous ? fingerprint(previous) : null)) return false;
  return issue(jar, { expires: Math.min(deadline, expiresAt), session: fingerprint(token) });
}

export async function verifyWorkshop(name: string, password: string): Promise<"ok" | "retry" | "failed"> {
  if (!workshopEnabled() || process.env.PAUK_WORKSHOP_REQUIRED !== "1") return "failed";
  const request = await headers();
  try {
    const site = new URL(process.env.VPN_PLATFORM_PUBLIC_URL ?? "");
    if (site.protocol !== "https:" || request.get("origin") !== site.origin) return "failed";
  } catch { return "failed"; }
  if (state.budget("admin", request)) return "retry";
  const now = Date.now();
  state.recent = state.recent.filter(t => t > now - 60_000);
  if (state.busy || state.recent.length >= 15) return "retry";
  const parts = /^v1\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec(process.env.PAUK_WORKSHOP_HASH ?? "");
  if (!parts || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name) ||
      !password || password.includes("\0") || Buffer.byteLength(password) > 1024) return "failed";
  state.busy = true;
  state.recent.push(now);
  try {
    const input = name + "\0" + password;
    const digest = await new Promise<Buffer>((resolve, reject) => {
      scrypt(input, Buffer.from(parts[1], "base64url"), 32,
        { N: 131072, r: 8, p: 1, maxmem: 192 * 1024 * 1024 },
        (error, key) => error ? reject(error) : resolve(key));
    });
    const pass = timingSafeEqual(digest, Buffer.from(parts[2], "base64url"));
    digest.fill(0);
    return pass ? "ok" : "failed";
  } catch {
    return "failed";
  } finally {
    state.busy = false;
  }
}
