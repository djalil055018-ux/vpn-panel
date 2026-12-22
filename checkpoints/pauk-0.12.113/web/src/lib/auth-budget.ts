import { createHmac, randomBytes } from "node:crypto";
import { isIP } from "node:net";

// Each operation has its own queue. One request can run immediately, with
// the indicated number of extra arrivals allowed in a burst.
const policies = {
  admin: { perMinute: 10, burst: 8 },
  seller: { perMinute: 30, burst: 12 },
  customer: { perMinute: 60, burst: 20 },
} as const;
type Scope = keyof typeof policies;
type RequestHeaders = Pick<Headers, "get">;

// The stock reverse proxy overwrites X-Real-IP. Never infer identity from an
// X-Forwarded-For chain, the user name, the request body or a session cookie.
function address(headers: RequestHeaders): string | null {
  const raw = headers.get("x-real-ip");
  if (!raw || raw.length > 45 || raw.includes("%")) return null;
  const version = isIP(raw);
  if (version === 4) return raw;
  if (version !== 6) return null;
  const normalized = new URL(`http://[${raw}]/`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(normalized);
  if (!mapped) return normalized;
  const hi = parseInt(mapped[1], 16), lo = parseInt(mapped[2], 16);
  return [hi >> 8, hi & 255, lo >> 8, lo & 255].join(".");
}

/** In-process leaky buckets. Returns zero on admission or Retry-After seconds. */
export function createAuthBudget(clock = () => performance.now()) {
  const salt = randomBytes(32);
  const queues: Record<Scope, Map<string, number>> = {
    admin: new Map(), seller: new Map(), customer: new Map(),
  };
  let sweepAt = 0;
  return (scope: Scope, headers: RequestHeaders): number => {
    const ip = address(headers);
    // Unknown clients must not share one login budget. Existing application
    // checks still apply if a nonstandard proxy omits the trusted header.
    if (!ip) return 0;
    const now = clock();
    if (now >= sweepAt) {
      for (const queue of Object.values(queues)) {
        for (const [key, until] of queue) if (until <= now) queue.delete(key);
      }
      sweepAt = now + 60_000;
    }
    const queue = queues[scope];
    const key = createHmac("sha256", salt).update(ip).digest("base64url");
    const { perMinute, burst } = policies[scope];
    const interval = 60_000 / perMinute;
    const next = Math.max(now, queue.get(key) ?? now);
    const wait = next - now - burst * interval;
    if (wait > 0) return Math.ceil(wait / 1000);
    queue.delete(key);
    if (queue.size >= 4096) queue.delete(queue.keys().next().value!);
    queue.set(key, next + interval);
    return 0;
  };
}

export const authRetryAfter = createAuthBudget();
