import type { ClientListRecord } from "./client-list-metadata";
import type { trafficQuota } from "./usage-policy";

export const expiryWindows = [3, 7, 30] as const;
export type ExpiryWindow = (typeof expiryWindows)[number];
const day = 86_400_000;

type Quota = ReturnType<typeof trafficQuota>;
type Usage = { client_id: string; used_bytes: number };
type Client = Pick<ClientListRecord, "id" | "expires_at" | "remnawave_hold">;

// The API omits expires_at for a permanent subscription. Never turn a broken
// date or an ambiguous browser-local timestamp into a permanent subscription.
export function expiryTime(value: Client["expires_at"]) {
  if (value == null) return null;
  const parts = /^(\d{4}-\d\d-\d\d)T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
  const time = Date.parse(value);
  if (!parts || !Number.isFinite(time)) return undefined;
  // Date.parse can normalise 31 April instead of rejecting it.
  if (new Date(parts[1]).toISOString().slice(0, 10) !== parts[1]) return undefined;
  return time;
}

function trafficSummary(usage: Usage | null | undefined, quota: Quota) {
  if (!usage || !quota || !Number.isSafeInteger(usage.used_bytes) || usage.used_bytes < 0) return null;
  const { limit, continuous } = quota;
  const used = usage.used_bytes; // Includes imported traffic.
  // Truncate at a tenth so a value just below 80% or 100% cannot appear to
  // cross the threshold. Products of valid byte counters can exceed 2^53.
  const percent = limit > 0
    ? Number(BigInt(Math.min(used, limit)) * BigInt(1000) / BigInt(limit)) / 10
    : null;
  return {
    used, limit, continuous, percent,
    remaining: limit > 0 ? Math.max(0, limit - used) : null,
    high: percent !== null && percent >= 80,
  };
}

export function clientPriority(client: Client, usage: Usage | null | undefined, quota: Quota, checkedAt: number) {
  const expiry = expiryTime(client.expires_at);
  const held = client.remnawave_hold === true;
  const left = !held && expiry != null && Number.isFinite(checkedAt) && expiry > checkedAt
    ? expiry - checkedAt : null;
  const traffic = !held && usage?.client_id === client.id ? trafficSummary(usage, quota) : null;
  return { expiry, left, traffic };
}

export type ClientPriority = ReturnType<typeof clientPriority>;

export function matchesPriority(info: ClientPriority, within: ExpiryWindow | null, highTraffic: boolean) {
  return (within === null || (info.left !== null && info.left <= within * day))
    && (!highTraffic || info.traffic?.high === true);
}

export function shortTimeLeft(ms: number) {
  const minutes = Math.floor(ms / 60_000);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(ms / day);
  if (days) return days + " дн." + (hours % 24 ? " " + hours % 24 + " ч." : "");
  if (hours) return hours + " ч." + (minutes % 60 ? " " + minutes % 60 + " мин." : "");
  return minutes ? minutes + " мин." : "< 1 мин.";
}
