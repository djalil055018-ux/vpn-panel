export const backupStates = ["verified", "blocked", "backup_failed", "invalid", "running", "missing", "stale", "copy_failed", "peer_unavailable", "copy_pending", "audit_stale", "automation_off"] as const;
export type BackupHealthState = typeof backupStates[number];
export type BackupHealthCard = {
  role: "panel" | "bot"; state: BackupHealthState;
  local_at: string | null; local_verified_at: string | null; copied_at: string | null; audited_at: string | null;
  next_backup_at: string | null; next_copy_at: string | null;
  copies: number; size_bytes: number; tables: number;
};
export type BackupHealth = { schema: 1; generated_at: string; cards: BackupHealthCard[]; fresh: boolean };

// Same limits as the collector. Keep evaluating them while a tab is open.
const tolerance = 30_000;
const observationLifetime = 5 * 60_000;
const snapshotLifetime = 36 * 3_600_000;
const auditLifetime = 2 * 3_600_000;

function date(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 40) return false;
  const parts = /^(\d{4})-(\d{2})-(\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
  if (!parts || !Number.isFinite(Date.parse(value))) return false;
  // Date.parse normalizes some impossible dates (such as February 31).
  const year = Number(parts[1]), month = Number(parts[2]), day = Number(parts[3]);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return year > 0 && month >= 1 && month <= 12 && day > 0 && day <= days[month - 1];
}

function integer(value: unknown, max: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= max;
}
function keys(value: Record<string, unknown>, expected: string[]) {
  return Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key));
}

function ageCard(card: BackupHealthCard, observed: number, at: number): BackupHealthCard {
  // A local clock can only withdraw a positive report. It must never clear
  // a failure, a paused job or a pending transfer reported by the collector.
  if (card.state !== "verified") return card;
  const created = Date.parse(card.local_at!);
  const verified = Date.parse(card.local_verified_at!);
  const copied = Date.parse(card.copied_at!);
  const audited = Date.parse(card.audited_at!);
  if (Math.max(created, verified, copied, audited) > observed + tolerance
    || verified + tolerance < created || copied + tolerance < verified) {
    return { ...card, state: "invalid" };
  }
  if (at - created > snapshotLifetime) return { ...card, state: "stale" };
  // The vault audit covers all stored copies and need not postdate a new receipt.
  if (at - audited > auditLifetime) return { ...card, state: "audit_stale" };
  return card;
}

export function backupHealthAt(value: BackupHealth, at: number): BackupHealth {
  const observed = Date.parse(value.generated_at);
  const age = at - observed;
  return {
    ...value,
    fresh: value.fresh && Number.isFinite(at) && age >= -tolerance && age <= observationLifetime,
    cards: value.cards.map(card => ageCard(card, observed, at)),
  };
}

// Only wake up when evidence will expire, including during a slow refresh.
export function backupExpiryTimes(data: BackupHealth | null, checkedAt: number): number[] {
  if (!data?.fresh) return [];
  const times = [Date.parse(data.generated_at) + observationLifetime + 1];
  for (const card of data.cards) {
    if (card.state === "verified") {
      times.push(Date.parse(card.local_at!) + snapshotLifetime + 1);
      times.push(Date.parse(card.audited_at!) + auditLifetime + 1);
    }
  }
  return [...new Set(times.filter(t => t > checkedAt && t <= times[0]))].sort((a, b) => a - b);
}

export function parseBackupHealth(value: unknown, at = Date.now()): BackupHealth {
  if (!Number.isFinite(at)) throw new Error("Invalid observation clock");
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid backup evidence");
  const root = value as Record<string, unknown>;
  if (!keys(root, ["schema", "generated_at", "cards"]) || root.schema !== 1 || !date(root.generated_at) || !Array.isArray(root.cards) || root.cards.length !== 2) throw new Error("Invalid backup evidence");
  const seen = new Set<string>();
  const dates = ["local_at", "local_verified_at", "copied_at", "audited_at", "next_backup_at", "next_copy_at"];
  const cards = root.cards.map(raw => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("Invalid backup evidence");
    const card = raw as Record<string, unknown>;
    if (!keys(card, ["role", "state", ...dates, "copies", "size_bytes", "tables"]) || (card.role !== "panel" && card.role !== "bot") || seen.has(card.role)) throw new Error("Invalid backup evidence");
    seen.add(card.role);
    if (!backupStates.includes(card.state as BackupHealthState) || !integer(card.copies, 512) || !integer(card.tables, 4096) || !integer(card.size_bytes, 2 ** 50) || dates.some(key => card[key] !== null && !date(card[key]))) throw new Error("Invalid backup evidence");
    if (card.state === "verified" && (card.copies === 0 || card.tables === 0 || card.size_bytes === 0 || ["local_at", "local_verified_at", "copied_at", "audited_at"].some(key => !date(card[key]) || Date.parse(card[key] as string) > at + tolerance))) throw new Error("Incomplete backup evidence");
    return card as BackupHealthCard;
  });
  return backupHealthAt({ schema: 1, generated_at: root.generated_at, cards, fresh: true }, at);
}

