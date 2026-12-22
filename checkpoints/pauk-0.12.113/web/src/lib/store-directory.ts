import "server-only";
import { installationOrigin } from "@/lib/installation-origin";

type Shop = {
  id: number;
  name: string;
  slug: string;
  status: string;
  owner_id?: string | null;
  owner_username?: string | null;
  bot_status?: string;
  client_count?: number;
};

type Subscription = {
  account_id: string;
  name: string | null;
  status: string | null;
  expires_at: string | null;
  device_limit: number | null;
  source: string;
};

type Customer = {
  id: number;
  telegram_id: string | null;
  email?: string | null;
  username: string | null;
  name: string;
  referred_at: string | null;
  subscriptions: Subscription[];
};

export type StoreDirectory = {
  shops?: Shop[];
  shop?: Shop;
  clients?: Customer[];
  total: number;
  page: number;
  size: number;
};

export async function getStoreDirectory(store: number | null, page: number, archived = false): Promise<StoreDirectory> {
  const params = new URLSearchParams({ page: String(page) });
  if (store !== null) params.set("store", String(store));
  else if (archived) params.set("archived", "true");
  return getDirectory<StoreDirectory>("store-directory", params);
}

async function directoryRequest(path: "store-directory" | "referrals" | "referral-payouts" | "subscription-notice" | "subscription-reminders", options: { params?: URLSearchParams; body?: object }) {
  const origin = installationOrigin(process.env.CUSTOMER_COMMERCE_ORIGIN);
  const key = process.env.PAUK_STORE_DIRECTORY_KEY;
  if (!origin || !key || key.length < 32) throw new Error("Store directory unavailable");
  const url = new URL(`/api/internal/pauk/${path}`, origin);
  if (options.params) url.search = options.params.toString();
  return fetch(url, {
    method: options.body ? "POST" : "GET",
    body: options.body ? JSON.stringify(options.body) : undefined,
    headers: { "X-Pauk-Store-Directory-Key": key, Accept: "application/json", ...(options.body ? { "Content-Type": "application/json" } : {}) },
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(9000),
  });
}

export async function getDirectory<T>(path: "store-directory" | "referrals" | "subscription-notice", params: URLSearchParams): Promise<T> {
  const result = await directoryRequest(path, { params });
  if (!result.ok) throw new Error("Store directory unavailable");
  return result.json();
}

export async function recordReferralPayout(body: { partner_id: number; currency: "RUB" | "XTR"; amount_minor: number; request_id: string; owner_account_id: string }) {
  const result = await directoryRequest("referral-payouts", { body });
  if (result.ok) return { recorded: true } as const;
  if (result.status === 409) return { recorded: false, reason: (await result.json()).detail as string } as const;
  throw new Error("Referral payout could not be confirmed");
}

export async function queueSubscriptionReminder(body: { request_id: string; owner_account_id: string }) {
  const result = await directoryRequest("subscription-reminders", { body });
  if (result.ok) return { queued: true, run: await result.json() as { id: string; total: number; status: string } } as const;
  if (result.status === 409) return { queued: false, reason: (await result.json()).detail as string } as const;
  throw new Error("Reminder queue could not be confirmed");
}
