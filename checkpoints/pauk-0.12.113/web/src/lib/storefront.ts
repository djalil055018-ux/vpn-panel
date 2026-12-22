import "server-only";
import { createHash } from "node:crypto";
import { headers } from "next/headers";
import { cache } from "react";
import { installationOrigin } from "@/lib/installation-origin";
import type { Plan } from "@/components/customer-commerce";

export type Storefront = {
  slug: string;
  name: string;
  description: string;
  accent: string;
  plans: Plan[];
};
export type StorefrontTab = "subscriptions" | "plans" | "renew" | "payments";

// Only the public catalog crosses the server/client boundary.
export const getStorefront = cache(async (slug: string): Promise<Storefront | null> => {
  if (!/^[A-Za-z0-9_-]{1,40}$/.test(slug)) return null;
  const origin = installationOrigin(process.env.CUSTOMER_COMMERCE_ORIGIN);
  if (!origin) throw new Error("Storefront unavailable");
  const client = createHash("sha256").update((await headers()).get("x-real-ip") || "anonymous").digest("hex");
  const response = await fetch(new URL(`/api/web/email/shops/${slug}`, origin), {
    headers: { Accept: "application/json", "X-Pauk-Client": client, "X-Pauk-Bridge": process.env.CUSTOMER_PORTAL_BRIDGE_SECRET || "" },
    redirect: "error", cache: "no-store", signal: AbortSignal.timeout(9000),
  });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error("Storefront unavailable");
  const { shop, plans } = await response.json();
  if (shop?.slug !== slug || typeof shop.name !== "string" || !shop.name.trim() || !Array.isArray(plans)) {
    throw new Error("Invalid storefront");
  }
  return {
    slug, name: shop.name,
    description: typeof shop.description === "string" ? shop.description : "",
    accent: typeof shop.accent === "string" && /^#[0-9a-f]{6}$/i.test(shop.accent) ? shop.accent : "#c0fa34",
    plans: plans.map(({ id, name, description, days, rub, devices, traffic_gb }: Plan) => (
      { id, name, description, days, rub, devices, traffic_gb, stars: 0 }
    )),
  };
});
