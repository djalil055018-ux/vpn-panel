import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { CustomerPortal } from "@/components/customer-portal";
import { getStorefront, type StorefrontTab } from "@/lib/storefront";
import "../../sub/subscription.css";
import "../../sub/customer.css";
import "../../sub/commerce.css";
import "./storefront.css";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type Props = { params: Promise<{ slug: string }>; searchParams: Promise<{ tab?: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const store = await getStorefront((await params).slug);
  return {
    title: store?.name || "Магазин недоступен",
    description: store?.description || "Тарифы и управление подпиской VPN",
    robots: { index: false, follow: false, nocache: true },
    referrer: "no-referrer",
  };
}

export default async function Shop({ params, searchParams }: Props) {
  const store = await getStorefront((await params).slug);
  if (!store) notFound();
  const { tab } = await searchParams;
  const start: StorefrontTab = tab === "plans" || tab === "renew" || tab === "payments" ? tab : "subscriptions";
  return <CustomerPortal key={store.slug + "/" + start} store={store} start={start} />;
}
