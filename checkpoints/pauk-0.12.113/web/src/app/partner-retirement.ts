"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requireSession } from "@/lib/auth";
import { getTenantAPICredentials, getTenants, revokeTenantAPICredential } from "@/lib/control-plane";
import { activePartnerKeyIDs } from "@/lib/reseller-values";
import { archiveSellerShop } from "@/lib/seller-admin";

type Result = { error?: string };
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;

export async function archiveShopAction(_: Result, form: FormData): Promise<Result> {
  if ((await requireSession()).role !== "owner") return { error: "Это действие доступно только владельцу панели." };
  const id = String(form.get("id") ?? "");
  const confirmation = String(form.get("confirmation") ?? "").trim();
  if (!/^[1-9][0-9]{0,9}$/.test(id) || Number(id) > 2147483647 || form.get("confirm") !== "yes" ||
      confirmation !== `УДАЛИТЬ ${id}`) return { error: "Проверьте номер магазина и подтвердите удаление." };
  try {
    const ok = await archiveSellerShop(Number(id), {
      expected_name: String(form.get("expected_name") ?? form.get("name") ?? ""), expected_slug: String(form.get("slug") ?? ""),
      expected_status: String(form.get("status") ?? ""), confirmation,
    });
    if (!ok) return { error: "Карточка магазина изменилась. Обновите страницу и проверьте данные." };
  } catch {
    return { error: "Не удалось подтвердить удаление. Обновите страницу и проверьте статус магазина." };
  }
  revalidatePath("/partners/stores");
  revalidatePath(`/partners/stores/${id}/cabinet`);
  revalidatePath("/partners/referrals");
  redirect(`/partners/stores?store=${id}`);
}

export async function removePartnerAction(_: Result, form: FormData): Promise<Result> {
  if ((await requireSession()).role !== "owner") return { error: "Это действие доступно только владельцу панели." };
  const tenant = String(form.get("tenant") ?? "");
  const keys = String(form.get("keys") ?? "");
  const confirmation = String(form.get("confirmation") ?? "").trim();
  if (!uuid.test(tenant) || form.get("confirm") !== "yes" || !confirmation || !keys) {
    return { error: "Введите название и подтвердите отзыв связанных ключей." };
  }
  let attempted = false;
  try {
    const selected = (await getTenants()).find(item => item.id === tenant);
    if (!selected || selected.name.trim() !== confirmation) return { error: "Название владельца не совпадает." };
    const active = activePartnerKeyIDs(await getTenantAPICredentials(tenant), tenant, Date.now());
    if (!active.length || active.join(",") !== keys) {
      return { error: "Список ключей изменился. Обновите страницу и проверьте его заново." };
    }
    // Only IDs read back from this tenant's current list. Each revocation in
    // the controller also revokes credentials delegated through that key.
    attempted = true;
    for (const id of active) await revokeTenantAPICredential(id);
    if (activePartnerKeyIDs(await getTenantAPICredentials(tenant), tenant, Date.now()).length) {
      return { error: "Остались действующие партнёрские ключи. Проверьте обновлённый список." };
    }
  } catch {
    return { error: attempted
      ? "Часть ключей могла быть отозвана. Проверьте состояние в разделе «Доступ к API» перед повтором."
      : "Не удалось проверить доступ партнёра. Обновите страницу." };
  } finally {
    if (attempted) {
      revalidatePath("/api-access");
      revalidatePath("/partners");
    }
  }
  redirect(`/partners?tenant=${tenant}`);
}
