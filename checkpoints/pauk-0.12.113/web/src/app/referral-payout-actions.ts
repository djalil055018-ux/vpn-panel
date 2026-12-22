"use server";

import { randomUUID } from "node:crypto";
import { revalidatePath } from "next/cache";
import { requireSession } from "@/lib/auth";
import { recordReferralPayout } from "@/lib/store-directory";

export type PayoutState = { requestID: string; ok?: boolean; message?: string };

export async function markReferralPayout(state: PayoutState, form: FormData): Promise<PayoutState> {
  const session = await requireSession();
  const error = (message: string) => ({ requestID: state.requestID, ok: false, message });
  if (session.role !== "owner") return error("Отметить выплату может только владелец панели.");

  const partner = String(form.get("partner") ?? "");
  const currency = form.get("currency");
  const raw = String(form.get("amount") ?? "").trim();
  if (!/^[1-9][0-9]{0,9}$/.test(partner) || Number(partner) > 2_147_483_647 ||
    (currency !== "RUB" && currency !== "XTR") ||
    !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(state.requestID)) {
    return error("Обновите страницу и повторите попытку.");
  }
  if (!(currency === "RUB" ? /^[0-9]{1,9}(?:[.,][0-9]{1,2})?$/ : /^[0-9]{1,9}$/).test(raw)) {
    return error(currency === "RUB" ? "Введите сумму в рублях, до двух знаков после запятой." : "Введите целое число Stars.");
  }
  const [whole, fraction = ""] = raw.replace(",", ".").split(".");
  const amount = currency === "RUB" ? Number(whole) * 100 + Number(fraction.padEnd(2, "0")) : Number(whole);
  if (amount <= 0) return error("Сумма должна быть больше нуля.");
  try {
    const result = await recordReferralPayout({ partner_id: Number(partner), currency, amount_minor: amount,
      request_id: state.requestID, owner_account_id: session.accountID });
    if (!result.recorded) {
      if (result.reason === "insufficient_available") return error("Сумма превышает остаток, доступный без заявки. Обновите отчёт.");
      if (result.reason === "partner_missing") return error("Партнёр не найден.");
      return error("Этот запрос уже использован. Обновите отчёт перед новой записью.");
    }
  } catch {
    return error("Не удалось подтвердить запись. Проверьте журнал. При повторе укажите ту же сумму.");
  }
  revalidatePath("/partners/referrals");
  return { requestID: randomUUID(), ok: true, message: "Выплата записана. Остаток обновлён." };
}
