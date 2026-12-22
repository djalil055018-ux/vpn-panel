"use server";

import { revalidatePath } from "next/cache";
import { requireSession } from "@/lib/auth";
import { queueSubscriptionReminder } from "@/lib/store-directory";

export type ReminderState = { requestID: string; accepted?: boolean; message?: string };

export async function sendSubscriptionReminder(state: ReminderState): Promise<ReminderState> {
  const session = await requireSession();
  const error = (message: string) => ({ requestID: state.requestID, message });
  if (session.role !== "owner") return error("Отправить напоминание может только владелец панели.");
  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(state.requestID)) {
    return error("Обновите страницу и повторите попытку.");
  }
  try {
    const result = await queueSubscriptionReminder({ request_id: state.requestID, owner_account_id: session.accountID });
    if (!result.queued) {
      if (result.reason === "activity_unavailable") return error("Учёт переходов недоступен. Повторите позже — без проверки адресов отправка не запускается.");
      return error("Не удалось запустить напоминание. Обновите страницу и проверьте рассылку.");
    }
    revalidatePath("/broadcasts/subscription");
    return { requestID: state.requestID, accepted: true, message: result.run.total
      ? `Напоминание запущено для ${result.run.total} клиентов. Результат отправки обновляется ниже.`
      : "Сейчас нет клиентов со старой ссылкой, которым нужно отправить напоминание." };
  } catch {
    return error("Не удалось подтвердить запуск. Проверьте статистику и повторите этой же кнопкой — повторный запрос не создаст дубликаты.");
  }
}
