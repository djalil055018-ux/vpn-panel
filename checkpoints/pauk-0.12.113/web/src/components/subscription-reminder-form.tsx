"use client";

import { useActionState } from "react";
import { sendSubscriptionReminder, type ReminderState } from "@/app/subscription-reminder-actions";

export function SubscriptionReminderForm({ requestID, eligible, available, active }: {
  requestID: string; eligible: number; available: boolean; active: boolean;
}) {
  const [state, action, pending] = useActionState(sendSubscriptionReminder, { requestID } as ReminderState);
  return <form action={action}>
    <button className="button" disabled={pending || !available || active || eligible === 0 || state.accepted}>
      {pending ? "Проверяем получателей…" : active ? "Напоминание отправляется…" : state.accepted ? "Напоминание запущено" : `Напомнить клиентам со старой ссылкой (${eligible})`}
    </button>
    {state.message && <p role="status" className={state.accepted ? "plan-feedback" : "plan-feedback error"}>{state.message}</p>}
  </form>;
}
