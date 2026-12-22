"use client";

import { useActionState } from "react";
import { markReferralPayout, type PayoutState } from "@/app/referral-payout-actions";

export function ReferralPayoutForm({ partner, currency, available, requestID }: {
  partner: number; currency: "RUB" | "XTR"; available: boolean; requestID: string;
}) {
  const initial: PayoutState = { requestID };
  const [state, action, pending] = useActionState(markReferralPayout, initial);
  return <details>
    <summary>Отметить выплату</summary>
    <form action={action} className="portal-form">
      <input type="hidden" name="partner" value={partner} />
      <input type="hidden" name="currency" value={currency} />
      <label>Уже переведено, {currency === "RUB" ? "₽" : "Stars"}
        <input name="amount" autoComplete="off" required maxLength={12}
          inputMode={currency === "RUB" ? "decimal" : "numeric"} disabled={pending || !available} />
      </label>
      <button className="button" disabled={pending || !available}>
        {pending ? "Записываем…" : "Записать перевод"}
      </button>
      {state.message && <p role="status" className={state.ok ? "plan-feedback" : "plan-feedback error"}>{state.message}</p>}
      {!available && <p className="plan-muted">Сейчас нет суммы, доступной к выплате без заявки.</p>}
    </form>
  </details>;
}
