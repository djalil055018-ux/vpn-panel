"use client";

import { useEffect, useTransition } from "react";
import { useRouter } from "next/navigation";

export function BroadcastRefresh() {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  useEffect(() => {
    const timer = setInterval(() => {
      if (document.visibilityState === "visible" && !pending) {
        startTransition(() => router.refresh());
      }
    }, 15000);
    return () => clearInterval(timer);
  }, [router, pending]);

  return <button type="button" className="button ghost" disabled={pending}
    onClick={() => startTransition(() => router.refresh())}>
    {pending ? "Обновление…" : "Обновить статистику"}
  </button>;
}
