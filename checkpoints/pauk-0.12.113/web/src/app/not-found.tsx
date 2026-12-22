import type { Metadata } from "next";
import { StatusPage } from "@/components/status-page";

export const metadata: Metadata = {
  title: "Страница не найдена · PAUK",
  description: "Проверьте адрес или перейдите в свой кабинет.",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export default function NotFound() {
  return <StatusPage kind="missing" />;
}
