"use client";

import { StatusPage } from "@/components/status-page";

// Keep the exception outside the UI. A retry refreshes the route data.
export default function SectionError({ retry, reset }: {
  retry?: () => void;
  reset: () => void;
}) {
  return <StatusPage kind="section" recover={retry ?? reset} />;
}
