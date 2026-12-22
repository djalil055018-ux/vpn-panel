import { redirect } from "next/navigation";
import { WorkshopGate, workshopMetadata } from "@/app/workshop-gate";
import { getSession } from "@/lib/auth";
import { waitingForPanel, workshopEnabled } from "@/lib/workshop";

export async function generateMetadata() {
  return workshopEnabled() ? workshopMetadata : {};
}

export default async function Home() {
  if (workshopEnabled()) {
    if (await waitingForPanel()) redirect("/login");
    const session = await getSession();
    if (!session) return <WorkshopGate />;
    if (session.role === "monitor") redirect("/monitor");
  }
  redirect("/dashboard");
}
