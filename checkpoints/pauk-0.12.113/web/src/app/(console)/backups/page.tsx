import { notFound } from "next/navigation";
import { requireSession } from "@/lib/auth";
import { readBackupHealth } from "@/lib/backup-health";
import { BackupMonitor } from "@/components/backup-monitor";

export const dynamic = "force-dynamic";

export default async function BackupsPage() {
  if ((await requireSession()).role !== "owner") notFound();
  const data = await readBackupHealth();
  const checkedAt = Date.now();
  return <BackupMonitor key={checkedAt} initial={data} checkedAt={checkedAt} />;
}
