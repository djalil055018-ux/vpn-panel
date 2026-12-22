import "server-only";
import { constants } from "node:fs";
import { open, lstat } from "node:fs/promises";
import { dirname } from "node:path";
import { getSession } from "@/lib/auth";

import { parseBackupHealth, type BackupHealth } from "@/lib/backup-health-schema";
export type { BackupHealthCard, BackupHealthState } from "@/lib/backup-health-schema";

export async function readBackupHealth(): Promise<BackupHealth | null> {
  if ((await getSession())?.role !== "owner") throw new Error("Owner access required");
  const path = process.env.PAUK_BACKUP_HEALTH_FILE || "/var/lib/pauk-backup-health/summary.json";
  try {
    const parent = await lstat(/*turbopackIgnore: true*/ dirname(path));
    if (!parent.isDirectory() || parent.uid !== 0 || (parent.mode & 0o022)) throw new Error("Unsafe backup evidence");
    const file = await open(/*turbopackIgnore: true*/ path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const meta = await file.stat();
      if (!meta.isFile() || meta.uid !== 0 || meta.nlink !== 1 || (meta.mode & 0o022) || meta.size > 16384) throw new Error("Unsafe backup evidence");
      const data = Buffer.alloc(16385);
      const { bytesRead } = await file.read(data, 0, data.length, 0);
      if (bytesRead > 16384 || bytesRead !== meta.size) throw new Error("Invalid backup evidence size");
      return parseBackupHealth(JSON.parse(data.subarray(0, bytesRead).toString("utf8")));
    } finally { await file.close(); }
  } catch { return null; }
}
