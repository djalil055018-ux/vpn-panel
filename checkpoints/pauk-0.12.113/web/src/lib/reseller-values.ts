export type ResellerCredential = { id: string; name: string; role: string; expires_at: string; revoked_at: string | null };
export type ResellerChild = { id: string; name: string; created_at: string; client_count: number; service_count: number; credentials?: ResellerCredential[] };

export function activePartnerKeyIDs(keys: (ResellerCredential & { tenant_id: string })[], tenant: string, now: number) {
  return keys.filter(key => key.tenant_id === tenant && key.role === "reseller" && !key.revoked_at && Date.parse(key.expires_at) > now)
    .map(key => key.id).sort();
}
