#!/usr/bin/env python3
"""Export only identity/fingerprint mappings, using a read-only DB transaction."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

SQL = """
BEGIN READ ONLY;
SET LOCAL statement_timeout='8s';
SELECT json_build_object(
 'tenant',(SELECT tenant_id FROM bot_profiles WHERE state='active'),
 'aliases',COALESCE((SELECT json_agg(json_build_array(a.alias,a.legacy_id))
  FROM bot_subscription_aliases a JOIN bot_accounts b USING(tenant_id,legacy_id)
  WHERE a.state='active' AND b.deleted_at IS NULL AND a.tenant_id=(SELECT tenant_id FROM bot_profiles WHERE state='active')),'[]'::json),
 'native',COALESCE((SELECT json_agg(json_build_array(encode(s.token_hash,'hex'),b.legacy_id))
  FROM vpn_client_subscriptions s JOIN bot_accounts b ON b.client_id=s.client_id AND b.tenant_id=s.tenant_id
  WHERE s.status='active' AND b.deleted_at IS NULL AND s.tenant_id=(SELECT tenant_id FROM bot_profiles WHERE state='active')),'[]'::json));
COMMIT;
"""


def main():
    command = ['/usr/bin/docker','exec','-i','vpn-platform-postgres','sh','-ec',
        'exec psql -X -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"']
    result = subprocess.run(command, input=SQL, text=True, capture_output=True, timeout=12)
    if result.returncode:
        raise SystemExit('Subscription account mapping failed')
    source = json.loads(next(line for line in result.stdout.splitlines() if line.startswith('{')))
    if not source.get('tenant'):
        raise SystemExit('No active bot identity')
    mapping = {}
    for alias, account in source['aliases']:
        mapping['h:'+hashlib.sha256(alias.encode()).hexdigest()] = account
    for fingerprint, account in source['native']:
        mapping['n:'+fingerprint] = account
    directory = Path('/var/lib/pauk-subscription-activity')
    target = directory/'accounts.json'
    temporary = directory/'accounts.json.tmp'
    with temporary.open('w', encoding='utf-8') as stream:
        json.dump({'generated_at': time.time(), 'tenant_id':source['tenant'], 'accounts': mapping}, stream, separators=(',', ':'))
    os.chown(temporary, 0, directory.stat().st_gid)
    temporary.chmod(0o640)
    temporary.replace(target)


if __name__ == '__main__':
    main()
