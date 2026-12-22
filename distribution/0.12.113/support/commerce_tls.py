"""Managed renewal hook for the installer-owned ACME commerce certificate."""
from pathlib import Path
import os

HOOK=Path('/etc/letsencrypt/renewal-hooks/deploy/pauk-commerce-nginx')
LINEAGE='/etc/letsencrypt/live/pauk-commerce'
CONTENT=b'''#!/bin/sh
# PAUK commerce certificate renewal v1
set -eu
[ "${RENEWED_LINEAGE:-}" = "/etc/letsencrypt/live/pauk-commerce" ] || exit 0
/usr/sbin/nginx -t
/usr/bin/systemctl reload nginx
'''


def ensure(safety,run):
    if os.path.lexists(HOOK) and safety.read_file(HOOK)!=CONTENT:
        raise RuntimeError('An existing certificate renewal hook was preserved')
    safety.atomic_bytes(HOOK,CONTENT,0o700)
    run('systemctl','enable','--now','certbot.timer')
    run('systemctl','is-enabled','--quiet','certbot.timer')
    run('systemctl','is-active','--quiet','certbot.timer')
    return {'hook_sha256':safety.sha(HOOK),'hook':str(HOOK),'lineage':LINEAGE}


def verify(safety,run,receipt):
    if (not isinstance(receipt,dict) or set(receipt)!={'hook_sha256','hook','lineage'}
            or receipt['hook']!=str(HOOK) or receipt['lineage']!=LINEAGE
            or not os.path.lexists(HOOK) or safety.read_file(HOOK)!=CONTENT
            or safety.sha(HOOK)!=receipt['hook_sha256'] or HOOK.stat().st_mode&0o777!=0o700):
        raise RuntimeError('Managed certificate renewal is missing or changed')
    run('systemctl','is-enabled','--quiet','certbot.timer')
    run('systemctl','is-active','--quiet','certbot.timer')
