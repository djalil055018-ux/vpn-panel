"""Deterministic file plan for an owned native observer installation.

This module does not write files, create users, change active timers or start
services. The caller must own the installation and preserve an existing nonce.
"""
import hashlib
import json
from pathlib import Path
import re
from uuid import UUID

CODE = Path('/usr/local/share/pauk-subscription-activity')
CONFIG = CODE / 'config.json'
ENV = Path('/etc/vpn-platform/observer-v2/observer.env')
STATE = Path('/var/lib/pauk-subscription-activity-v2')
MAP = Path('/var/lib/pauk-subscription-activity-map')
LOGS = Path('/var/lib/pauk-subscription-activity-logs')
SYSUSERS = Path('/etc/sysusers.d/vpn-platform-subscription-activity.conf')
ROTATE = Path('/etc/logrotate.d/vpn-platform-subscription-activity')
UNITS = Path('/etc/systemd/system')
SERVICE = 'vpn-platform-subscription-activity.service'
PUBLISHER = 'vpn-platform-subscription-account-map.service'
TIMER = 'vpn-platform-subscription-account-map.timer'
DROPIN = UNITS / 'vpn-platform-managed-backup.service.d/observer.conf'
USER = 'vpnplatform-activity'
VALIDATOR = 'vpnplatform-backup-check'
FILES = ('common.py', 'service.py', 'account_map.py', 'snapshot.py', 'activity.js')


def configuration(tenant, key, nonce, port=19449):
    if (str(UUID(tenant)) != tenant or not re.fullmatch('[a-f0-9]{48}', nonce)
            or not re.fullmatch('[a-zA-Z0-9_-]{43,128}', key)
            or type(port) is not int or not 1024 <= port <= 65535):
        raise ValueError('Invalid native observer configuration')
    return {'schema':1, 'purpose':'pauk-subscription-activity-v2', 'tenant_id':tenant,
            'nonce':nonce,'port':port,'key_sha256':hashlib.sha256(key.encode()).hexdigest(),
            'data_directory':str(STATE), 'map_directory':str(MAP), 'log_directory':str(LOGS)}


def files(source, tenant, key, nonce, port=19449):
    cfg = configuration(tenant, key, nonce, port)
    records = {CODE / name: ((source / name).read_bytes(), 0o644) for name in FILES}
    records[CONFIG] = ((json.dumps(cfg, sort_keys=True) + '\n').encode(), 0o644)
    records[ENV] = (('PAUK_STORE_DIRECTORY_KEY=' + key + '\n').encode(), 0o600)
    records[SYSUSERS] = (f'''u {USER} - "PAUK subscription activity" /nonexistent /usr/sbin/nologin
u {VALIDATOR} - "PAUK backup validation" /nonexistent /usr/sbin/nologin
'''.encode(), 0o644)
    records[ROTATE] = (f'''{LOGS}/events.log {{
    size 16M
    rotate 12
    notifempty
    nocompress
    nocopytruncate
    create 0640 root {USER}
    postrotate
        /usr/sbin/nginx -s reopen
    endscript
}}
'''.encode(), 0o644)
    common = '''NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
LimitCORE=0
'''
    records[UNITS / PUBLISHER] = (f'''[Unit]
Description=Publish the PAUK subscription account map
After=docker.service vpn-platform-control-plane.service
[Service]
Type=oneshot
UMask=0077
{common}ReadWritePaths={MAP}
TimeoutStartSec=90
ExecStart=/usr/bin/python3 -I -B {CODE}/account_map.py --config {CONFIG}
'''.encode(), 0o644)
    records[UNITS / TIMER] = (f'''[Unit]
Description=Refresh the PAUK subscription account map
[Timer]
OnBootSec=20s
OnUnitInactiveSec=45s
AccuracySec=5s
Unit={PUBLISHER}
[Install]
WantedBy=timers.target
'''.encode(), 0o644)
    records[UNITS / SERVICE] = (f'''[Unit]
Description=PAUK subscription activity
Wants={PUBLISHER}
After={PUBLISHER}
[Service]
Type=simple
User={USER}
Group={USER}
EnvironmentFile={ENV}
UMask=0027
{common}ReadWritePaths={STATE}
RestrictAddressFamilies=AF_UNIX AF_INET
ExecStart=/usr/bin/python3 -I -B {CODE}/service.py --config {CONFIG}
Restart=on-failure
RestartSec=10
[Install]
WantedBy=multi-user.target
'''.encode(), 0o644)
    # The observer UID needs access to its own SQLite shared-memory sidecar
    # inside the managed backup unit. Only the dedicated runtime is shared with
    # the independent validator. The application environment stays protected.
    records[DROPIN] = (f'''[Service]
RuntimeDirectory=pauk-observer-snapshots
RuntimeDirectoryMode=0711
ReadWritePaths=/run/pauk-observer-snapshots {STATE}
'''.encode(), 0o644)
    return records
