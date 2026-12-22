"""Host actions for the native subscription history installer."""
import grp
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import ssl
import stat
import subprocess
import time
from uuid import UUID


class HostError(RuntimeError):
    """Only constant diagnostics are suitable for the installer output."""


def need(condition, reason):
    if not condition:
        raise HostError(reason)


def command(*args, timeout=100):
    proc = subprocess.run(args, capture_output=True, timeout=timeout)
    if proc.returncode:
        raise HostError(Path(args[0]).name + ' failed. Check the local service status.')
    return proc.stdout


def properties(unit):
    keys = ('ActiveState', 'LoadState', 'FragmentPath', 'DropInPaths', 'MainPID', 'UnitFileState')
    data = command('systemctl', 'show', unit, '--property=' + ','.join(keys))
    return dict(line.split('=', 1) for line in data.decode().splitlines() if '=' in line)


def role_absent(name):
    for lookup in (pwd.getpwnam, grp.getgrnam):
        try:
            lookup(name)
        except KeyError:
            continue
        raise HostError('An existing service account needs explicit adoption')


class Panel:
    def __init__(self, layout, recovery, pg, safety):
        self.L, self.rec, self.pg, self.safety = layout, recovery, pg, safety
        self.history_started_at = None
        self.units = (layout.SERVICE, layout.PUBLISHER, layout.TIMER)

    def verify_panel(self, binding):
        self.safety.ready('0.12.113', upgraded=True)
        source = self.safety.source_database_identity()
        tenant = str(UUID(binding.tenant))
        # Confirm both the operator's tenant and its subscription base through
        # the controller's actual database in a read-only transaction.
        session = self.pg.Snapshot('vpn-platform-postgres')
        try:
            session.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;')
            result = session.query("SELECT subscription_base FROM bot_profiles "
                                   "WHERE tenant_id='%s' AND state='active' AND profile_kind='native';" % tenant)
            need(result == [binding.subscription_origin + '/sub/'],
                 'Active native tenant or subscription address differs')
        finally:
            session.close()
        need(source == self.safety.source_database_identity(), 'Panel database source changed')
        need(properties('nginx.service')['ActiveState'] == 'active', 'Start the panel web server first')

    def preflight(self):
        for program in ('nginx','systemd-sysusers','systemd-analyze','logrotate'):
            need(shutil.which(program), 'Install the required system packages first')
        for unit in self.units:
            need(properties(unit)['LoadState'] == 'not-found' and not os.path.lexists(self.L.UNITS/(unit+'.d')),
                 'An existing systemd unit or override was preserved')
        for account in (self.L.USER, self.L.VALIDATOR):
            role_absent(account)
        need(pwd.getpwnam('www-data').pw_uid > 0, 'Expected a separate Nginx worker')
        with socket.socket() as test:
            test.bind(('127.0.0.1', 19449))
        command('nginx', '-t')

    def identities(self):
        command('systemd-sysusers', str(self.L.SYSUSERS))
        self.account()

    def account(self):
        reader, checker = self.rec.identities(self.L.USER, self.L.VALIDATOR)
        nginx = pwd.getpwnam('www-data')
        for record in (reader, checker):
            group = grp.getgrgid(record.pw_gid)
            need(record.pw_uid != nginx.pw_uid and record.pw_shell == '/usr/sbin/nologin'
                 and record.pw_dir == '/nonexistent' and group.gr_name == record.pw_name
                 and not set(group.gr_mem) - {record.pw_name}
                 and set(os.getgrouplist(record.pw_name, record.pw_gid)) == {record.pw_gid},
                 'The dedicated observer identities differ from the installed plan')
        return reader

    def enable_log_reopen(self):
        # Rotation sends USR1. The Nginx worker needs search permission to
        # reopen the existing file. Only root can create or rename entries.
        self.rec.parents(self.L.LOGS)
        s = self.L.LOGS.lstat()
        need(s.st_gid == self.account().pw_gid and stat.S_IMODE(s.st_mode) in (0o750,0o751),
             'Existing observer event directory was preserved')
        if not s.st_mode & 1:
            self.L.LOGS.chmod(0o751)
            self.rec.sync(self.L.LOGS)

    def system(self):
        loaded = {}
        for unit in self.units:
            item = properties(unit)
            need(item['LoadState'] == 'loaded' and item['FragmentPath'] == str(self.L.UNITS/unit)
                 and not item['DropInPaths'] and not os.path.lexists(self.L.UNITS/(unit+'.d')),
                 'Unexpected activity unit or drop-in')
            loaded[unit] = item
        backup = properties('vpn-platform-managed-backup.service')
        need(str(self.L.DROPIN) in backup['DropInPaths'].split(), 'Missing backup support for activity')
        return loaded

    def start(self, binding):
        L = self.L
        command('systemctl', 'daemon-reload')
        self.system()
        command('systemd-analyze', 'verify', *self.units, 'vpn-platform-managed-backup.service')
        command('logrotate', '-d', str(L.ROTATE))
        command('systemctl', 'start', L.PUBLISHER, timeout=120)
        command('systemctl', 'enable', '--now', L.TIMER, L.SERVICE, timeout=150)
        self.verify(binding, require_active=True)

    def reload(self):
        command('nginx', '-t')
        command('systemctl', 'reload', 'nginx.service')

    def report(self, binding, *, https):
        # Connect only to loopback. The HTTPS check still uses the installed
        # public hostname for certificate and SNI verification.
        if https:
            conn = http.client.HTTPSConnection(binding.panel_host, timeout=4, context=ssl.create_default_context())
            conn._create_connection = lambda *a, **k: socket.create_connection(('127.0.0.1', 443), timeout=4)
        else:
            conn = http.client.HTTPConnection('127.0.0.1', 19449, timeout=4)
        try:
            conn.request('GET', '/_internal/subscription-activity',
                         headers={'X-Pauk-Store-Directory-Key':binding.key, 'Accept':'application/json'})
            response = conn.getresponse()
            if response.status != 200:
                return False
            raw = response.read((64 << 20) + 1)
            if len(raw) > (64 << 20):
                return False
            result = json.loads(raw)
            if self.history_started_at is not None:
                expected = datetime.fromtimestamp(self.history_started_at, timezone.utc).isoformat()
                if result.get('started_at') != expected:
                    return False
            return (result.get('tenant_id') == binding.tenant and result.get('version') == self.rec.VERSION and
                    isinstance(result.get('accounts'), dict) and bool(result.get('started_at')))
        finally:
            conn.close()

    def wait(self, binding, *, https):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                if self.report(binding, https=https):
                    return
            except (OSError, ValueError, http.client.HTTPException):
                pass
            time.sleep(.4)
        raise HostError('The observer did not confirm the expected tenant and version')

    def test_route(self, binding):
        self.wait(binding, https=True)

    def storage(self):
        L = self.L
        reader = self.account()
        self.rec.parents(L.STATE.parent)
        self.rec.parents(L.MAP)
        self.rec.parents(L.LOGS)
        for directory, uid, mode in ((L.MAP, 0, 0o750), (L.LOGS, 0, 0o751), (L.STATE, reader.pw_uid, 0o750)):
            info = directory.lstat()
            need(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
                 == (uid, reader.pw_gid, mode), 'Unexpected account or data directory')
        marker = json.loads(self.rec.read(L.MAP/'.pauk-owner.json', 1024))
        cfg = json.loads(self.rec.read(L.CONFIG, 16384))
        need(marker == {'nonce':cfg['nonce'], 'purpose':'pauk-subscription-activity-map-directory-v2',
                        'path':str(L.MAP)}, 'Unexpected map identity')
        return reader

    def resume_activation(self):
        """Only for an explicitly resumed, still marked first installation."""
        L = self.L
        state = self.system()
        reader = self.storage()
        # The proxy phase is written after the first successful report.
        # Starting the observer with a missing file would create empty history.
        with self.rec.regular(L.STATE/'activity.sqlite3', self.rec.LIMIT, uid=reader.pw_uid) as db:
            info = os.fstat(db.fileno())
            need(info.st_gid == reader.pw_gid and stat.S_IMODE(info.st_mode) == 0o640
                 and db.read(16) == b'SQLite format 3\0', 'Restore the existing activity database first')
        units = (L.TIMER, L.SERVICE)
        for name in units:
            need(state[name]['UnitFileState'] in ('enabled', 'disabled')
                 and state[name]['ActiveState'] in ('active', 'inactive', 'failed'),
                 'Check the existing observer units before resuming installation')
        disabled = [name for name in units if state[name]['UnitFileState'] == 'disabled']
        stopped = [name for name in units if state[name]['ActiveState'] != 'active']
        # The old mapping may have expired while the installer was offline.
        # Joining the normal publisher also validates the current tenant.
        command('systemctl', 'start', L.PUBLISHER, timeout=120)
        if disabled:
            command('systemctl', 'enable', *disabled, timeout=150)
        if stopped:
            command('systemctl', 'start', *stopped, timeout=150)

    def verify(self, binding, *, require_active):
        L = self.L
        state = self.system()
        self.storage()
        status = {'timer': state[L.TIMER]['ActiveState'] == 'active',
                  'observer': state[L.SERVICE]['ActiveState'] == 'active'}
        for name in (L.TIMER,L.SERVICE):
            need(state[name]['ActiveState'] in ('active','inactive'), 'Observer or timer is not ready')
        if require_active:
            need(all(status.values()) and all(state[name]['UnitFileState'] == 'enabled'
                                               for name in (L.TIMER, L.SERVICE)),
                 'Complete the first service launch before publishing')
            self.wait(binding, https=False)
        elif all(status.values()):
            self.test_route(binding)
        return status
