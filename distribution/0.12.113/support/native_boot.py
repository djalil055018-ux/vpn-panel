"""Add a bounded, shared cold-start wait to the three stock CP178 workers.

Called by the verified 0.12.113 native installer. Never edits the original
units or timers. An interrupted prefix is safe to complete on the next run.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

JOBS = {
    'vpn-platform-access-reconciler.service': '5adcd34f3a05fdfcda02e7a97af2e76dc37a012930a9aa53d7e2f72206d7cdd2',
    'vpn-platform-incident-monitor.service': '893c67577cb368f93315ef92b25349b6d98e268033c511589f6257a2e587e7eb',
    'vpn-platform-webhook-dispatcher.service': '0cf82d462e17c35348e19c4493d94a358e03e95faf1fc6b5356c570beab9846d',
}
WAIT = 'vpn-platform-job-readiness.service'
SCRIPT = '/usr/local/libexec/vpn-platform/job-readiness.py'
DROP = '60-pauk-job-readiness.conf'
UNIT = f"""[Unit]
Description=Wait once for PAUK controller startup
After=docker.service vpn-platform-control-plane.service

[Service]
Type=oneshot
User=vpnplatform
Group=vpnplatform
ExecStart=/usr/bin/python3 -I -B {SCRIPT}
RemainAfterExit=yes
SuccessExitStatus=75
TimeoutStartSec=25
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
RestrictAddressFamilies=AF_INET
StandardError=journal
""".encode()
DEPENDENCY = f"""[Unit]
Wants={WAIT}
After={WAIT}
""".encode()
PROPERTIES = ('Id', 'Names', 'LoadState', 'FragmentPath', 'DropInPaths',
              'NeedDaemonReload', 'After', 'Wants')


def control(*args):
    result = subprocess.run(['/usr/bin/systemctl', *args], capture_output=True, timeout=60,
                            stdin=subprocess.DEVNULL, env={'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'})
    if result.returncode and not (result.returncode == 4 and args[0] == 'show'
                                  and b'LoadState=not-found' in result.stdout.splitlines()):
        raise RuntimeError(f'Cannot verify systemd operation {args[0]}. Check systemd and repeat installation.')
    return result.stdout.decode('utf-8')


def publish(path, data, safety):
    """Atomic no-replace publication on the same filesystem (Linux renameat2)."""
    safety.safe_parents(path.parent)
    if not path.parent.exists():
        path.parent.mkdir(mode=0o755)
        path.parent.chmod(0o755)
        safety.fsync_dir(path.parent.parent)
    safety.safe_parents(path.parent)
    fd, temp = tempfile.mkstemp(prefix='.pauk-ready-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
        rename = ctypes.CDLL(None, use_errno=True).renameat2
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        # AT_FDCWD, RENAME_NOREPLACE. A file appearing after preflight wins.
        if rename(-100, os.fsencode(temp), -100, os.fsencode(path), 1):
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), str(path))
        temp = None
        safety.fsync_dir(path.parent)
    finally:
        if temp is not None:
            Path(temp).unlink()


class Install:
    def __init__(self, safety, root=Path('/'), systemctl=control):
        self.safety, self.root, self.systemctl = safety, root, systemctl
        self.units = root / 'etc/systemd/system'
        self.probe = root / SCRIPT.lstrip('/')
        self.files = {self.probe: safety.read_file(Path(__file__).with_name('native_boot_probe.py')),
                      self.units / WAIT: UNIT}
        for name in JOBS:
            self.files[self.dropin(name)] = DEPENDENCY

        self.owner = self.probe.with_suffix('.json')
        receipt = {'purpose': 'pauk-native-job-readiness-v1',
                   'files': {p.relative_to(root).as_posix(): hashlib.sha256(raw).hexdigest()
                             for p, raw in self.files.items()}}
        self.files = {self.owner: (json.dumps(receipt, sort_keys=True) + '\n').encode(), **self.files}

    def dropin(self, name):
        return self.units / (name + '.d') / DROP

    def inspect(self):
        s = self.safety
        if not self.root.is_absolute() or self.root.resolve() != self.root:
            raise RuntimeError('Invalid native readiness root')
        s.no_pending()
        if s.sha(self.root / 'opt/vpn-platform/bin/control-plane') != s.CONTROLLER_SHA:
            raise RuntimeError('Native job readiness requires the published controller 0.1.178')
        s.safe_parents(self.units)
        s.safe_parents(self.probe.parent)
        # A non-privileged service has to traverse the whole installed path.
        for parent in self.probe.parents:
            if parent == self.root:
                break
            if not parent.lstat().st_mode & stat.S_IXOTH:
                raise RuntimeError(f'Cannot run job readiness from a private directory: {parent}')
        for name, digest in JOBS.items():
            if s.sha(self.units / name) != digest:
                raise RuntimeError(f'Custom worker preserved: {name}')
        for name in (*JOBS, WAIT):
            directory = self.units / (name + '.d')
            s.safe_parents(directory)
            if directory.exists() and any(p.name.endswith('.conf') and (name == WAIT or p.name != DROP)
                                          for p in directory.iterdir()):
                raise RuntimeError(f'Custom overrides preserved: {name}')
        missing = []
        for path, data in self.files.items():
            if not os.path.lexists(path):
                missing.append(path)
            elif (s.read_file(path) != data or stat.S_IMODE(path.lstat().st_mode) != 0o644):
                raise RuntimeError(f'Unexpected readiness file preserved: {path}')
        if self.owner in missing and len(missing) != len(self.files):
            raise RuntimeError('Unowned readiness files preserved')
        return missing

    def loaded(self):
        """Check effective unit identity, overrides and dependencies, including after reload."""
        complete = True
        for name in (*JOBS, WAIT):
            raw = self.systemctl('show', '--property=' + ','.join(PROPERTIES), name)
            props = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
            if (props.get('LoadState') == 'not-found' and name == WAIT and not props.get('DropInPaths')
                    and not props.get('FragmentPath') and props.get('Id') == WAIT):
                complete = False
                continue
            if (props.get('Id') != name or props.get('Names', '').split() != [name]
                    or props.get('LoadState') != 'loaded' or props.get('FragmentPath') != str(self.units / name)):
                raise RuntimeError(f'Unexpected systemd unit or alias preserved: {name}')
            if name == WAIT and not os.path.lexists(self.owner):
                raise RuntimeError('Unowned systemd unit preserved')
            paths = props.get('DropInPaths', '').split()
            if paths and (name == WAIT or paths != [str(self.dropin(name))]):
                raise RuntimeError(f'Unexpected systemd override preserved: {name}')
            if paths and not os.path.lexists(self.owner):
                raise RuntimeError('Unowned systemd override preserved')
            if name in JOBS:
                if not paths or WAIT not in props.get('After', '').split() or WAIT not in props.get('Wants', '').split():
                    complete = False
            if props.get('NeedDaemonReload') != 'no':
                complete = False
        return complete

    def run(self, *, apply):
        s = self.safety
        with s.lock(self.root / 'run/lock/pauk-0113-upgrade.lock'), s.lock(self.root / 'run/lock/vpn-platform-backup.lock'):
            missing = self.inspect()
            ready = self.loaded()
            if not apply or (not missing and ready):
                return False
            # Loader and shared unit first. Every published dependency has
            # both inputs even if the installer exits during the next write.
            for path in missing:
                publish(path, self.files[path], s)
            if self.inspect():
                raise RuntimeError('Incomplete startup files. Repeat installation.')
            self.systemctl('daemon-reload')
            if not self.loaded():
                raise RuntimeError('The startup dependencies were not loaded. Inspect systemd and repeat installation.')
            return True

    def remove(self):
        """Remove just this revision on explicit request, without stopping any service."""
        s = self.safety
        with s.lock(self.root / 'run/lock/pauk-0113-upgrade.lock'), s.lock(self.root / 'run/lock/vpn-platform-backup.lock'):
            missing = self.inspect()
            self.loaded()
            if self.owner in missing:
                return False
            # Keep ownership evidence until PID 1 has consumed the change.
            for path in reversed(self.files):
                if path == self.owner or path in missing:
                    continue
                if s.read_file(path) != self.files[path]:
                    raise RuntimeError(f'Updated readiness file preserved: {path}')
                path.unlink()
                s.fsync_dir(path.parent)
            self.systemctl('daemon-reload')
            if len(self.inspect()) != len(self.files) - 1:
                raise RuntimeError('Unexpected files remain after readiness removal')
            for name in JOBS:
                props = dict(line.split('=', 1) for line in
                             self.systemctl('show', '--property=' + ','.join(PROPERTIES), name).splitlines()
                             if '=' in line)
                if (props.get('Id') != name or props.get('LoadState') != 'loaded'
                        or props.get('DropInPaths') or props.get('NeedDaemonReload') != 'no'
                        or WAIT in props.get('Wants', '').split() or WAIT in props.get('After', '').split()):
                    raise RuntimeError(f'Startup removal could not be verified for {name}')
            self.owner.unlink()
            s.fsync_dir(self.owner.parent)
            return True
