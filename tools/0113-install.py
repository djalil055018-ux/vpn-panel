#!/usr/bin/env python3
"""Install the native foundation and update it to Web 0.12.113.

Existing CP178 installations skip the old controller migration. The guarded
web updater retains customer writes and settings. No bot or node is replaced.
"""
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
STATE = Path('/var/lib/vpn-platform/lifecycle-state.json')
BOOTSTRAP = STATE.with_name('self-hosted-bootstrap.json')
CONTROLLER = Path('/opt/vpn-platform/bin/control-plane')
BOOTSTRAP_RELEASE = 'd31e7760be113078d7e80da6c4f294c233c0a02b533154a2b0bcf574a2b73554'
BOOTSTRAP_CONTROLLER = '5115108cee714c0e46ebf815cfeb37fd596f25945c82d9b78762fe8ddf9970e1'


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'tools'/filename)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def execute(*args):
    # The base installer needs the owner's terminal for a hidden password prompt.
    # Do not redirect/capture or pass the password in argv or environment.
    result = subprocess.run(args, cwd=ROOT)
    if result.returncode:
        stage = next(Path(arg).name for arg in args[1:] if not arg.startswith('-'))
        raise RuntimeError(f'{stage} failed. Inspect its log and any pending transaction before retrying.')


def fresh_requirements():
    # Match the base bootstrap, including the reserved memory allowance.
    distro = platform.freedesktop_os_release()
    if (distro.get('ID'), distro.get('VERSION_ID'), platform.machine()) != ('ubuntu','24.04','x86_64'):
        raise RuntimeError('Fresh installation requires Ubuntu 24.04 amd64')
    ram = next((line.split() for line in Path('/proc/meminfo').read_text().splitlines()
                if line.startswith('MemTotal:')), [])
    if len(ram) != 3 or ram[2] != 'kB' or int(ram[1]) < 3670016:
        raise RuntimeError('At least 4 GiB installed RAM is required')
    if shutil.disk_usage('/').free < 12*1024**3:
        raise RuntimeError('At least 12 GiB free disk space is required')
    if os.path.lexists(BOOTSTRAP):
        raise RuntimeError('Partial bootstrap found. Review the saved bootstrap and resume with the original options.')
    for path in ('/opt/vpn-platform', '/etc/vpn-platform', '/var/lib/vpn-platform',
                 '/var/backups/vpn-platform', '/var/www/vpn-platform-public',
                 '/etc/nginx/sites-available/pauk-platform', '/etc/nginx/sites-enabled/pauk-platform'):
        if os.path.lexists(path):
            raise RuntimeError('Existing PAUK data found without a lifecycle marker. Keep it intact and inspect the installation.')


def pending_site(safety, lifecycle):
    """Only resume a fresh bootstrap that explicitly recorded unfinished HTTPS."""
    if not os.path.lexists(BOOTSTRAP):
        return False
    saved = json.loads(safety.read_file(BOOTSTRAP, 8192))
    if not isinstance(saved, dict):
        raise RuntimeError('Invalid PAUK bootstrap state')
    if 'site_pending' not in saved:
        return False
    if (saved['site_pending'] is not True or saved.get('format') != 1
            or saved.get('release_version') != '0.1.150'
            or saved.get('release_sha256') != BOOTSTRAP_RELEASE
            or os.path.lexists(STATE.with_name('pauk-0.12.103.json'))):
        raise RuntimeError('Unexpected incomplete bootstrap. Inspect the saved release before continuing.')
    if lifecycle is not None:
        if (lifecycle.get('managed') is not True or lifecycle.get('version') != '0.1.150'
                or lifecycle.get('bundle_sha256') != BOOTSTRAP_RELEASE
                or lifecycle.get('mode') not in ('install', 'installing')):
            raise RuntimeError('Bootstrap does not match the installed release')
        if lifecycle['mode'] == 'install' and not os.path.lexists(CONTROLLER):
            raise RuntimeError('Installed bootstrap controller is missing')
    if os.path.lexists(CONTROLLER) and safety.sha(CONTROLLER) != BOOTSTRAP_CONTROLLER:
        raise RuntimeError('Installed controller differs from the bootstrap release')
    return True


def checked_support(safety, names):
    support = ROOT/'distribution/0.12.113/support'
    for name in names:
        try:
            safety.read_file(support/name)
        except (OSError, RuntimeError) as error:
            raise RuntimeError(f'Cannot use {name}. Extract the kit as root into a private directory under /root.') from error
    return support


def job_setup(safety):
    support = checked_support(safety, ('native_boot.py', 'native_boot_probe.py'))
    return module('install_boot', support/'native_boot.py').Install(safety)


def install(safety, kit, options, *, check_only):
    safety.no_pending()
    installed = os.path.lexists(STATE)
    lifecycle = json.loads(safety.read_file(STATE)) if installed else None
    if installed and not isinstance(lifecycle, dict):
        raise RuntimeError('Invalid PAUK lifecycle state')
    resume = pending_site(safety, lifecycle)
    if resume and (check_only or not options):
        raise RuntimeError('Partial bootstrap found. Repeat the original command with --domain, --email and the same administrator and TLS options.')
    if installed and options and not resume:
        raise RuntimeError('An existing installation uses its saved settings. Run without installer options.')
    foundation = resume or not installed or safety.sha(CONTROLLER) != safety.CONTROLLER_SHA
    kit.install_inputs(ROOT, foundation=foundation)
    safety.release_manifest()
    checked_support(safety, ('backup_health.py', 'backup_health_recover.py'))
    startup = job_setup(safety)

    if check_only:
        if installed:
            checker = '0103-upgrade.py' if foundation else '0113-update.py'
            execute('python3', '-B', str(ROOT/'tools'/checker), '--check')
        else:
            fresh_requirements()
        if not foundation:
            startup.run(apply=False)
        route = 'fresh' if not installed else ('controller upgrade' if foundation else 'web update')
        print(f'PAUK preflight passed ({route}). Local files verified. No installation or upgrade started.')
        print('Network downloads, DNS, certificates and recovery copies require separate verification.')
        return

    if not foundation:
        startup.run(apply=False)
    if resume:
        # The old installer skips site setup as soon as the lifecycle file
        # exists. Finish that site first, retaining the original credentials.
        execute('bash', str(ROOT/'install.sh'), *options)
        if (not os.path.lexists(STATE) or not os.path.lexists(BOOTSTRAP)
                or pending_site(safety, json.loads(safety.read_file(STATE)))):
            raise RuntimeError('Bootstrap did not finish. Check the saved state before updating.')
        installed, options = True, []
    if installed and foundation:
        execute('python3', str(ROOT/'tools/0103-upgrade.py'), '--check')
    if foundation:
        execute('bash', str(ROOT/'install-0.12.103.sh'), *options)
    execute('python3', str(ROOT/'tools/0113-update.py'))
    if startup.run(apply=True):
        print('Installed shared startup wait for the three native jobs. Existing schedules retained.')
    execute('python3', str(ROOT/'tools/native-backup.py'), 'install')
    execute('python3', str(ROOT/'tools/backup-health.py'), 'install', '--layout', 'native')
    print('PAUK Web0.12.113 / Control Plane0.1.178 is ready. Existing client tokens and configuration were retained.')


def main():
    options = sys.argv[1:]
    if options in (['--help'], ['-h']):
        print('Usage: sudo bash install-0.12.113.sh [--check | --remove-job-wait | fresh-install options]\n'
              'Preflight: --check verifies local inputs and the installed upgrade path without starting an update.\n'
              'Remove only the shared startup wait with --remove-job-wait. The next install re-enables it.\n'
              'Fresh install: --domain panel.example.com --email owner@example.com\n'
              'Optional supplied TLS: --tls-fullchain /path/fullchain.pem --tls-key /path/key.pem\n'
              'Existing supported panel: run without options to retain its saved configuration.\n'
              'Interrupted fresh bootstrap: repeat the original command with the same options.\n'
              'Interrupted web update: use python3 tools/0113-update.py --recover.\n'
              'Commerce is configured separately. See distribution/0.12.113/COMMERCE-NATIVE.md.')
        return
    check_only = options == ['--check']
    remove_wait = options == ['--remove-job-wait']
    if not (check_only or remove_wait) and any(arg in ('--check', '--help', '-h', '--remove-job-wait') for arg in options):
        raise RuntimeError('Use --check, --remove-job-wait or --help on its own')
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo')
    os.umask(0o077)
    sys.dont_write_bytecode = True
    safety = module('install_safety', '0113-update.py')
    kit = module('install_kit', 'check-0113-kit.py')
    with safety.lock(Path('/run/lock/pauk-0113-install.lock')):
        if remove_wait:
            kit.install_inputs(ROOT, foundation=False)
            changed = job_setup(safety).remove()
            print('Removed startup wait.' if changed else 'Startup wait was not installed.')
            return
        install(safety, kit, [] if check_only else options, check_only=check_only)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from None
