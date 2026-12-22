#!/usr/bin/env python3
"""Issue a private commerce operator bundle on the native panel server.

Run as root locally. The panel admin credential never leaves loopback and is
never written into the exported bundle, console, source checkout or bot image.
"""
import argparse
import http.client
import importlib.util
import json
import os
from pathlib import Path
import shlex
import sys

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value


safety = module('native_setup_safety', ROOT/'tools/0113-update.py')
config = module('native_setup_config', ROOT/'distribution/0.12.113/support/commerce_config.py')
native = module('native_setup_bundle', ROOT/'distribution/0.12.113/support/commerce_native_config.py')
setup = module('native_setup_workflow', ROOT/'distribution/0.12.113/support/commerce_native_setup.py')


def environment(path):
    result = {}
    for line in safety.read_file(path, limit=1024*1024).decode().splitlines():
        key, equals, raw = line.partition('=')
        if not equals or line.lstrip().startswith('#'):
            continue
        values = shlex.split(raw, comments=False)
        if len(values) != 1 or key in result:
            raise RuntimeError('Unsupported or duplicate native environment configuration')
        result[key] = values[0]
    return result


class LocalAPI:
    def __init__(self):
        if safety.sha(Path('/opt/vpn-platform/bin/control-plane')) != safety.CONTROLLER_SHA:
            raise RuntimeError('Native setup requires the verified controller0.1.178')
        values = environment(Path('/etc/vpn-platform/control-plane.env'))
        if values.get('LISTEN_ADDR') != '127.0.0.1:8080' or not values.get('ADMIN_TOKEN'):
            raise RuntimeError('Native controller must use the standard loopback entry')
        self.admin = values['ADMIN_TOKEN']
        if self('GET', '/healthz').get('version') != '0.1.178':
            raise RuntimeError('The running native controller version differs')

    def __call__(self, method, path, data=None, *, token=None):
        # http.client never follows redirects; no user-provided remote API URL.
        connection = http.client.HTTPConnection('127.0.0.1', 8080, timeout=30)
        try:
            body = json.dumps(data).encode() if data is not None else None
            connection.request(method, path, body, {'Authorization': 'Bearer ' + (token or self.admin),
                'Content-Type': 'application/json', 'Accept': 'application/json'})
            response = connection.getresponse(); raw = response.read(1024*1024+1)
            if response.status not in {200, 201} or len(raw) > 1024*1024:
                raise RuntimeError('Native API refused setup (HTTP%d); inspect its local audit log' % response.status)
            return json.loads(raw)
        finally:
            connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['check', 'issue'])
    parser.add_argument('--tenant', required=True)
    parser.add_argument('--access-plan', required=True)
    parser.add_argument('--panel-origin', required=True)
    parser.add_argument('--subscription-origin', required=True)
    parser.add_argument('--output', type=Path, required=True, help='Private export outside the source checkout')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run as root on the native panel server')
    os.umask(0o077)
    setup.identifier(args.tenant); setup.identifier(args.access_plan)
    panel = config.origin(args.panel_origin); subscription = config.origin(args.subscription_origin)
    output = args.output.absolute()
    if output.resolve().is_relative_to(ROOT) or str(output) != str(output.resolve()):
        raise RuntimeError('Export credentials outside the source checkout, without symlinks')
    safety.safe_parents(output.parent)
    # Same update lock prevents configuration changing mid-switch. Pending
    # journals never expire and are not removed by this tool.
    with safety.lock(Path('/run/lock/pauk-0113-upgrade.lock')):
        safety.no_pending()
        api = LocalAPI()
        web = environment(Path('/etc/vpn-platform/web.env'))
        if config.origin(web.get('VPN_PLATFORM_PUBLIC_URL', '')) != panel:
            raise RuntimeError('Panel origin differs from the installed panel configuration')
        worker = setup.Setup(safety, native, api,
            Path('/var/lib/vpn-platform/commerce-native')/args.tenant, output)
        if args.action == 'check':
            worker.check(args.tenant, args.access_plan)
            result = {'status': 'compatible', 'database_writes': 0}
        else:
            # Serialize configuration publication with native backups too.
            with safety.lock(Path('/run/lock/vpn-platform-backup.lock')):
                safety.no_pending()
                result = worker.issue(args.tenant, args.access_plan, panel, subscription)
        print(json.dumps(result))


if __name__ == '__main__':
    try:
        main()
    except RuntimeError as error:
        # These messages are controlled locally; API error bodies are never used.
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, ValueError, KeyError, http.client.HTTPException):
        # Responses may contain credentials; never print raw exception contents.
        print('Native commerce setup did not complete. Existing customers and configuration were preserved; inspect local setup/audit journals.', file=sys.stderr)
        raise SystemExit(1) from None
