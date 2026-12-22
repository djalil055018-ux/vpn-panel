#!/usr/bin/env python3
"""Install/check isolated native backup verification without replacing the DB."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


safety=module('native_backup_safety',ROOT/'tools/0113-update.py')
implementation=module('native_backup_install',SUPPORT/'native_backup_install.py')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['install','check','recover'])
    args=parser.parse_args()
    if os.geteuid()!=0:raise RuntimeError('Run with sudo')
    os.umask(0o077)
    # The controller and local lifecycle receipt must be the supported panel.
    safety.read_file(Path('/var/lib/vpn-platform/lifecycle-state.json'))
    if safety.sha(Path('/opt/vpn-platform/bin/control-plane'))!=safety.CONTROLLER_SHA:
        raise RuntimeError('The supported native controller must be installed before this backup upgrade')
    with safety.lock(Path('/run/lock/pauk-native-backup-install.lock')):
        installer=implementation.Install(safety,SUPPORT)
        if args.action=='install':result=installer.install()
        elif args.action=='recover':result=installer.recover()
        else:result=installer.check()
        print(json.dumps(result))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from None
