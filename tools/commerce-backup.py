#!/usr/bin/env python3
"""Install/check local verified backups for the protected fresh commerce role."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import argparse

ROOT=Path(__file__).resolve().parents[1]
SUPPORT=ROOT/'distribution/0.12.113/support'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value


safety=module('backup_install_safety',ROOT/'tools/0113-update.py')
runtime=module('backup_install_runtime',SUPPORT/'commerce_runtime.py')
setup_module=module('backup_install_setup',SUPPORT/'commerce_backup_setup.py')


def run(*args,timeout=60):
    result=subprocess.run(args,capture_output=True,timeout=timeout)
    if result.returncode:raise RuntimeError(Path(args[0]).name+' failed; inspect its local service journal')
    return result.stdout


def ensure(merchant,*,first_copy=True):
    setup=setup_module.Setup(safety,runtime,run,SUPPORT)
    result=setup.install(merchant)
    state=setup.private(setup.paths['state'])
    command=['python3',str(Path(state['blueprint']['code'])/'engine.py')]
    args=['--config',str(setup.paths['config'])]
    status=json.loads(run(*command,'status',*args))
    if first_copy and (status.get('status')!='verified' or status.get('fresh') is not True):
        # Starting an already activating oneshot joins its current job. It does
        # not stop/restart the application or launch a second backup worker.
        run('systemctl','start',setup.paths['unit'].name,timeout=950)
        status=json.loads(run(*command,'status',*args))
        if status.get('status')!='verified' or status.get('fresh') is not True:
            raise RuntimeError('No verified current backup is available; inspect the existing backup job')
    return result|{'backup':status}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['install','check','create'])
    args=parser.parse_args()
    if os.geteuid()!=0:raise RuntimeError('Run with sudo')
    os.umask(0o077)
    with safety.lock(Path('/run/lock/pauk-commerce-install.lock')):
        merchant=json.loads(safety.read_file(Path(setup_module.DEFAULTS['commerce_state'])))
        if args.action=='install':result=ensure(merchant)
        else:
            setup=setup_module.Setup(safety,runtime,run,SUPPORT)
            expected=setup.blueprint(merchant)
            state=setup.private(setup.paths['state'])
            if state.get('phase')!='ready' or state.get('blueprint')!=expected:
                raise RuntimeError('Managed backup installation does not match this protected runtime')
            for name,record in expected['files'].items():setup.verify_file(Path(name),record)
            for key in ['unit','timer']:setup.loaded_unit(key)
            command=['python3',str(Path(expected['code'])/'engine.py')]
            action='check' if args.action=='check' else 'create'
            result=json.loads(run(*command,action,'--config',str(setup.paths['config']),timeout=950))
        print(json.dumps(result))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from None
