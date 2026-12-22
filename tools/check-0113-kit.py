#!/usr/bin/env python3
"""Read-only checks for the PAUK 0.12.113 source kit and its Git delivery."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
DIST = 'distribution/0.12.113/'
WEB = 'checkpoints/pauk-0.12.113/web/'
DOCS = """INSTALL WORKSHOP WEB-UPDATE PANEL-TLS COMMERCE COMMERCE-TLS COMMERCE-UPDATE COMMERCE-NATIVE
COMMERCE-BACKUPS BACKUP-HEALTH BACKUP-REFERENCES NATIVE-BACKUPS SELLER-CABINETS SELLER-LINKS
VAULT-PAIR VAULT-PEERS VAULT-PREPARE OBSERVER OBSERVER-MIGRATION""".split()
COMMANDS = """workshop-access 0103-database 0103-upgrade 0113-install 0113-update commerce commerce-backup
commerce-native commerce-pair commerce-tls commerce-update backup-health native-backup panel-tls
seller-links subscription-activity vault remnawave/build-web remnawave/update
check-0113-kit test-0113-kit test-commerce-renewal test-panel-tls test-commerce-tls""".split()
# Additional support files outside the component manifests.
SUPPORT = """backup_companions bot_host_backup_guarded bot_host_backup_v2 commerce_adopted_boot
commerce_backup_engine commerce_legacy commerce_native_setup commerce_pairing commerce_proxy
commerce_proxy_successor commerce_renew commerce_volume legacy_activity_map panel_tls
platform-backup-boundary platform-backup-isolated-companions vault_bootstrap vault_peer
vault_revision historical/account_map-0.1.0 historical/backup_companions-0.1.4
historical/platform-backup-companions historical/native_companions-ef49""".split()
MANIFESTS = (
    ('web-manifest.json', '0.12.113', WEB, 'bytes', 306),
    ('commerce-bot/source-manifest.json', '2.1.26', DIST+'commerce-bot/', 'size', 147),
    ('backup/source-manifest.json', '0.2.3', DIST+'backup/', 'size', 21),
    ('observer-source.json', '0.2.0', '', None, 53),
    ('seller-links-source.json', '0.12.113', '', None, 63),
)


def fail_if(test, message):
    if test:
        raise ValueError(message)


def unique(items):
    result = {}
    for key, value in items:
        fail_if(key in result, 'Duplicate manifest field')
        result[key] = value
    return result


def file_bytes(root, name):
    rel = PurePosixPath(name)
    fail_if(not name or rel.is_absolute() or rel.as_posix() != name or '..' in rel.parts
            or '\\' in name or ':' in name, 'Invalid kit path')
    path = root / name
    fail_if(path.resolve() != path or not path.is_file(), 'Missing file or link: '+name)
    return path.read_bytes()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def manifest(root, spec):
    leaf, version, base, size_key, count = spec
    key = DIST + leaf
    raw = file_bytes(root, key)
    data = json.loads(raw, object_pairs_hook=unique)
    files = data['files']
    fail_if(data['version'] != version or not isinstance(files, dict) or len(files) != count,
            'Unexpected version or file count: '+key)
    result = {key: sha(raw)}
    for name, entry in files.items():
        path = base + name
        fail_if(not base and not path.startswith((DIST, 'tools/')), 'Unexpected source root')
        contents = file_bytes(root, path)
        expected = entry
        if size_key:
            fail_if(type(entry[size_key]) is not int or entry[size_key] != len(contents),
                    'Incorrect length: '+path)
            expected = entry['sha256']
        fail_if(sha(contents) != expected, 'Digest mismatch: '+path)
        result[path] = expected
    return result


INSTALL_MAP = DIST + 'install-inputs.json'
INSTALL_SHA = 'ee3862d02c961880d5fe4e3950a6f0a124faf1114c5bd8dd2381b37fbfa7d5c8'
# Release packaging receipt. No local builder or private files are needed.
M56_INPUT_SHA = '1cd33de886bd9abcf6850c7cdda8a61d91fbd5cc573ec146443f8cfe42148cc6'
BASE_WEB = 'checkpoints/pauk-0.12.103/web/'
BASE_DIST = 'distribution/0.12.103/'


def install_inputs(root, *, foundation):
    """Check only the local inputs consumed by the selected installer path."""
    raw = file_bytes(root, INSTALL_MAP)
    fail_if(sha(raw) != INSTALL_SHA, 'Wrong installation manifest: '+INSTALL_MAP)
    doc = json.loads(raw, object_pairs_hook=unique)
    fail_if(doc['version'] != '0.12.113' or doc['controller'] != '0.1.178',
            'Wrong panel version in '+INSTALL_MAP)
    files = {INSTALL_MAP: INSTALL_SHA}
    groups = ['common','foundation'] if foundation else ['common']
    for group in groups:
        for name, digest in doc[group].items():
            fail_if(name in files, 'Duplicate installer file: '+name)
            fail_if(sha(file_bytes(root, name)) != digest, 'Incorrect installer file: '+name)
            files[name] = digest
    if foundation:
        # The older builder and asset publisher enumerate these directories.
        # Reject stray input before the initial bootstrap starts.
        for directory in (BASE_WEB, 'checkpoints/pauk-0.12.103/support/systemd/',
                          BASE_DIST+'node-tools/'):
            for path in (root/directory).rglob('*'):
                name = path.relative_to(root).as_posix()
                fail_if(path.is_symlink() or (not path.is_dir() and name not in files),
                        'Unexpected installer input: '+name)
        for part in (root/BASE_DIST).glob('node-assets-0.12.103.tgz.part-*'):
            name = part.relative_to(root).as_posix()
            fail_if(name not in files, 'Unexpected installer input: '+name)
    return files


def kit(root):
    inventory = install_inputs(root, foundation=True)
    for spec in MANIFESTS:
        files = manifest(root, spec)
        for name, digest in files.items():
            fail_if(name in inventory and inventory[name] != digest, 'Conflicting source: '+name)
            inventory[name] = digest
    docs = ['README.md','VALIDATION-0.12.113.md',DIST+'backup/README.md'] + [DIST+n+'.md' for n in DOCS]
    required = set(docs)
    required.update(['install.sh','install-0.12.103.sh','install-0.12.113.sh','node-assets.json',
                     'tools/install.sh.in','tools/render-installer.py',
                     'tools/test-0113-preflight.py','tools/test-0113-help.py','tools/test-0113-legacy-preflight.py'])
    required.update('tools/'+s+'.py' for s in COMMANDS)
    required.update(DIST+'support/'+s+'.py' for s in SUPPORT)
    for name in docs:
        text = file_bytes(root, name).decode('utf-8')
        for link in re.findall(r'\]\(([^)]+)\)', text):
            path = link.partition('#')[0]
            if not path or re.match(r'^https?://',path):
                continue
            target = ((root/name).parent/path).resolve().relative_to(root).as_posix()
            required.add(target)
        if name.startswith(DIST):
            required.update(re.findall(r'\btools/[a-z0-9_-]+\.py\b', text))
    for name in sorted(required):
        inventory[name] = sha(file_bytes(root, name))
    for cli, deps in (
        ('tools/panel-tls.py', ('tools/seller-links.py', DIST+'support/panel_tls.py')),
        ('tools/commerce-tls.py', ('tools/panel-tls.py', DIST+'support/commerce_renew.py')),
        ('tools/seller-links.py', (DIST+'seller-links-source.json',)),
        ('tools/subscription-activity.py', (DIST+'observer-source.json',)),
    ):
        source = file_bytes(root, cli)
        for dep in deps:
            fail_if(inventory[dep].encode() not in source, 'Mismatched dependency: '+dep)
    return inventory


def git_records(raw, index):
    items = {}
    for line in raw.split(b'\0'):
        if not line:
            continue
        fields, path = line.split(b'\t',1)
        mode, role, last = fields.decode('ascii').split()
        oid = role if index else last
        fail_if(index and last != '0', 'Resolve Git index conflicts before checking this kit')
        name = path.decode('utf-8','surrogateescape')
        fail_if(name in items, 'Duplicate Git path')
        if (index or role == 'blob') and mode in ('100644','100755'):
            items[name] = oid
    return items


def compare(root, inventory, records, algorithm):
    fail_if(algorithm not in ('sha1','sha256'), 'Unsupported Git object format')
    missing, different = [], []
    for name, expected in sorted(inventory.items()):
        if name not in records:
            missing.append(name)
            continue
        raw = file_bytes(root, name)
        header = b'blob '+str(len(raw)).encode('ascii')+b'\0'
        if sha(raw) != expected or hashlib.new(algorithm, header+raw).hexdigest() != records[name]:
            different.append(name)
    return missing, different


def git_check(root, inventory, index):
    def git(*args):
        return subprocess.run(['git','-C',str(root),*args],capture_output=True,check=True,timeout=60).stdout
    fail_if(Path(git('rev-parse','--show-toplevel').decode('utf-8').strip()).resolve()!=root,
            'Run the Git check from a standalone release checkout')
    algorithm = git('rev-parse','--show-object-format').decode('ascii').strip()
    raw = git('ls-files','--stage','-z') if index else git('ls-tree','-r','-z','HEAD')
    return compare(root, inventory, git_records(raw, index), algorithm)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--index', action='store_true', help='Compare required files with the staged Git tree')
    mode.add_argument('--head', action='store_true', help='Compare required files with the current Git commit')
    args = parser.parse_args()
    inventory = kit(ROOT)
    target = 'index' if args.index else 'HEAD' if args.head else 'directory'
    missing, different = git_check(ROOT, inventory, args.index) if target != 'directory' else ([],[])
    ok = not missing and not different
    print(json.dumps(dict(target=target, version='0.12.113', required=len(inventory), manifests=len(MANIFESTS)+1,
                          matched=ok, missing_count=len(missing), different_count=len(different),
                          missing=missing, different=different), sort_keys=True))
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        print('Kit check stopped:', error, file=sys.stderr)
        sys.exit(2)
