"""Recovery inputs for production PAUK companions, never lab/transient services."""
from contextlib import closing, contextmanager
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import grp
import stat
import subprocess
import tarfile
import tempfile
import time
from uuid import UUID

VERSION = '0.1.2'
FILESYSTEM_ROOT = Path('/')
SNAPSHOT_USER = 'vpnplatform-activity'
VALIDATOR_USER = 'vpnplatform-backup-check'
STAGING_PARENT = Path('/run/pauk-backup-snapshots')
DB_MEMBER = 'var/lib/pauk-subscription-activity/activity.sqlite3'
DIRECTORY_MEMBER = 'var/lib/pauk-subscription-activity'
MAP_MEMBER = 'var/lib/pauk-subscription-activity/accounts.json'
V2_DATABASE = 'var/lib/pauk-subscription-activity-v2/activity.sqlite3'
V2_CONFIG = 'usr/local/share/pauk-subscription-activity/config.json'
SYSUSERS_MEMBER = 'etc/sysusers.d/pauk-subscription-activity.conf'
MAX_DATABASE = 256 << 20
MAX_MAPPING = 8 << 20
TABLES = ('meta', 'offsets', 'identity', 'observations', 'direct')

GROUPS = (
    ('native', ('etc/systemd/system/pauk-remnawave-native@.service',
                'etc/systemd/system/pauk-remnawave-native.socket',
                'usr/local/libexec/pauk-remnawave-native.py')),
    ('quota_reset', ('etc/systemd/system/pauk-remnawave-quota-reset.service',
                     'etc/systemd/system/pauk-remnawave-quota-reset.timer',
                     'usr/local/libexec/pauk-remnawave-quota-reset.py')),
    ('ingress_delete', ('etc/systemd/system/pauk-ingress-delete@.service',
                       'etc/systemd/system/pauk-ingress-delete.socket',
                       'usr/local/libexec/pauk-ingress-delete.py')),
    ('subscription_activity', ('etc/systemd/system/pauk-subscription-activity.service',
                               'etc/systemd/system/pauk-subscription-account-map.service',
                               'etc/systemd/system/pauk-subscription-account-map.timer',
                               'opt/pauk-subscription-adoption-20261122/observer/service.py',
                               'opt/pauk-subscription-adoption-20261122/observer/account_map.py')),
)
UNITS = tuple(name.rsplit('/', 1)[1] for _, names in GROUPS for name in names if name.startswith('etc/systemd/'))


class CompanionError(Exception):
    pass


def ensure_staging_parent():
    parent = STAGING_PARENT.parent
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or parent.resolve() != parent):
        raise CompanionError('observer export parent is not protected')
    STAGING_PARENT.mkdir(mode=0o711, exist_ok=True)
    info = STAGING_PARENT.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or STAGING_PARENT.resolve() != STAGING_PARENT):
        raise CompanionError('observer export requires a protected root-owned directory')
    fd = os.open(STAGING_PARENT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchmod(fd, 0o711)
    finally:
        os.close(fd)


def physical(member):
    return FILESYSTEM_ROOT / member


def member_name(path):
    return path.relative_to(FILESYSTEM_ROOT).as_posix()


def regular(path, *, uid=0, maximum=MAX_MAPPING):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != uid
            or info.st_mode & 0o022 or info.st_size > maximum):
        raise CompanionError('unsafe companion recovery input')
    return info


def file_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def inputs():
    result = []
    for _, names in GROUPS:
        paths = [physical(name) for name in names]
        if not any(path.exists() or path.is_symlink() for path in paths):
            continue
        for path in paths:
            if not (path.exists() or path.is_symlink()):
                raise CompanionError('installed companion is missing a recovery input')
            if path.is_symlink() and path.name.endswith(('.service', '.socket', '.timer')):
                if path.lstat().st_uid != 0 or path.readlink() != Path('/dev/null'):
                    raise CompanionError('unexpected companion unit link')
            else:
                regular(path)
            result.append(path)
            if path.name.endswith(('.service', '.socket', '.timer')):
                dropin = path.with_name(path.name + '.d')
                if dropin.exists() or dropin.is_symlink():
                    info = dropin.lstat()
                    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                        raise CompanionError('unsafe companion unit overrides')
                    for child in sorted(dropin.iterdir()):
                        regular(child)
                        result.append(child)
    if physical('etc/systemd/system/pauk-subscription-activity.service') in result:
        path = physical(SYSUSERS_MEMBER)
        regular(path)
        result.append(path)
    for name in ('usr/local/libexec/vpn-platform/platform-backup.py',
                 'usr/local/libexec/vpn-platform/backup_companions.py'):
        path = physical(name)
        if path.exists() or path.is_symlink():
            regular(path)
            result.append(path)
    return result


def fingerprint():
    rows = []
    for path in inputs():
        info = path.lstat()
        digest = str(path.readlink()) if path.is_symlink() else hashlib.sha256(path.read_bytes()).hexdigest()
        rows.append((str(path), info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                     info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns, digest))
    return tuple(rows)


def mapping_bytes(path):
    regular(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > MAX_MAPPING):
            raise CompanionError('unsafe observer identity map')
        raw = stream.read(MAX_MAPPING + 1)
    if len(raw) > MAX_MAPPING:
        raise CompanionError('observer identity map too large')
    value = json.loads(raw)
    tenant = str(UUID(value['tenant_id']))
    return raw, tenant, info


VALIDATE_PROGRAM = r'''
import json,resource,sqlite3,sys,time
from contextlib import closing
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_FSIZE,(4096,4096))
resource.setrlimit(resource.RLIMIT_AS,(384<<20,384<<20))
resource.setrlimit(resource.RLIMIT_CPU,(25,25))
path,tenant=Path(sys.argv[1]),sys.argv[2]
deadline=time.monotonic()+20
with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
    db.execute('PRAGMA trusted_schema=OFF')
    db.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
    assert db.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
    tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    names=('meta','offsets','identity','observations','direct')
    assert set(names)<=tables
    assert db.execute('SELECT singleton,tenant_id FROM identity').fetchall()==[(1,tenant)]
    print(json.dumps({name:db.execute('SELECT count(*) FROM '+name).fetchone()[0] for name in names}))
'''


def validate_database(path, tenant):
    # Even inspection of an account-produced SQLite file stays unprivileged.
    # Root only copies/hashes pinned file data and checks bounded JSON output.
    account = pwd.getpwnam(VALIDATOR_USER)
    source_account = pwd.getpwnam(SNAPSHOT_USER)
    if (account.pw_uid == 0 or source_account.pw_uid == 0 or account.pw_uid == source_account.pw_uid
            or account.pw_gid in os.getgrouplist(SNAPSHOT_USER, source_account.pw_gid)):
        raise CompanionError('observer validator identity must be isolated')
    parent = path.parent.lstat()
    if (path.parent.parent != STAGING_PARENT or path.parent.resolve() != path.parent
            or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022):
        raise CompanionError('observer validation input is not root-isolated')
    regular(path, uid=0, maximum=MAX_DATABASE)
    os.chown(path, 0, account.pw_gid)
    os.chmod(path, 0o640)
    with tempfile.TemporaryFile(dir=STAGING_PARENT) as output:
        result = subprocess.run(['/usr/sbin/runuser', '-u', VALIDATOR_USER, '--', '/usr/bin/python3', '-I',
                                 '-c', VALIDATE_PROGRAM, str(path), tenant],
                                env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'},
                                stdout=output, stderr=subprocess.DEVNULL, timeout=30)
        output.seek(0)
        raw = output.read(4097)
    if result.returncode or len(raw) > 4096:
        raise CompanionError('observer snapshot schema, tenant or integrity validation failed')
    try:
        counts = json.loads(raw)
        if set(counts) != set(TABLES) or any(type(n) is not int or n < 0 for n in counts.values()):
            raise ValueError()
    except (ValueError, TypeError):
        raise CompanionError('observer snapshot validation output invalid') from None
    return counts


COPY_PROGRAM = r'''
import os,resource,sqlite3,stat,sys,time
from pathlib import Path
from contextlib import closing
os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_FSIZE,(256<<20,256<<20))
resource.setrlimit(resource.RLIMIT_AS,(384<<20,384<<20))
resource.setrlimit(resource.RLIMIT_CPU,(35,35))
source,target=map(Path,sys.argv[1:])
before=source.lstat()
if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_uid!=os.getuid():
    raise RuntimeError('invalid observer database source')
deadline=time.monotonic()+30
def progress(*args):
    if time.monotonic()>deadline:raise RuntimeError('snapshot deadline')
with closing(sqlite3.connect(source.as_uri()+'?mode=ro',uri=True,timeout=1)) as src:
    with closing(sqlite3.connect(target)) as dst:
        src.backup(dst,pages=128,progress=progress,sleep=.05)
        dst.execute('PRAGMA journal_mode=DELETE')
after=source.lstat()
if (before.st_dev,before.st_ino,before.st_uid)!=(after.st_dev,after.st_ino,after.st_uid):
    raise RuntimeError('observer database replaced during snapshot')
'''


@contextmanager
def snapshot():
    paths = inputs()
    unit = physical('etc/systemd/system/pauk-subscription-activity.service')
    if unit not in paths:
        yield None
        return
    account = pwd.getpwnam(SNAPSHOT_USER)
    source = physical(DB_MEMBER)
    directory_info = source.parent.lstat()
    if (not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_uid != account.pw_uid
            or directory_info.st_gid != account.pw_gid or directory_info.st_mode & 0o022):
        raise CompanionError('observer state directory restore ownership invalid')
    source_info = regular(source, uid=account.pw_uid, maximum=MAX_DATABASE)
    raw, tenant, map_info = mapping_bytes(physical(MAP_MEMBER))
    if (source_info.st_gid != account.pw_gid or map_info.st_gid != account.pw_gid
            or not map_info.st_mode & 0o040 or map_info.st_mode & 0o027):
        raise CompanionError('observer restore group permissions invalid')
    ensure_staging_parent()
    with tempfile.TemporaryDirectory(prefix='vpn-observer-backup-', dir=STAGING_PARENT) as raw_directory:
        directory = Path(raw_directory)
        # The service account can write only inside export/. It cannot rename
        # this root-owned parent or replace export/ with a directory symlink.
        os.chmod(directory, 0o711)
        export = directory / 'export'
        export.mkdir(mode=0o700)
        os.chown(export, account.pw_uid, account.pw_gid)
        target = export / 'activity.sqlite3'
        result = subprocess.run(['/usr/sbin/runuser', '-u', SNAPSHOT_USER, '--', '/usr/bin/python3', '-I',
                                 '-c', COPY_PROGRAM, str(source), str(target)],
                                env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'},
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=40)
        if result.returncode:
            raise CompanionError('observer online snapshot failed')
        # Never chown/chmod an account-controlled export. Pin a non-symlink
        # file descriptor, validate that descriptor, and copy its data into a
        # new private root file before any root SQLite parsing or archiving.
        try:
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as error:
            raise CompanionError('observer export cannot be opened safely') from error
        private = directory / 'snapshot.sqlite3'
        with os.fdopen(fd, 'rb') as source_stream:
            info = os.fstat(source_stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != account.pw_uid
                    or info.st_nlink != 1 or info.st_size > MAX_DATABASE):
                raise CompanionError('unsafe observer database export')
            destination_fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(destination_fd, 'wb') as destination:
                total = 0
                while chunk := source_stream.read(1 << 20):
                    total += len(chunk)
                    if total > MAX_DATABASE:
                        raise CompanionError('observer database export grew too large')
                    destination.write(chunk)
                destination.flush()
                os.fsync(destination.fileno())
        counts = validate_database(private, tenant)
        report = {'version': VERSION, 'tenant_id': tenant, 'counts': counts,
                  'database_sha256': file_digest(private),
                  'map_sha256': hashlib.sha256(raw).hexdigest(),
                  'restore_user': SNAPSHOT_USER, 'restore_group': grp.getgrgid(source_info.st_gid).gr_name,
                  'validation_user': VALIDATOR_USER,
                  'directory_member': DIRECTORY_MEMBER, 'directory_mode': stat.S_IMODE(directory_info.st_mode)}
        yield {'database': private, 'map': raw, 'database_info': source_info,
               'map_info': map_info, 'directory_info': directory_info, 'report': report}


def add(archive, value):
    if value is None:
        return None
    def metadata(info, original):
        info.uid, info.gid = original.st_uid, original.st_gid
        info.uname, info.gname = pwd.getpwuid(info.uid).pw_name, grp.getgrgid(info.gid).gr_name
        info.mode = stat.S_IMODE(original.st_mode)
        return info
    info = tarfile.TarInfo(DIRECTORY_MEMBER)
    info.type = tarfile.DIRTYPE
    info.mtime = int(value['directory_info'].st_mtime)
    archive.addfile(metadata(info, value['directory_info']))
    archive.add(value['database'], arcname=DB_MEMBER,
                filter=lambda info: metadata(info, value['database_info']))
    info = tarfile.TarInfo(MAP_MEMBER)
    info.size = len(value['map'])
    info.mtime = int(value['map_info'].st_mtime)
    metadata(info, value['map_info'])
    archive.addfile(info, io.BytesIO(value['map']))
    return value['report']


def verify(archive_path, expected, required=()):
    if expected is not None and not isinstance(expected, dict):
        raise CompanionError('invalid observer snapshot manifest')

    def valid_name(name):
        # Both manifest entries and tar names are relative POSIX paths.
        return (isinstance(name, str) and '\0' not in name
                and all(part not in ('', '.', '..') for part in name.split('/')))

    if not isinstance(required, (list, tuple)) or not all(map(valid_name, required)):
        raise CompanionError('invalid recovery input list')
    declared = set(required)
    if len(declared) != len(required):
        raise CompanionError('duplicate recovery input')

    # Pinned independently of the sender and of the receipt inside the tar.
    unit = 'etc/systemd/system/vpn-platform-job-readiness.service'
    dropin = (89, '897477a39f42cdffcb5c4c7847dd85295a20156da495ba3a6e6c85567de370b8')
    readiness = {
        'etc/systemd/system/vpn-platform-access-reconciler.service.d/60-pauk-job-readiness.conf': dropin,
        'etc/systemd/system/vpn-platform-incident-monitor.service.d/60-pauk-job-readiness.conf': dropin,
        'etc/systemd/system/vpn-platform-webhook-dispatcher.service.d/60-pauk-job-readiness.conf': dropin,
        unit: (484, '45ac1882131e4225080736b27a13793715390cba0afd580485db5854dac4a00c'),
        'usr/local/libexec/vpn-platform/job-readiness.json':
            (773, '0ff49332e96c54951b993c10a816b13f657c2bc201c9b8131d55dc1fa8734a19'),
        'usr/local/libexec/vpn-platform/job-readiness.py':
            (2670, '566a8220c8537c28a3efe14c16943d41c2df8df7bdafe5638277cbd55a5d6013'),
    }
    # Earlier public manifests named just the unit and the parent directories.
    # Older companions omitted these names entirely. Always verify actual files.
    listed = declared.intersection(readiness)
    if listed and listed != {unit} and listed != readiness.keys():
        raise CompanionError('incomplete startup bundle declaration')

    portable = expected is not None and expected.get('version') == '0.2.0'
    with tarfile.open(archive_path, 'r:gz') as archive:
        names = []
        seen = set()
        startup = set()
        for item in archive:
            name = item.name
            if not valid_name(name):
                raise CompanionError('unsafe recovery archive path')
            names.append(name)
            if name in declared:
                if name in seen:
                    raise CompanionError('duplicate recovery member')
                seen.add(name)
            if name in readiness:
                size, digest = readiness[name]
                if (name in startup or item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        or (item.uid, item.gid, item.mode, item.size) != (0, 0, 0o644, size)):
                    raise CompanionError('unexpected startup bundle member')
                with archive.extractfile(item) as stream:
                    if hashlib.sha256(stream.read(size + 1)).hexdigest() != digest:
                        raise CompanionError('startup bundle contents differ from the installed release')
                startup.add(name)
        if startup and startup != readiness.keys():
            raise CompanionError('incomplete startup bundle in archive')
        if seen != declared:
            raise CompanionError('companion recovery files missing from archive')
        if portable:
            if any(name in names for name in (DIRECTORY_MEMBER, DB_MEMBER, MAP_MEMBER)):
                raise CompanionError('conflicting observer snapshot formats')
            if names.count(V2_DATABASE) != 1 or names.count(V2_CONFIG) != 1:
                raise CompanionError('incomplete portable observer snapshot')
            # Only the verifier installed with this vault is executable.
            # The receiving host does not need a local observer installation.
            program = Path(__file__).with_name('observer_recovery.py')
            spec = importlib.util.spec_from_file_location('vault_observer_recovery', program)
            verifier = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(verifier)
            return verifier.verify_archive(archive_path, expected, required, staging=STAGING_PARENT,
                                           validator=VALIDATOR_USER, source_user=SNAPSHOT_USER)
        if V2_DATABASE in names or V2_CONFIG in names:
            raise CompanionError('portable observer snapshot manifest missing')
        if expected is None:
            if DB_MEMBER in names or MAP_MEMBER in names:
                raise CompanionError('observer snapshot manifest missing')
            return None
        if expected.get('directory_member'):
            name = expected['directory_member']
            if name != DIRECTORY_MEMBER or names.count(name) != 1:
                raise CompanionError('observer state directory missing from archive')
            info = archive.getmember(name)
            if (not info.isdir() or info.uname != expected['restore_user']
                    or info.gname != expected['restore_group'] or info.mode != expected['directory_mode']
                    or info.mode & 0o022):
                raise CompanionError('observer state directory restore permissions invalid')
        for name in (DB_MEMBER, MAP_MEMBER):
            if names.count(name) != 1 or not archive.getmember(name).isfile():
                raise CompanionError('observer archive member missing or unsafe')
        ensure_staging_parent()
        with tempfile.TemporaryDirectory(prefix='vpn-observer-verify-', dir=STAGING_PARENT) as directory:
            os.chmod(directory, 0o711)
            target = Path(directory) / 'activity.sqlite3'
            with archive.extractfile(DB_MEMBER) as source, target.open('xb') as destination:
                if archive.getmember(DB_MEMBER).size > MAX_DATABASE:
                    raise CompanionError('observer snapshot too large')
                while chunk := source.read(1 << 20):
                    destination.write(chunk)
            if file_digest(target) != expected['database_sha256']:
                raise CompanionError('observer snapshot checksum mismatch')
            counts = validate_database(target, expected['tenant_id'])
            if counts != expected['counts']:
                raise CompanionError('observer snapshot counts mismatch')
        with archive.extractfile(MAP_MEMBER) as stream:
            raw = stream.read(MAX_MAPPING + 1)
        if len(raw) > MAX_MAPPING or hashlib.sha256(raw).hexdigest() != expected['map_sha256']:
            raise CompanionError('observer identity map checksum mismatch')
        if str(UUID(json.loads(raw)['tenant_id'])) != expected['tenant_id']:
            raise CompanionError('observer identity map tenant mismatch')
        info = archive.getmember(DB_MEMBER)
        if info.uname != expected['restore_user'] or info.gname != expected['restore_group'] or info.mode & 0o027:
            raise CompanionError('observer database restore permissions invalid')
        info = archive.getmember(MAP_MEMBER)
        if info.uname != 'root' or info.gname != expected['restore_group'] or info.mode & 0o027 or not info.mode & 0o040:
            raise CompanionError('observer identity map restore permissions invalid')
        return counts
