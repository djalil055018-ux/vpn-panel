#!/usr/bin/env python3
"""Update only the web release; never restore or replace the live database.

The controller stays on the verified 0.1.178 binary. The private recovery
journal survives power loss; --recover rolls back files, retaining all DB writes.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import grp
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import types
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "distribution/0.12.113"
SOURCE = ROOT / "checkpoints/pauk-0.12.113/web"
PKG = Path("/opt/vpn-platform")
LIVE = PKG / "web/standalone"
ENV = Path("/etc/vpn-platform")
STATE = Path("/var/lib/vpn-platform/releases/web-0.12.113.json")
PUBLIC_RECEIPT = Path("/var/lib/vpn-platform/pauk-0.12.103.json")
LIFECYCLE = Path("/var/lib/vpn-platform/lifecycle-state.json")
BOUNDARY = Path("/var/lib/vpn-platform/web-write-boundary")
PENDING = BOUNDARY / "pending.json"
BACKUPS = Path("/var/backups/vpn-platform")
BACKUP_CODE = Path("/usr/local/libexec/vpn-platform/platform-backup.py")
NATIVE_BACKUP_STATE = Path('/var/lib/vpn-platform/native-backup-isolation.json')
SOURCE_PROC_ROOT = Path('/proc')
CONTROLLER_SHA = "b440a4e912047f733bf0e68d5fa37e6a41ad24e6c500c823bd7acd2b53ffeb5a"
DATABASE_HELPER_SHA = "9ebbb7becc6737cbd50439a32b0b75e093b85b992d8e38d756c7d798a3b043e5"
LEGACY_BACKUP_SHA = "7ad98336d3fdf7de93bc76abf7ed1794edd3f84cf3233eaca80e28886cca31d6"
GUARDED_BACKUP_SHA = "9be61ec8d599809ec2808f625857be8c7c4fa0895c8154f2b6ffb4778498f7a4"
APPROVED_BACKUP_HASHES = {LEGACY_BACKUP_SHA, GUARDED_BACKUP_SHA,
    "7ce5dac9c39d8920ddc234579842575f10d189b5c1b7d116e4a5fd9720124939"}
OPERATION = "pauk-web-update-0.12.113"
WEB_UNIT = "vpn-platform-web.service"
WEB_SERVICE_FILE = Path("/etc/systemd/system/vpn-platform-web.service")
WEB_DROPINS = Path("/etc/systemd/system/vpn-platform-web.service.d")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(*args, timeout=60, **options):
    result = subprocess.run(args, timeout=timeout, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, **options)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode}); see its local service journal")
    return result.stdout


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def safe_parents(path, *, system_lock=False):
    for item in reversed((path, *path.parents)):
        if not os.path.lexists(item):
            continue
        info = item.lstat()
        shared_lock = (system_lock and item == Path("/run/lock")
                       and stat.S_IMODE(info.st_mode) == 0o1777)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or (info.st_mode & 0o022 and not shared_lock):
            raise RuntimeError(f"Managed directory must be root-owned without group/other write access: {item}")


def read_file(path, limit=32 * 1024 * 1024):
    safe_parents(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022 or info.st_size > limit):
            raise RuntimeError("Unsafe managed file")
        return source.read(limit + 1)


def atomic_bytes(path, contents, mode=0o600):
    safe_parents(path.parent)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.path.lexists(path):
        read_file(path)
    fd, name = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(contents)
            output.flush()
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
        os.replace(name, path)
        fsync_dir(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def atomic_json(path, value):
    atomic_bytes(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())


def sha(path):
    safe_parents(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022):
            raise RuntimeError("Unsafe managed file")
        checksum = hashlib.sha256()
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            checksum.update(chunk)
        return checksum.hexdigest()


def tree_hash(root):
    """Bind immutable executable inputs, excluding only Next's runtime cache."""
    safe_parents(root)
    if not root.is_dir():
        raise RuntimeError("Missing web directory")
    checksum = hashlib.sha256()
    for folder, directories, files in os.walk(root, followlinks=False):
        base = Path(folder)
        directories.sort()
        files.sort()
        for name in list(directories):
            path = base / name
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise RuntimeError("Unsafe immutable web directory")
            if path.relative_to(root).as_posix() == ".next/cache":
                directories.remove(name)
            elif info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError("Unsafe immutable web directory")
        for name in files:
            path = base / name
            rel = path.relative_to(root).as_posix()
            digest = sha(path)
            checksum.update(json.dumps([rel, digest], separators=(",", ":")).encode() + b"\n")
    return checksum.hexdigest()


def release_manifest():
    data = json.loads((DIST / "web-manifest.json").read_bytes())
    if data.get("version") != "0.12.113" or not isinstance(data.get("files"), dict):
        raise RuntimeError("Invalid web source manifest")
    found = {}
    for path in sorted(SOURCE.rglob("*")):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise RuntimeError("Unsafe web source")
        if path.is_file():
            raw = path.read_bytes()
            found[path.relative_to(SOURCE).as_posix()] = {
                "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
    if found != data["files"]:
        raise RuntimeError("Web source differs from its release manifest")
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def version(path):
    return json.loads(read_file(path / "package.json"))["version"]


def response(port, path):
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as connection:
        connection.request("GET", path)
        reply = connection.getresponse()
        return reply.status, dict(reply.getheaders()), reply.read(1 << 20)


def ready(expected, upgraded=False, *, read_version=None):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        try:
            status, _, raw = response(8080, "/healthz")
            if status != 200 or json.loads(raw).get("version") != "0.1.178":
                raise ValueError("Controller not ready")
            current = version(LIVE) if read_version is None else read_version()
            if current != expected or response(3000, "/login")[0] != 200:
                raise ValueError("Web not ready")
            if upgraded:
                status, headers, _ = response(3000, "/backups")
                headers = {key.lower(): value for key, value in headers.items()}
                if status != 307 or headers.get("location") != "/login" or headers.get("x-frame-options") != "DENY":
                    raise ValueError("Owner page authorization not ready")
                if response(3000, "/seller")[0] != 200:
                    raise ValueError("Seller route not ready")
            return
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            time.sleep(.5)
    raise RuntimeError("Web/controller readiness checks did not pass")


def no_pending():
    safe_parents(BOUNDARY)
    if BOUNDARY.exists() and stat.S_IMODE(BOUNDARY.stat().st_mode) != 0o700:
        raise RuntimeError("Unsafe transaction boundary permissions")
    if os.path.lexists(PENDING):
        raise RuntimeError("Unresolved web transaction. Do not delete its marker; inspect or use --recover")


@contextlib.contextmanager
def lock(path):
    # Ubuntu's standard root-owned sticky /run/lock is safe for a root-owned,
    # O_NOFOLLOW-opened, single-link file; never chmod the shared system folder.
    safe_parents(path.parent, system_lock=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022:
            raise RuntimeError("Unsafe update lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def configuration_hash():
    checksum = hashlib.sha256()
    paths = sorted(ENV.rglob("*"))
    paths += [PKG / "bin/control-plane", BACKUP_CODE, WEB_SERVICE_FILE]
    paths += sorted(WEB_DROPINS.glob("*"))
    for path in paths:
        if path.is_dir() and not path.is_symlink():
            safe_parents(path)
            continue
        if not os.path.lexists(path):
            continue
        checksum.update(str(path).encode() + b"\0" + sha(path).encode() + b"\0")
    return checksum.hexdigest()


def source_database_identity():
    pg = load_module('verified_native_database_source', DIST / 'support/native_postgres_backup.py')
    def command(arguments, *, stdin=None, **options):
        return run(*arguments, input=stdin, **options)
    native = pg.database_source_identity(ENV / 'control-plane.env', command=command,
                                         require_controller=True, proc_root=SOURCE_PROC_ROOT)
    if native['postgres_uid'] != 70 or native['postgres_gid'] != 70:
        raise RuntimeError("The isolated verifier requires the standard PostgreSQL image account")
    # Never include database credentials in this public-safe identity/fingerprint.
    return {key:native[key] for key in ['container_id','image_id','database']}


def isolated_backup_ready(checksum):
    manifest_path=DIST/'support/native-backup-payloads.json'
    if not manifest_path.exists():return False
    manifest=json.loads(manifest_path.read_bytes())
    implementation=load_module('checked_native_backup_install',DIST/'support/native_backup_install.py')
    # A previous helper can pass preflight only as its complete known tuple,
    # backed by the original ready receipt and any subsequent revision.
    accepted={value['sha256']:variant for variant,value in manifest['variants'].items()}
    accepted.update({record[0]:'public' for record in implementation.PUBLIC_PREDECESSORS})
    accepted.update({main:'companions' for main,_,_,_ in implementation.COMPANION_PREDECESSORS})
    if checksum not in accepted or sha(BACKUP_CODE)!=checksum:return False
    # This preflight supplies only a readonly parent guard. It does not grant
    # the verifier a writer/rollback callback or change a protected program.
    ready=implementation.Install(types.SimpleNamespace(safe_parents=safe_parents),DIST/'support',paths={'code':BACKUP_CODE,'pending':PENDING,'state':NATIVE_BACKUP_STATE}).check()
    return ready['variant']==accepted[checksum]


def check(*, preflight=False):
    no_pending()
    read_file(LIFECYCLE)
    if sha(PKG / "bin/control-plane") != CONTROLLER_SHA:
        raise RuntimeError("This web update requires the published controller 0.1.178; it will not replace a custom core")
    backup_sha=sha(BACKUP_CODE)
    if backup_sha not in APPROVED_BACKUP_HASHES and not isolated_backup_ready(backup_sha):
        raise RuntimeError("Unknown native backup helper. Its transaction guards require review; no update performed")
    previous = public_web_parent() if preflight else None

    def inspect(reader):
        return reader(LIVE) if previous is None else read_public_web(previous, reader)

    old = inspect(version)
    if previous is not None and old != "0.12.103":
        raise RuntimeError("The public ownership transition only applies to web 0.12.103")
    if old not in {"0.12.103", "0.12.111", "0.12.112", "0.12.113"}:
        raise RuntimeError("Install the public 0.12.103 checkpoint before this web update")
    run("systemctl", "is-active", "--quiet", WEB_UNIT, "vpn-platform-control-plane.service")
    run("nginx", "-t")
    if previous is None:
        ready(old)
    else:
        ready(old, read_version=lambda: inspect(version))
    result = {"web": old, "runtime_sha256": inspect(tree_hash), "config_sha256": configuration_hash(),
              "database_identity": source_database_identity()}
    if previous is not None:
        if not same_directory(previous, public_web_parent()):
            raise RuntimeError("The public layout changed during preflight")
        print("Verified the public 0.12.103 layout. The update will transfer the web directory to root.")
    return result


def public_web_parent():
    """Recognize the published layout without changing the owner or its receipt."""
    safe_parents(LIVE.parent.parent)
    info = LIVE.parent.lstat()
    if info.st_uid == 0:
        safe_parents(LIVE.parent)
        return None
    account = pwd.getpwnam("vpnplatform-web")
    marker = json.loads(read_file(PUBLIC_RECEIPT))
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != account.pw_uid
            or info.st_gid != account.pw_gid or stat.S_IMODE(info.st_mode) != 0o755
            or not isinstance(marker, dict)
            or marker.get("web") != "0.12.103" or marker.get("control_plane") != "0.1.178"
            or sha(PKG / "bin/control-plane") != CONTROLLER_SHA):
        raise RuntimeError("Unexpected web directory ownership; no automatic repair performed")
    return info


def same_directory(first, second):
    # Listing a directory may update atime, which is not an identity change.
    return (second is not None and os.path.samestat(first, second)
            and first.st_ctime_ns == second.st_ctime_ns
            and first.st_mtime_ns == second.st_mtime_ns
            and first.st_uid == second.st_uid and first.st_gid == second.st_gid
            and first.st_mode == second.st_mode)


def read_public_web(parent, reader):
    """Use only the root-owned standalone tree for this single-process CLI check."""
    if reader not in (version, tree_hash):
        raise ValueError("Unexpected read-only operation")
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    with contextlib.ExitStack() as stack:
        def directory(name, relative_to=None):
            fd = os.open(name, flags, dir_fd=relative_to)
            stack.callback(os.close, fd)
            return fd

        original = directory(".")
        owner = directory(LIVE.parent)
        if not same_directory(parent, os.fstat(owner)):
            raise RuntimeError("The public web directory changed before preflight")
        live = directory(LIVE.name, owner)
        info = os.fstat(live)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("Unexpected standalone directory ownership")
        # Pin the package directory while reusing the normal file and tree
        # checks. No subprocess, service operation or write runs in this scope.
        try:
            os.fchdir(live)
            value = reader(Path("."))
        finally:
            os.fchdir(original)
        if (not same_directory(parent, os.fstat(owner)) or not same_directory(parent, LIVE.parent.lstat())
                or not same_directory(info, os.fstat(live)) or not same_directory(info, LIVE.lstat())):
            raise RuntimeError("The public web directory changed during preflight")
        return value


def secure_public_web_parent():
    """The older public bootstrap left this directory owned by the web user."""
    info = public_web_parent()
    if info is None:
        return
    with lock(Path("/run/lock/vpn-platform-backup.lock")):
        no_pending()
        if read_public_web(info, version) != "0.12.103":
            raise RuntimeError("The public ownership transition only applies to web 0.12.103")
        if not same_directory(info, public_web_parent()):
            raise RuntimeError("Web directory changed concurrently")
        record = STATE.parent / "web-directory-hardening.json"
        if not record.exists():
            atomic_json(record, {"path": str(LIVE.parent), "previous_uid": info.st_uid,
                                 "previous_gid": info.st_gid, "previous_mode": "0755"})
        os.chown(LIVE.parent, 0, info.st_gid, follow_symlinks=False)
        fsync_dir(LIVE.parent)
    print("Protected the older public web directory against service-account renames.", flush=True)


def ensure_backup_boundary():
    """Add the interlock only to the exact older public helper; preserve newer guards."""
    if sha(BACKUP_CODE) != LEGACY_BACKUP_SHA:
        return
    candidate = DIST / "support/platform-backup-boundary.py"
    if hashlib.sha256(candidate.read_bytes()).hexdigest() != GUARDED_BACKUP_SHA:
        raise RuntimeError("Native backup boundary payload checksum differs")
    with lock(Path("/run/lock/vpn-platform-backup.lock")):
        no_pending()
        if sha(BACKUP_CODE) != LEGACY_BACKUP_SHA:
            raise RuntimeError("Native backup helper changed concurrently")
        saved = BACKUPS / ("interlock-0113-" + secrets.token_hex(8)) / "platform-backup.py"
        atomic_bytes(saved, read_file(BACKUP_CODE))
        atomic_bytes(BACKUP_CODE, candidate.read_bytes(), stat.S_IMODE(BACKUP_CODE.stat().st_mode))
    print("Added durable web-transaction protection to the exact older public backup helper.", flush=True)


def no_legacy_backup_process():
    # A Python process which loaded the OLD helper before its atomic replacement
    # must finish before a web transaction starts. New executions load the guard.
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            args = (entry / "cmdline").read_bytes().split(b"\0")
        except (FileNotFoundError, ProcessLookupError):
            continue
        if str(BACKUP_CODE).encode() in args:
            raise RuntimeError("A native backup process is still present. Retry after it finishes; no switch performed")


def build(stage, unit):
    archive = stage / "web.tgz"
    with tarfile.open(archive, "w:gz") as bundle:
        for path in sorted(SOURCE.rglob("*")):
            if path.is_file():
                bundle.add(path, arcname=path.relative_to(SOURCE).as_posix(), recursive=False)
    archive.chmod(0o644)
    worker = stage / "build.py"
    shutil.copyfile(ROOT / "tools/remnawave/build-web.py", worker)
    worker.chmod(0o644)
    run("systemd-run", "--wait", "--pipe", "--collect", "--unit=" + unit,
        "--property=DynamicUser=yes", "--property=StateDirectory=" + unit,
        "--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
        "--property=NoNewPrivileges=yes", "--property=MemoryMax=2600M",
        "--property=InaccessiblePaths=/opt/vpn-platform /etc/vpn-platform /run/docker.sock",
        "/usr/bin/python3", str(worker), str(archive), timeout=900)
    candidate = Path("/var/lib/private") / unit / "web/.next/standalone"
    if json.loads((candidate / "package.json").read_bytes())["version"] != "0.12.113":
        raise RuntimeError("Incorrect candidate version")
    return candidate


def prepare_web(source, target):
    if os.path.lexists(target) or source.is_symlink():
        raise RuntimeError("Unsafe staging directory")
    if any(path.is_symlink() for path in source.rglob("*")):
        raise RuntimeError("Build contains unexpected links")
    shutil.copytree(source, target)
    group = grp.getgrnam("vpnplatform-web").gr_gid
    for path in [target, *target.rglob("*")]:
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise RuntimeError("Build contains special files")
        os.chown(path, 0, group)
        path.chmod(0o750 if path.is_dir() or info.st_mode & 0o111 else 0o640)
    return tree_hash(target)


def clear_own_marker(journal):
    marker = json.loads(read_file(PENDING, 8192))
    if marker != {"operation": OPERATION, "revision": journal["revision"]}:
        raise RuntimeError("The transaction marker changed; recovery remains blocked")
    PENDING.unlink()
    fsync_dir(BOUNDARY)


def paths(revision):
    if not re.fullmatch(r"[0-9a-f]{16}", revision):
        raise RuntimeError("Invalid recovery revision")
    return (LIVE.parent / ("pending-0113-" + revision),
            LIVE.parent / ("previous-0113-" + revision),
            LIVE.parent / ("failed-0113-" + revision),
            BACKUPS / ("upgrade-0113-" + revision) / "transaction.json")


def restore_files(journal):
    stage, previous, failed, journal_path = paths(journal["revision"])
    # Check all inputs before any rename. Only trees bound by this root journal
    # are accepted, even if the process died between two atomic renames.
    live_hash = tree_hash(LIVE) if os.path.lexists(LIVE) else None
    prior_hash = tree_hash(previous) if os.path.lexists(previous) else None
    if os.path.lexists(stage) and tree_hash(stage) != journal["new_sha256"]:
        raise RuntimeError("Staged web changed; manual review required")
    if prior_hash is not None:
        if prior_hash != journal["old"]["runtime_sha256"] or live_hash not in {None, journal["new_sha256"]}:
            raise RuntimeError("Rollback inputs changed; manual review required")
        if live_hash:
            if os.path.lexists(failed):
                raise RuntimeError("Rollback destination already exists")
            LIVE.rename(failed)
        previous.rename(LIVE)
        fsync_dir(LIVE.parent)
    elif live_hash != journal["old"]["runtime_sha256"]:
        raise RuntimeError("Previous web tree is missing or differs")
    run("systemctl", "restart", WEB_UNIT)
    ready(journal["old"]["web"])
    if configuration_hash() != journal["old"]["config_sha256"]:
        raise RuntimeError("Configuration changed during the transaction; boundary retained")
    # Only this updater's success marker may be undone; other releases are never overwritten.
    if STATE.exists():
        current = json.loads(read_file(STATE))
        if current.get("revision") == journal["revision"]:
            if journal["old_state"] is None:
                STATE.unlink()
                fsync_dir(STATE.parent)
            else:
                atomic_json(STATE, journal["old_state"])
    journal["phase"] = "rolled_back"
    atomic_json(journal_path, journal)
    clear_own_marker(journal)


def recovery():
    safe_parents(BOUNDARY)
    marker = json.loads(read_file(PENDING, 8192))
    if set(marker) != {"operation", "revision"} or marker["operation"] != OPERATION:
        raise RuntimeError("The marker belongs to another operation; it was left untouched")
    _, _, _, path = paths(marker["revision"])
    journal = json.loads(read_file(path))
    if journal.get("revision") != marker["revision"] or journal.get("operation") != OPERATION:
        raise RuntimeError("Recovery journal does not match the marker")
    restore_files(journal)
    print("Previous web restored. Live database and customer writes were not changed.")


def snapshot_requirements(expected_database):
    """Run only the catalogue reads supported by the CP178 snapshot verifier."""
    path = ROOT / "tools/0103-database.py"
    if not path.is_file() or path.resolve() != path or hashlib.sha256(path.read_bytes()).hexdigest() != DATABASE_HELPER_SHA:
        raise RuntimeError("Missing or incorrect tools/0103-database.py. Use the complete release kit.")
    database = load_module("native_database", path)
    try:
        db_name = database.stock_database()
        if db_name != expected_database:
            raise RuntimeError("PostgreSQL database changed after the controller identity check")
        # CP178 includes pauk_native_cutover. Its additional schema is supported
        # by the web verifier, so do not run the old schema migration check.
        if database.psql(db_name, "SELECT extname FROM pg_extension WHERE extname NOT IN ('plpgsql','pgcrypto');").strip():
            raise RuntimeError("A nonstandard PostgreSQL extension needs a matching isolated verifier")
        if database.psql(db_name, "SELECT count(*) FROM pg_largeobject_metadata;").strip() != b"0":
            raise RuntimeError("Large-object verification is not supported by this updater")
        # Use the same names as the dump verifier. Read the catalogue only.
        # A table in another schema or a quoted identifier containing a dot
        # cannot stand in for a controller table.
        pg = load_module("native_backup", DIST / "support/native_postgres_backup.py")
        rows = database.psql(db_name, (
            "SELECT coalesce(json_agg(format('%I.%I', schemaname, tablename)), '[]'::json) "
            "FROM pg_catalog.pg_tables WHERE schemaname = 'public';"
        ))
        try:
            tables = json.loads(rows)
        except ValueError:
            raise RuntimeError("Could not verify the PostgreSQL table catalogue") from None
        if not isinstance(tables, list) or not all(isinstance(t, str) for t in tables):
            raise RuntimeError("Invalid PostgreSQL table catalogue")
        missing = pg.REQUIRED_TABLES.difference(tables)
        if missing:
            raise RuntimeError("Required controller tables missing from the configured database: "
                               + ", ".join(sorted(missing)) + ". Check the database and backup before updating.")
    except subprocess.CalledProcessError:
        raise RuntimeError("Could not verify PostgreSQL snapshot requirements. Check the local database service.") from None


def update(before, release):
    revision = secrets.token_hex(8)
    unit = "pauk-0113-build-" + revision
    stage = Path("/opt") / unit
    stage.mkdir(mode=0o755)
    stage.chmod(0o755)
    print("Building isolated web 0.12.113 without installed credentials...", flush=True)
    candidate = build(stage, unit)
    staged, previous, _, journal_path = paths(revision)
    new_hash = prepare_web(candidate, staged)
    no_pending()
    if check() != before:
        raise RuntimeError("Installed web/configuration changed during the build; no switch performed")
    snapshot_requirements(before["database_identity"]["database"])
    backup = journal_path.parent
    safe_parents(backup.parent)
    backup.mkdir(mode=0o700, parents=True)
    pg = load_module("native_backup", DIST / "support/native_postgres_backup.py")
    state = pg.inspect("vpn-platform-postgres")
    # Verify the pre-update recovery copy in a new no-network/no-host-mount PG.
    print("Creating and independently restoring a read-only database snapshot...", flush=True)
    expected = pg.database_dump("vpn-platform-postgres", backup / "database.dump")
    pg.inspect_dump(backup / "database.dump", state["Image"], 70, 70, expected)
    atomic_json(backup / "verified-source-tables.json", expected)
    with tarfile.open(backup / "configuration.tgz", "w:gz") as archive:
        for path in sorted(ENV.rglob("*")):
            if path.is_file():
                archive.add(path, arcname=path.relative_to(ENV).as_posix(), recursive=False)
    os.chmod(backup / "configuration.tgz", 0o600)
    with (backup / "configuration.tgz").open("rb") as configuration:
        os.fsync(configuration.fileno())
    fsync_dir(backup)
    with lock(Path("/run/lock/vpn-platform-backup.lock")):
        no_legacy_backup_process()
        if check() != before:
            raise RuntimeError("Installed files changed during snapshot verification; no switch performed")
        if release_manifest() != release:
            raise RuntimeError("Release source changed during the build; no switch performed")
        if os.path.lexists(previous):
            raise RuntimeError("Previous web destination already exists")
        BOUNDARY.mkdir(mode=0o700, exist_ok=True)
        journal = {"operation": OPERATION, "revision": revision, "phase": "prepared",
                   "old": before, "old_state": json.loads(read_file(STATE)) if STATE.exists() else None,
                   "new_sha256": new_hash, "release_sha256": release,
                   "database_sha256": sha(backup / "database.dump"), "database_tables": len(expected)}
        atomic_json(journal_path, journal)
        fd = os.open(PENDING, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as marker:
            json.dump({"operation": OPERATION, "revision": revision}, marker)
            marker.flush()
            os.fsync(marker.fileno())
        fsync_dir(BOUNDARY)
        try:
            LIVE.rename(previous)
            fsync_dir(LIVE.parent)
            staged.rename(LIVE)
            fsync_dir(LIVE.parent)
            journal["phase"] = "switched"
            atomic_json(journal_path, journal)
            run("systemctl", "restart", WEB_UNIT)
            ready("0.12.113", upgraded=True)
            if tree_hash(LIVE) != new_hash or configuration_hash() != before["config_sha256"]:
                raise RuntimeError("Immutable inputs changed during the switch")
            atomic_json(STATE, {"version": "0.12.113", "revision": revision,
                               "release_sha256": release, "runtime_sha256": new_hash})
            journal["phase"] = "complete"
            atomic_json(journal_path, journal)
            clear_own_marker(journal)
        except Exception:
            restore_files(journal)
            raise
    print(json.dumps({"web": "0.12.113", "controller": "0.1.178", "database_writes": 0,
                      "snapshot_tables_verified": len(expected), "previous_web": str(previous)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", action="store_true", help="Validate installed compatibility without building or changing files")
    action.add_argument("--recover", action="store_true", help="Recover only this updater's interrupted web transaction")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run with sudo")
    os.umask(0o077)
    with lock(Path("/run/lock/pauk-0113-upgrade.lock")):
        if args.recover:
            with lock(Path("/run/lock/vpn-platform-backup.lock")):
                recovery()
            return
        before = check(preflight=True)
        release = release_manifest()
        if STATE.exists():
            state = json.loads(read_file(STATE))
            if (state.get("release_sha256") == release
                    and state.get("runtime_sha256") == before["runtime_sha256"]
                    and before["web"] == "0.12.113"):
                ready("0.12.113", upgraded=True)
                print("This exact PAUK web release is already installed; nothing changed.")
                return
        snapshot_requirements(before["database_identity"]["database"])
        if args.check:
            print("Compatible web/controller; source manifest verified. No configuration or database was changed.")
        else:
            secure_public_web_parent()
            if check() != before:
                raise RuntimeError("Installed web/configuration changed after preflight. No build started.")
            ensure_backup_boundary()
            before = check()
            update(before, release)


if __name__ == "__main__":
    try:
        main()
    except subprocess.TimeoutExpired:
        print("An update operation timed out. Inspect its service journal and any pending transaction; do not delete the marker.", file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from None
