#!/usr/bin/env python3
"""Root-owned bot checkpoints. Production PostgreSQL is read only throughout.

All SQL restoration takes place in a newly created, network-isolated container.
No command in this program restores into the source container.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import io
import importlib.util
import json
import os
import grp
import pwd
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.2.0"
MAX_CONFIG_BYTES = 32 * 1024 * 1024
_spec = importlib.util.spec_from_file_location('pauk_pg_reference', Path(__file__).with_name('postgres_reference.py'))
references = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(references)
SNAPSHOT_SQL = references.sql()
REQUIRED_TABLES = {"public.telegram_users", "public.vpn_accounts", "public.orders"}


COMMERCE_MAINTENANCE = Path('/var/lib/pauk-commerce-maintenance/pending.json')
class CommerceMaintenanceDeferred(RuntimeError):
    pass


def require_commerce_maintenance_clear():
    # The marker is a durable boundary, never a PID/time expiry lease.
    parent = COMMERCE_MAINTENANCE.parent
    for directory in reversed((parent, *parent.parents)):
        if directory.resolve() != directory:
            raise CommerceMaintenanceDeferred('commerce_update_pending')
        try:
            info = directory.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise CommerceMaintenanceDeferred('commerce_update_pending')
        if directory == parent and stat.S_IMODE(info.st_mode) != 0o700:
            raise CommerceMaintenanceDeferred('commerce_update_pending')
    try:
        COMMERCE_MAINTENANCE.lstat()
    except FileNotFoundError:
        return
    raise CommerceMaintenanceDeferred('commerce_update_pending')


def run(args, *, stdin=None, output=None, timeout=180):
    with contextlib.ExitStack() as stack:
        err = stack.enter_context(open(os.devnull, "wb"))
        result = subprocess.run(args, input=stdin, stdout=output or subprocess.PIPE,
                                stderr=err, check=False, timeout=timeout)
        if result.returncode:
            # Credentials and rows must never reach journald via subprocess errors.
            raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode})")
        return result.stdout if output is None else None


def inspect(name):
    return json.loads(run(["docker", "inspect", name]))[0]


def private_dir(path: Path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(fd).st_uid != 0:
            raise RuntimeError("Backup directory is not owned by root")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def private_write(path: Path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())


def digest(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        meta = os.fstat(source.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_nlink != 1:
            raise RuntimeError("Unsafe checkpoint file")
        h = hashlib.sha256()
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            h.update(chunk)
        return h.hexdigest()


def source_read(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        meta = os.fstat(source.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX_CONFIG_BYTES:
            raise RuntimeError("Invalid configuration file")
        data = source.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            raise RuntimeError("Configuration file exceeds limit")
    return data, meta


def source_psql(container):
    return ["docker", "exec", "-i", container, "sh", "-ec",
            'exec psql -X -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"']


class Snapshot:
    def __init__(self, source):
        self.process = subprocess.Popen(source_psql(source), stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.buffer = b""
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.process.stdout, selectors.EVENT_READ)

    def query(self, sql, timeout=120):
        marker = ("PAUK_" + secrets.token_hex(16)).encode()
        self.process.stdin.write(sql.encode() + b"\n\\echo " + marker + b"\n")
        self.process.stdin.flush()
        lines, deadline = [], time.monotonic() + timeout
        while time.monotonic() < deadline:
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                if line.strip() == marker:
                    return [line.decode() for line in lines if line.strip()]
                lines.append(line)
            if sum(map(len, lines)) + len(self.buffer) > 2 * 1024 * 1024:
                raise RuntimeError("Snapshot metadata exceeds limit")
            if self.selector.select(min(1, max(0, deadline - time.monotonic()))):
                data = os.read(self.process.stdout.fileno(), 65536)
                if not data:
                    raise RuntimeError("Read-only snapshot session ended early")
                self.buffer += data
        raise TimeoutError("Read-only snapshot session timed out")

    def close(self):
        try:
            if self.process.poll() is None:
                self.process.communicate(input=b"ROLLBACK;\n\\q\n", timeout=5)
        except (BrokenPipeError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait(timeout=5)
        finally:
            self.selector.close()
            self.process.stdin.close()
            self.process.stdout.close()


def decode_tables(lines, *, policy=references.CURRENT):
    return references.decode(lines, REQUIRED_TABLES, policy)


def database_dump(source, path, *, policy=references.CURRENT):
    references.policy(policy)
    snapshot = Snapshot(source)
    try:
        rows = snapshot.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSELECT pg_export_snapshot();")
        if len(rows) != 1 or not re.fullmatch(r"[0-9A-Fa-f]+-[0-9A-Fa-f]+-[0-9]+", rows[0]):
            raise RuntimeError("Invalid PostgreSQL snapshot identifier")
        expected = decode_tables(snapshot.query(references.sql(policy)), policy=policy)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as target:
            run(["docker", "exec", source, "sh", "-ec",
                 'exec pg_dump --format=custom --compress=6 --no-owner --no-privileges '
                 '--snapshot="$1" -U "$POSTGRES_USER" -d "$POSTGRES_DB"', "pauk-dump", rows[0]],
                output=target, timeout=180)
            target.flush()
            os.fsync(target.fileno())
        if path.stat().st_size < 1024:
            raise RuntimeError("PostgreSQL dump is too small")
        return expected
    finally:
        snapshot.close()


def verify_dump(path, pg_image, pg_uid, pg_gid, expected, *, policy=references.CURRENT):
    """Only a just-created container can receive pg_restore."""
    references.validate(expected, REQUIRED_TABLES, policy)
    name = "pauk-backup-verify-" + secrets.token_hex(10)
    nonce = secrets.token_hex(24)
    password = secrets.token_urlsafe(32)
    command = ["docker", "create", "--name", name, "--label", "pauk.backup.verify=" + nonce,
         "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
         "--user", f"{pg_uid}:{pg_gid}", "--memory", "768m", "--cpus", "1", "--pids-limit", "96",
         "--tmpfs", f"/restore:rw,nosuid,nodev,size=384m,uid={pg_uid},gid={pg_gid},mode=0700",
         "--tmpfs", "/tmp:rw,nosuid,nodev,size=16m,mode=1777",
         "--tmpfs", f"/var/run/postgresql:rw,nosuid,nodev,size=8m,uid={pg_uid},gid={pg_gid},mode=0750",
         "-e", "PGDATA=/restore/pgdata", "-e", "POSTGRES_USER=verifier", "-e", "POSTGRES_DB=verifier",
         "-e", "POSTGRES_PASSWORD=" + password, "-e", "PGPASSWORD=" + password]
    image = json.loads(run(["docker", "image", "inspect", pg_image]))[0]
    for volume in image["Config"].get("Volumes") or {}:
        if not volume.startswith("/var/lib/postgresql") or ".." in Path(volume).parts:
            raise RuntimeError("Unexpected PostgreSQL image volume")
        command += ["--tmpfs", f"{volume}:rw,nosuid,nodev,size=8m,uid={pg_uid},gid={pg_gid},mode=0700"]
    command += [pg_image, "postgres", "-c", "listen_addresses=127.0.0.1", "-c", "shared_buffers=32MB",
                "-c", "max_connections=10", "-c", "max_wal_size=128MB"]
    try:
        run(command)
        run(["docker", "start", name])
        state = inspect(name)
        if (state["Config"]["Labels"].get("pauk.backup.verify") != nonce or
                state["HostConfig"]["NetworkMode"] != "none" or
                any(mount["Type"] != "tmpfs" for mount in state["Mounts"])):
            raise RuntimeError("Restore isolation assertion failed")
        # TCP readiness avoids the entrypoint's temporary initialization server.
        sql = ["docker", "exec", "-i", name, "psql", "-h", "127.0.0.1", "-X", "-qAt",
               "-v", "ON_ERROR_STOP=1", "-U", "verifier", "-d", "verifier"]
        deadline = time.monotonic() + 75
        while True:
            try:
                if run(sql, stdin=b"SELECT 1;", timeout=4).strip() == b"1":
                    break
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("Isolated PostgreSQL failed to start")
            time.sleep(0.5)
        # Input is a root-owned file; the isolated server has no host mounts or network.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            result = subprocess.run(["docker", "exec", "-i", name, "pg_restore", "-h", "127.0.0.1",
                                     "--single-transaction", "--exit-on-error", "--no-owner", "--no-privileges",
                                     "-U", "verifier", "-d", "verifier"], stdin=source,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
        if result.returncode:
            raise RuntimeError("Isolated pg_restore failed")
        actual = decode_tables(run(sql, stdin=references.sql(policy).encode(), timeout=120).decode().splitlines(), policy=policy)
        if actual != expected:
            raise RuntimeError("Restored table counts or row fingerprints differ from the source snapshot")
        return {"restored": True, "tables": len(actual), "source_snapshot_matched": True,
                "network": "none", "host_mounts": 0, "postgres_image": pg_image, "table_reference_policy": policy}
    finally:
        candidate = subprocess.run(["docker", "inspect", name], capture_output=True, timeout=15)
        if candidate.returncode == 0:
            current = json.loads(candidate.stdout)[0]
            if current["Config"]["Labels"].get("pauk.backup.verify") != nonce:
                raise RuntimeError("Refusing to remove an unrelated container")
            run(["docker", "rm", "-f", "-v", name], timeout=30)


def runtime_config(config):
    bot = inspect(config["bot"])
    db = inspect(config["database"])
    labels = bot["Config"].get("Labels", {})
    files = labels["com.docker.compose.project.config_files"].split(",")
    workdir = Path(labels["com.docker.compose.project.working_dir"])
    allowed = Path(config["project_root"]).resolve()
    paths = [Path(item) for item in files] + [workdir / ".env"]
    contents = {}
    for path in paths:
        if not path.is_absolute() or not path.resolve().is_relative_to(allowed):
            raise RuntimeError("Compose configuration escaped the project root")
        contents[str(path)] = source_read(path)
        meta = contents[str(path)][1]
        if meta.st_uid != 0 or meta.st_mode & 0o022:
            raise RuntimeError("Compose configuration is not protected from other users")
    value = {"bot_image": bot["Image"], "postgres_image": db["Image"],
             "bot_config": bot["Config"], "database_config": db["Config"],
             "compose_files": files, "workdir": str(workdir),
             "files_sha256": {name: hashlib.sha256(data).hexdigest()
                              for name, (data, _) in contents.items()}}
    fingerprint = hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
    return value, contents, fingerprint


def archive_config(path, config, runtime, compose_contents):
    members = dict(compose_contents)
    directories = {}
    for root in config["configuration_paths"]:
        root = Path(root)
        if not root.exists():
            continue
        if root.is_symlink():
            raise RuntimeError("Configuration root is a symlink")
        if root.is_dir():
            directories[str(root)] = root.stat()
        paths = [root] if root.is_file() else list(root.rglob("*"))
        for item in paths:
            if item.is_symlink():
                raise RuntimeError("Configuration includes a symlink")
            if item.is_file():
                members[str(item)] = source_read(item)
            elif item.is_dir():
                directories[str(item)] = item.stat()
            else:
                raise RuntimeError("Configuration includes a special file")
    records = {}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as output, tarfile.open(fileobj=output, mode="w:gz") as tar:
        def ownership(entry, meta):
            entry.uid, entry.gid, entry.mode = meta.st_uid, meta.st_gid, meta.st_mode & 0o777
            try:
                entry.uname, entry.gname = pwd.getpwuid(meta.st_uid).pw_name, grp.getgrgid(meta.st_gid).gr_name
            except KeyError:
                pass
        for name, meta in sorted(directories.items()):
            entry = tarfile.TarInfo(name.lstrip("/"))
            entry.type = tarfile.DIRTYPE
            ownership(entry, meta)
            tar.addfile(entry)
            records[entry.name] = {"type": "directory", "mode": entry.mode,
                                   "uid": entry.uid, "gid": entry.gid, "uname": entry.uname, "gname": entry.gname}
        payloads = {name.lstrip("/"): (data, meta) for name, (data, meta) in members.items()}
        payloads["checkpoint/runtime-private.json"] = (json.dumps(runtime, sort_keys=True).encode(), None)
        for name, (data, meta) in sorted(payloads.items()):
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(data), 0o600
            if meta:
                ownership(entry, meta)
            tar.addfile(entry, io.BytesIO(data))
            records[name] = {"type": "file", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                             "mode": entry.mode, "uid": entry.uid, "gid": entry.gid,
                             "uname": entry.uname, "gname": entry.gname}
    with tarfile.open(path, "r:gz") as tar:
        if {m.name for m in tar.getmembers()} != set(records):
            raise RuntimeError("Configuration archive member mismatch")
        for member in tar:
            record = records[member.name]
            if (member.mode != record["mode"] or member.uid != record["uid"] or member.gid != record["gid"] or
                    (record["type"] == "directory" and not member.isdir()) or
                    (record["type"] == "file" and (not member.isfile() or hashlib.sha256(tar.extractfile(member).read()).hexdigest() != record["sha256"]))):
                raise RuntimeError("Configuration archive validation failed")
    with path.open("rb") as source:
        os.fsync(source.fileno())
    return records


def image_cache(root, image):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("Invalid image digest")
    directory = root / image[7:]
    target = directory / "image.tar"
    checksum = directory / "sha256"
    if directory.exists():
        if directory.is_symlink() or not directory.is_dir() or directory.stat().st_uid != 0:
            raise RuntimeError("Unsafe cached image directory")
        expected, _ = source_read(checksum)
        if digest(target) != expected.decode().strip():
            raise RuntimeError("Cached image checksum mismatch")
    else:
        staging = root / (".pending-" + image[7:] + "-" + secrets.token_hex(6))
        private_dir(staging)
        temp = staging / "image.tar"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as output:
                run(["docker", "image", "save", image], output=output, timeout=180)
                output.flush()
                os.fsync(output.fileno())
            checksum_bytes = (digest(temp) + "\n").encode()
            private_write(staging / "sha256", checksum_bytes)
            fd = os.open(staging, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            staging.rename(directory)
        finally:
            if staging.exists():
                shutil.rmtree(staging)
    return {"image": image, "file": "images/" + image[7:] + "/image.tar",
            "size": target.stat().st_size, "sha256": digest(target)}


def prune(root, keep):
    verified = []
    for path in root.iterdir():
        if not re.fullmatch(r"\d{8}T\d{6}Z-[a-f0-9]{12}", path.name) or path.is_symlink() or not path.is_dir():
            continue
        data, _ = source_read(path / "manifest.json")
        if json.loads(data).get("status") == "verified":
            verified.append(path)
    for path in sorted(verified, reverse=True)[keep:]:
        if path.parent != root or path.resolve().parent != root.resolve():
            raise RuntimeError("Refusing to prune outside the checkpoint root")
        shutil.rmtree(path)
    # Failed jobs never replace a verified checkpoint. Keep three for diagnosis.
    failed = sorted((p for p in root.iterdir() if re.fullmatch(r"failed-\d{8}T\d{6}Z-[a-f0-9]{12}", p.name)
                     and not p.is_symlink() and p.is_dir()), reverse=True)
    for path in failed[3:]:
        shutil.rmtree(path)
    # A killed process can leave hidden staging data. Only root-owned, old private
    # directories matching our exact names are reclaimed while holding the lock.
    age_limit = time.time() - 86400
    images = root / "images"
    for parent, pattern in [(root, r"\.pending-\d{8}T\d{6}Z-[a-f0-9]{12}"),
                            (images, r"\.pending-[a-f0-9]{64}-[a-f0-9]{12}")]:
        for path in parent.iterdir():
            meta = path.lstat()
            if re.fullmatch(pattern, path.name) and stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and meta.st_mtime < age_limit:
                shutil.rmtree(path)
    referenced = set()
    for path in root.iterdir():
        if path.is_symlink() or not path.is_dir() or not (path / "manifest.json").is_file():
            continue
        data, _ = source_read(path / "manifest.json")
        referenced.update(item["image"][7:] for item in json.loads(data).get("images", []))
    for path in images.iterdir():
        meta = path.lstat()
        if re.fullmatch(r"[a-f0-9]{64}", path.name) and path.name not in referenced and stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and meta.st_mtime < time.time() - 7 * 86400:
            shutil.rmtree(path)


def create(config, *, runtime_provider=runtime_config, configuration_archiver=archive_config):
    if os.geteuid() != 0:
        raise RuntimeError("Host checkpoints require root")
    os.umask(0o077)
    require_commerce_maintenance_clear()
    root = Path(config["root"])
    private_dir(root)
    lock = os.open(root / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "busy"}
        require_commerce_maintenance_clear()
        images = root / "images"
        private_dir(images)
        checkpoint = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + secrets.token_hex(6)
        pending = root / (".pending-" + checkpoint)
        private_dir(pending)
        stage = "runtime"
        try:
            runtime, contents, fence = runtime_provider(config)
            pg_uid = int(run(["docker", "exec", config["database"], "id", "-u", "postgres"]).strip())
            pg_gid = int(run(["docker", "exec", config["database"], "id", "-g", "postgres"]).strip())
            stage = "database_dump"
            tables = database_dump(config["database"], pending / "database.dump")
            stage = "isolated_restore"
            verification = verify_dump(pending / "database.dump", runtime["postgres_image"], pg_uid, pg_gid, tables)
            stage = "configuration_archive"
            archive_members = configuration_archiver(pending / "configuration.tgz", config, runtime, contents)
            stage = "image_export"
            recovery_images = runtime.get('recovery_images', [runtime['bot_image'], runtime['postgres_image']])
            if not isinstance(recovery_images, list) or not 1 <= len(set(recovery_images)) <= 4:
                raise RuntimeError('Unsupported recovery image collection')
            saved_images = [image_cache(images, image) for image in sorted(set(recovery_images))]
            stage = "deployment_fence"
            if runtime_provider(config)[2] != fence:
                raise RuntimeError("Bot deployment or configuration changed during the checkpoint")
            manifest = {"schema_version": 2, "table_reference_policy": references.CURRENT, "component_version": VERSION, "id": checkpoint,
                        "created_at": datetime.now(timezone.utc).isoformat(), "status": "verified",
                        "postgres_restore": verification, "tables": tables, "images": saved_images,
                        "configuration_members": archive_members, "source_fingerprint": fence,
                        "files": {name: {"size": (pending / name).stat().st_size, "sha256": digest(pending / name)}
                                  for name in ["database.dump", "configuration.tgz"]}}
            private_write(pending / "manifest.json", json.dumps(manifest, sort_keys=True, indent=2).encode())
            pending.rename(root / checkpoint)
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            prune(root, max(1, min(30, int(config.get("retention", 7)))))
            return {"status": "verified", "id": checkpoint, "tables": len(tables),
                    "source_snapshot_matched": True, "bot_image": runtime["bot_image"]}
        except BaseException as error:
            if pending.exists():
                private_write(pending / "failure.json", json.dumps({"status": "failed", "reason": type(error).__name__,
                              "stage": stage, "at": datetime.now(timezone.utc).isoformat()}).encode())
                pending.rename(root / ("failed-" + checkpoint))
            raise
    finally:
        os.close(lock)


def main():
    def interrupted(_signal, _frame):
        raise InterruptedError("Checkpoint was interrupted")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/etc/pauk-bot-backup.json")
    args = parser.parse_args()
    try:
        data, meta = source_read(Path(args.config))
        if meta.st_uid != 0 or meta.st_mode & 0o022:
            raise RuntimeError("Unsafe host backup configuration")
        print(json.dumps(create(json.loads(data))))
    except CommerceMaintenanceDeferred:
        print(json.dumps({"status": "deferred", "reason": "commerce_update_pending"}))
        return
    except Exception as error:
        print(json.dumps({"status": "failed", "reason": type(error).__name__}))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
