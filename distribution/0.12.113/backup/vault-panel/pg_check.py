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

VERSION = "0.1.1"
MAX_CONFIG_BYTES = 32 * 1024 * 1024
_spec = importlib.util.spec_from_file_location('pauk_pg_reference', Path(__file__).with_name('postgres_reference.py'))
references = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(references)
SNAPSHOT_SQL = references.sql()


REQUIRED_TABLES = {"public.tenants", "public.nodes", "public.vpn_clients", "public.vpn_services", "public.vpn_access_plans", "public.node_certificates", "public.desired_states"}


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


def decode_tables(lines, required=None, *, policy=references.CURRENT):
    required = REQUIRED_TABLES if required is None else required
    return references.decode(lines, required, policy)


def database_dump(source, path, *, required=None, policy=references.CURRENT):
    references.policy(policy)
    snapshot = Snapshot(source)
    try:
        rows = snapshot.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSELECT pg_export_snapshot();")
        if len(rows) != 1 or not re.fullmatch(r"[0-9A-Fa-f]+-[0-9A-Fa-f]+-[0-9]+", rows[0]):
            raise RuntimeError("Invalid PostgreSQL snapshot identifier")
        expected = decode_tables(snapshot.query(references.sql(policy)), required, policy=policy)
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


def inspect_dump(path, pg_image, pg_uid, pg_gid, expected=None, *, policy=references.CURRENT):
    references.policy(policy)
    if expected is not None:references.validate(expected, REQUIRED_TABLES, policy)
    """Only a just-created container can receive pg_restore."""
    name = "pauk-backup-verify-" + secrets.token_hex(10)
    nonce = secrets.token_hex(24)
    password = secrets.token_urlsafe(32)
    command = ["docker", "create", "--name", name, "--label", "pauk.backup.verify=" + nonce,
         "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
         "--user", f"{pg_uid}:{pg_gid}", "--memory", "1536m", "--cpus", "1", "--pids-limit", "96",
         "--tmpfs", f"/restore:rw,nosuid,nodev,size=1024m,uid={pg_uid},gid={pg_gid},mode=0700",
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
        if expected is not None and actual != expected:
            raise RuntimeError("Restored table counts or row fingerprints differ from the source snapshot")
        return {"restored": True, "tables": len(actual), "source_snapshot_matched": expected is not None, "table_reference": actual,
                "network": "none", "host_mounts": 0, "postgres_image": pg_image, "table_reference_policy": policy}
    finally:
        candidate = subprocess.run(["docker", "inspect", name], capture_output=True, timeout=15)
        if candidate.returncode == 0:
            current = json.loads(candidate.stdout)[0]
            if current["Config"]["Labels"].get("pauk.backup.verify") != nonce:
                raise RuntimeError("Refusing to remove an unrelated container")
            run(["docker", "rm", "-f", "-v", name], timeout=30)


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


