#!/usr/bin/env python3
"""Encrypt, sign and copy a previously verified checkpoint, never customer APIs."""
from __future__ import annotations
import base64
import contextlib
import fcntl
import hashlib
import io
import json
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import *
import native
import pg_check
import vault_transport


def command(args, *, stdin=None, timeout=180, env=None):
    result = subprocess.run(args, input=stdin, capture_output=True, timeout=timeout, env=env)
    if result.returncode:
        raise RuntimeError(Path(args[0]).name + " failed")
    return result.stdout


def ssh_args(config, operation):
    args = vault_transport.ssh_args(config, operation, ID_RE)
    vault_transport.protected_ssh_inputs(config)
    return args


def rpc(config, operation, header=None, payload=None):
    process = subprocess.Popen(ssh_args(config, operation), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    try:
        if header is not None:
            process.stdin.write(json.dumps(header, separators=(",", ":")).encode() + b"\n")
            process.stdin.flush()
        else:
            process.stdin.close()
        line = process.stdout.readline(MAX_HEADER + 1)
        if len(line) > MAX_HEADER or not line.endswith(b"\n"):
            raise RuntimeError("Vault did not return a bounded response")
        response = decode_json(line)
        if header is not None:
            if response.get("status") == "ready":
                fd, meta = open_file(payload, 0, max_size=MAX_CIPHER)
                if meta.st_size != header["size"]:
                    os.close(fd)
                    raise RuntimeError("Encrypted packet changed")
                with os.fdopen(fd, "rb") as source:
                    for chunk in iter(lambda: source.read(1024 * 1024), b""):
                        process.stdin.write(chunk)
                process.stdin.close()
                line = process.stdout.readline(MAX_HEADER + 1)
                if len(line) > MAX_HEADER or not line.endswith(b"\n"):
                    raise RuntimeError("Vault did not acknowledge uploaded data")
                response = decode_json(line)
            else:
                process.stdin.close()
        code = process.wait(timeout=30)
        if code or response.get("status") == "rejected":
            raise RuntimeError("Vault operation was rejected")
        return response
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        process.stdout.close()
        if not process.stdin.closed:
            process.stdin.close()


def archive_packet(config, checkpoint, manifest_bytes, manifest, staging):
    return native.archive_packet(config, checkpoint, manifest_bytes, manifest, staging)


def make_packet(config, identifier, manifest_bytes, manifest, state):
    staging = state / ("packet-" + identifier)
    if staging.exists():
        header = header_check(decode_json(small(staging / "header.json", 0)))
        digest, size = hash_file(staging / "payload.gpg")
        if (header["id"] == identifier and header["manifest_sha256"] == hashlib.sha256(manifest_bytes).hexdigest()
                and header["sha256"] == digest and header["size"] == size):
            return staging, header
        raise ValueError("Existing packet is inconsistent")
    pending = state / (".packet-" + secrets.token_hex(10))
    pending.mkdir(mode=0o700)
    try:
        bundle, reference_sha = archive_packet(config, identifier, manifest_bytes, manifest, pending)
        payload = pending / "payload.gpg"
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(state), "GNUPGHOME": config["gnupg_home"]}
        command(["gpg", "--no-options", "--homedir", config["gnupg_home"], "--batch", "--no-tty",
                 "--trust-model", "always", "--cipher-algo", "AES256", "--compress-algo", "none",
                 "--recipient", config["recipient_fingerprint"], "--output", str(payload), "--encrypt", str(bundle)],
                timeout=180, env=env)
        bundle.unlink()
        digest, size = hash_file(payload)
        if not 1024 <= size <= MAX_CIPHER:
            raise ValueError("Encrypted packet exceeds limit")
        header = {"version": 1, "id": identifier, "sha256": digest, "size": size,
                  "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(), "reference_sha256": reference_sha}
        message = pending / "message"
        exclusive(message, canonical(header))
        command(["ssh-keygen", "-q", "-Y", "sign", "-f", config["ssh_key"], "-n", NAMESPACE, str(message)], timeout=15)
        header["signature_b64"] = base64.b64encode(small(pending / "message.sig", 0, 4096)).decode()
        header_check(header)
        message.unlink()
        (pending / "message.sig").unlink()
        exclusive(pending / "header.json", json.dumps(header, sort_keys=True).encode())
        dir_sync(pending)
        pending.rename(staging)
        dir_sync(state)
        return staging, header
    finally:
        if pending.exists():
            assert pending.parent == state and pending.name.startswith(".packet-")
            shutil.rmtree(pending)


NATIVE_LOCK = "/run/lock/vpn-platform-backup.lock"


def open_source_lock(value):
    """Only the native runtime lock disappears at boot. Never replace a guard."""
    path = Path(value)
    if path.anchor != "/" or ".." in path.parts or str(path) != value:
        raise ValueError("Invalid source backup lock path")
    volatile = value == NATIVE_LOCK
    for parent in reversed(path.parents):
        info = parent.lstat()
        sticky = volatile and parent == path.parent and info.st_mode & stat.S_ISVTX
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 and not sticky):
            raise ValueError("Unprotected source backup lock parent")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    if volatile:
        flags |= os.O_CREAT
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022):
            raise ValueError("Unprotected source backup lock")
        return fd
    except BaseException:
        os.close(fd)
        raise


def synchronize(config):
    if os.geteuid() != 0:
        raise ValueError("Replication must run as root")
    root = Path(config["backup_root"])
    state = Path(config["state"])
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    meta = state.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o077:
        raise ValueError("Unsafe replication state")
    lock = os.open(state / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "busy"}
        source_lock = open_source_lock(config["native_lock"])
        try:
            fcntl.flock(source_lock, fcntl.LOCK_SH)
            candidates = sorted(path for path in root.iterdir() if ID_RE.fullmatch(path.name) and path.is_dir() and not path.is_symlink())
            if not candidates:
                raise ValueError("No verified checkpoint exists")
            selected = candidates[-1]
            raw = small(selected / "manifest.json", 0, MAX_MANIFEST)
            manifest = native.manifest(raw, selected.name)
            if manifest.get("status") != "verified" or manifest.get("id") != selected.name:
                raise ValueError("Newest checkpoint is not verified")
            remote = rpc(config, ["status-v1", selected.name])
            if remote.get("status") == "verified" and remote.get("manifest_sha256") == hashlib.sha256(raw).hexdigest():
                result = {"status": "verified", "id": selected.name, "already_present": True, "receipt": remote}
            else:
                staging, header = make_packet(config, selected.name, raw, manifest, state)
                result = None
        finally:
            os.close(source_lock)
        if result is None:
            response = rpc(config, ["receive-v1"], header, staging / "payload.gpg")
            if response.get("id") != selected.name or response.get("status") not in {"received", "pending", "verified"}:
                raise RuntimeError("Vault did not accept the checkpoint")
            deadline = time.monotonic() + 360
            while time.monotonic() < deadline:
                response = rpc(config, ["status-v1", selected.name])
                if response.get("status") == "verified":
                    break
                if response.get("status") == "failed" and response != remote:
                    raise RuntimeError("Independent recovery verification failed")
                time.sleep(5)
            else:
                raise TimeoutError("Waiting for vault verification timed out")
            if response.get("manifest_sha256") != header["manifest_sha256"]:
                raise RuntimeError("Independent receipt does not match the source")
            result = {"status": "verified", "id": selected.name, "already_present": False, "receipt": response}
        result["checked_at"] = datetime.now(timezone.utc).isoformat()
        temp = state / (".receipt-" + secrets.token_hex(8))
        exclusive(temp, json.dumps(result, sort_keys=True).encode())
        os.replace(temp, state / "replication.json")
        packet = state / ("packet-" + selected.name)
        if packet.exists():
            assert packet.parent == state and not packet.is_symlink()
            shutil.rmtree(packet)
        return result
    finally:
        os.close(lock)


def main():
    def interrupted(_signal, _frame):
        raise InterruptedError("Replication interrupted")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    signal.alarm(1500)
    os.umask(0o077)
    try:
        config = vault_transport.configuration("/etc/pauk-panel-vault/sender.json", decode_json)
        print(json.dumps(synchronize(config)))
    except Exception as error:
        print(json.dumps({"status": "failed", "reason": type(error).__name__}))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
