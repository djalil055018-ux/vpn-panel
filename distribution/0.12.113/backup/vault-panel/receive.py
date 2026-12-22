#!/usr/bin/env python3
"""Unprivileged forced SSH command. Store ciphertext or return root's receipt."""
from __future__ import annotations
import fcntl
import hashlib
import json
import os
import pwd
import secrets
import shutil
import signal
import stat
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import *
import vault_health
import vault_transport


def reply(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


def status(config, identifier):
    if not ID_RE.fullmatch(identifier):
        raise ValueError("Invalid checkpoint ID")
    try:
        value = root_metadata(Path(config["status"]) / (identifier + ".json"))
    except FileNotFoundError:
        return {"status": "pending", "id": identifier}
    if value.get("id") != identifier:
        raise ValueError("Invalid root receipt")
    return value


def cleanup(staging):
    # Only fixed entries; do not recursively traverse an upload-owned tree as root.
    for name in ["payload.gpg", "header.json", "signature", "message"]:
        (staging / name).unlink(missing_ok=True)
    staging.rmdir()


def receive(config):
    line = sys.stdin.buffer.readline(MAX_HEADER + 1)
    if len(line) > MAX_HEADER or not line.endswith(b"\n"):
        raise ValueError("Invalid header length")
    header = header_check(decode_json(line))
    existing = status(config, header["id"])
    if existing["status"] == "verified":
        if existing.get("manifest_sha256") != header["manifest_sha256"]:
            raise ValueError("Checkpoint ID is already sealed with another manifest")
        reply(existing)
        return
    incoming = Path(config["incoming"])
    meta = incoming.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
        raise ValueError("Unsafe incoming directory")
    lock = os.open(incoming / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        lock_meta = os.fstat(lock)
        if not stat.S_ISREG(lock_meta.st_mode) or lock_meta.st_uid != os.geteuid() or lock_meta.st_nlink != 1:
            raise ValueError("Unsafe upload lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            reply({"status": "busy", "id": header["id"]})
            return
        ready = incoming / (header["id"] + ".ready")
        if ready.exists():
            fd = os.open(ready, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                saved = header_check(decode_json(small("header.json", os.geteuid(), dir_fd=fd)))
            finally:
                os.close(fd)
            if saved != header:
                raise ValueError("Conflicting upload is pending")
            reply({"status": "pending", "id": header["id"]})
            return
        occupied, entries = 0, 0
        for item in os.scandir(incoming):
            entries += 1
            if entries > 128:
                raise ValueError("Too many pending uploads")
            if item.is_dir(follow_symlinks=False):
                try:
                    occupied += (Path(item.path) / "payload.gpg").lstat().st_size
                except FileNotFoundError:
                    pass
        if occupied + header["size"] > config["max_incoming_bytes"] or shutil.disk_usage(incoming).free < config["min_free_bytes"] + header["size"]:
            raise ValueError("Upload storage limit reached")
        staging = incoming / (".upload-" + secrets.token_hex(12))
        staging.mkdir(mode=0o700)
        try:
            import base64
            exclusive(staging / "signature", base64.b64decode(header["signature_b64"], validate=True))
            command = ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", config["allowed_signers"],
                       "-I", IDENTITY, "-n", NAMESPACE, "-s", str(staging / "signature")]
            signature = subprocess.run(command, input=canonical(header), stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=10)
            if signature.returncode:
                raise ValueError("Header signature rejected")
            (staging / "signature").unlink()
            reply({"status": "ready", "id": header["id"]})
            fd = os.open(staging / "payload.gpg", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            remaining, h = header["size"], hashlib.sha256()
            with os.fdopen(fd, "wb") as target:
                while remaining:
                    chunk = sys.stdin.buffer.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError("Encrypted upload ended early")
                    target.write(chunk)
                    h.update(chunk)
                    remaining -= len(chunk)
                if sys.stdin.buffer.read(1):
                    raise ValueError("Unexpected trailing upload data")
                target.flush()
                os.fsync(target.fileno())
            if h.hexdigest() != header["sha256"]:
                raise ValueError("Encrypted upload checksum mismatch")
            exclusive(staging / "header.json", json.dumps(header, sort_keys=True).encode())
            dir_sync(staging)
            staging.rename(ready)
            dir_sync(incoming)
            reply({"status": "received", "id": header["id"], "sha256": header["sha256"], "size": header["size"]})
        finally:
            if staging.exists():
                cleanup(staging)
    finally:
        os.close(lock)


def root_metadata(path):
    return vault_transport.metadata(path, decode_json, MAX_HEADER)


def dispatch(config, command):
    if command == ["receive-v1"]:
        receive(config)
    elif len(command) == 2 and command[0] == "status-v1":
        reply(status(config, command[1]))
    elif command == ["health-v1"]:
        reply(vault_health.export("bot", config.get("health_export")))
    else:
        raise ValueError("Command is not permitted")


def main(config_path=Path("/etc/pauk-panel-vault/receiver.json")):
    def timeout(_signal, _frame):
        raise TimeoutError("Upload deadline exceeded")
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(600)
    os.umask(0o077)
    try:
        config = root_metadata(config_path)
        if os.geteuid() == 0 or os.geteuid() != pwd.getpwnam(config["upload_user"]).pw_uid:
            raise ValueError("Wrong upload identity")
        command = os.environ.get("SSH_ORIGINAL_COMMAND", "").split()
        dispatch(config, command)
    except Exception as error:
        reply({"status": "rejected", "reason": type(error).__name__})
        raise SystemExit(1)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=Path('/etc/pauk-panel-vault/receiver.json'))
    main(parser.parse_args().config)
