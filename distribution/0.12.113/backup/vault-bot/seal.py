#!/usr/bin/env python3
"""Authenticate, independently restore-check, then seal an opaque encrypted copy."""
from __future__ import annotations
import base64
import fcntl
import hashlib
import importlib.util
import json
import os
import pwd
import resource
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import *
import pg_check
import postgres_reference as references
import vault_transport


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (90, 90))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_PLAIN, MAX_PLAIN))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def as_user(user, args, *, stdin=None, stdout=None, stderr=None, pass_fds=(), timeout=120, limited=True):
    account = pwd.getpwnam(user)
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": account.pw_dir}
    return subprocess.run(args, input=stdin if isinstance(stdin, bytes) else None,
                          stdin=None if isinstance(stdin, bytes) else stdin,
                          stdout=stdout if stdout is not None else subprocess.DEVNULL,
                          stderr=stderr if stderr is not None else subprocess.DEVNULL,
                          user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                          cwd="/", env=environment, pass_fds=pass_fds,
                          preexec_fn=limits if limited else None, timeout=timeout)


def root_receipt(config, value):
    path = Path(config["status"])
    temp = path / (".receipt-" + secrets.token_hex(10))
    account = pwd.getpwnam(config["upload_user"])
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as target:
        os.fchown(target.fileno(), 0, account.pw_gid)
        os.fchmod(target.fileno(), 0o640)
        target.write(json.dumps(value, sort_keys=True).encode())
        target.flush()
        os.fsync(target.fileno())
    os.replace(temp, path / (value["id"] + ".json"))
    dir_sync(path)


def copy_input(directory_fd, upload_uid, header, target):
    fd, meta = open_file("payload.gpg", upload_uid, dir_fd=directory_fd, max_size=MAX_CIPHER)
    if meta.st_size != header["size"]:
        os.close(fd)
        raise ValueError("Incoming payload length changed")
    output = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    h, size = hashlib.sha256(), 0
    with os.fdopen(fd, "rb") as source, os.fdopen(output, "wb") as destination:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            size += len(chunk)
            if size > header["size"]:
                raise ValueError("Incoming payload grew")
            h.update(chunk)
            destination.write(chunk)
        destination.flush()
        os.fsync(destination.fileno())
    if size != header["size"] or h.hexdigest() != header["sha256"]:
        raise ValueError("Incoming payload differs from signed digest")


def verify_header(config, header):
    # Public signature files only. The checker never receives the decryption key.
    checker = pwd.getpwnam(config["check_user"])
    runtime = Path(config["runtime"])
    directory = runtime / ("signature-" + secrets.token_hex(10))
    directory.mkdir(mode=0o750)
    os.chown(directory, 0, checker.pw_gid)
    os.chmod(directory, 0o750)
    signature = directory / "signature"
    exclusive(signature, base64.b64decode(header["signature_b64"], validate=True))
    os.chown(signature, 0, checker.pw_gid)
    os.chmod(signature, 0o640)
    try:
        result = as_user(config["check_user"], ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", config["allowed_signers"],
                                              "-I", IDENTITY, "-n", NAMESPACE, "-s", str(signature)],
                         stdin=canonical(header), timeout=15)
        if result.returncode:
            raise ValueError("Source signature rejected")
    finally:
        signature.unlink()
        directory.rmdir()


def decrypt_and_check(config, header, staging):
    home = config["gnupg_home"]
    user = config["unseal_user"]
    # Start agent with no inherited data descriptors; gpg itself may not spawn children.
    launched = as_user(user, ["/usr/bin/gpgconf", "--homedir", home, "--launch", "gpg-agent"], limited=False, timeout=15)
    if launched.returncode:
        raise RuntimeError("Recovery agent did not start")
    try:
        with (staging / "payload.gpg").open("rb") as source, (staging / "bundle.tar").open("xb") as target, (staging / "decrypt.status").open("xb") as status:
            result = as_user(user, ["/usr/bin/gpg", "--no-options", "--homedir", home, "--batch", "--no-tty",
                                   "--no-autostart", "--pinentry-mode", "loopback", "--passphrase", "",
                                   "--status-fd", "2", "--decrypt"], stdin=source, stdout=target, stderr=status,
                             timeout=180)
        flags = small(staging / "decrypt.status", 0, 64 * 1024)
        if result.returncode or b"[GNUPG:] DECRYPTION_OKAY" not in flags:
            raise ValueError("Encrypted checkpoint did not authenticate/decrypt")
    finally:
        as_user(user, ["/usr/bin/gpgconf", "--homedir", home, "--kill", "gpg-agent"], limited=False, timeout=15)
    pg_image = staging / "postgres-image.tar"
    with (staging / "bundle.tar").open("rb") as source, (staging / "database.dump").open("xb") as target, pg_image.open("xb") as pg, (staging / "bundle-check.json").open("xb") as metadata:
        result = as_user(config["check_user"], ["/usr/bin/python3", "-I", str(Path(__file__).parent / "check_bundle.py"),
                                              "--id", header["id"], "--manifest-sha256", header["manifest_sha256"],
                                              "--postgres-fd", str(pg.fileno())],
                         stdin=source, stdout=target, stderr=metadata, pass_fds=(pg.fileno(),), timeout=180)
    if result.returncode:
        raise ValueError("Decrypted bundle failed validation")
    receipt = decode_json(small(staging / "bundle-check.json", 0, 4 * MAX_MANIFEST))
    original = base64.b64decode(receipt["manifest_b64"], validate=True)
    if hashlib.sha256(original).hexdigest() != header["manifest_sha256"]:
        raise ValueError("Validated manifest does not match source signature")
    manifest = decode_json(original)
    db = manifest["files"]["database.dump"]
    if hash_file(staging / "database.dump") != (db["sha256"], db["size"]):
        raise ValueError("Restored dump bytes changed")
    pg = next(image for image in manifest["images"] if image["image"] == manifest["postgres_restore"]["postgres_image"])
    if hash_file(pg_image) != (pg["sha256"], pg["size"]):
        raise ValueError("Archived PostgreSQL image bytes changed")
    for field in ["postgres_uid", "postgres_gid"]:
        if type(receipt[field]) is not int or not 1 <= receipt[field] <= 65533:
            raise ValueError("Invalid isolated database user")
    exclusive(staging / "manifest.json", original)
    # Only this authenticated image is loaded; no registry access and no production restore.
    subprocess.run(["docker", "image", "load", "--input", str(pg_image)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=True)
    image = manifest["postgres_restore"]["postgres_image"]
    # An old Docker daemon may need explicit retagging; fail closed instead of pulling.
    subprocess.run(["docker", "image", "inspect", image], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=10)
    verification = pg_check.verify_dump(staging / "database.dump", image,
                                       receipt["postgres_uid"], receipt["postgres_gid"], manifest["tables"],
                                       policy=references.manifest_policy(manifest))
    verification["payloads_verified"] = receipt["payloads_verified"]
    verification["encryption_authenticated"] = True
    verification["source_signature_verified"] = True
    return manifest, verification


def remove_incoming(parent_fd, name, directory_fd, original_inode):
    for child in ["header.json", "payload.gpg"]:
        try:
            os.unlink(child, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
    try:
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if current.st_ino == original_inode and stat.S_ISDIR(current.st_mode):
            os.rmdir(name, dir_fd=parent_fd)
    except (FileNotFoundError, OSError):
        pass


def quota(config):
    root = Path(config["sealed"])
    occupied, daily = 0, 0
    for path in root.iterdir():
        if not path.is_dir() or path.is_symlink():
            continue
        directory_bytes = 0
        for item in path.iterdir():
            if item.is_file() and not item.is_symlink():
                directory_bytes += item.stat().st_size
        occupied += directory_bytes
        # Root-owned directory timestamps also cover quarantined or malformed
        # metadata. A broken receipt must not wedge repair or bypass accounting.
        if datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).date() == datetime.now(timezone.utc).date():
            daily += directory_bytes
    return occupied, daily


def checked_record(path, config):
    info = path.lstat()
    if (not ID_RE.fullmatch(path.name) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0 or info.st_mode & 0o022):
        raise ValueError("Unsafe sealed directory")
    record = decode_json(small(path / "verification.json", 0))
    if (record.get("status") != "verified" or record.get("id") != path.name
            or type(record.get("tables")) is not int or record["tables"] <= 0
            or any(record.get(k) is not True for k in ("encrypted", "source_snapshot_matched", "signature_verified"))
            or datetime.fromisoformat(record["verified_at"]).tzinfo is None):
        raise ValueError("Invalid sealed record")
    header = header_check(decode_json(small(path / "header.json", 0)))
    if type(record.get("size")) is not int or any(record.get(k) != header[k] for k in ("id", "size", "sha256", "manifest_sha256")):
        raise ValueError("Sealed header differs from the verification record")
    verify_header(config, header)
    fd, _ = open_file(path / "payload.gpg", 0, max_size=MAX_CIPHER)
    os.close(fd)
    if hash_file(path / "payload.gpg") != (record["sha256"], record["size"]):
        raise ValueError("Sealed ciphertext changed")
    if hash_file(path / "manifest.json")[0] != record["manifest_sha256"]:
        raise ValueError("Sealed manifest changed")
    restored = small(path / "restore-verification.json", 0, MAX_MANIFEST)
    if "restore_sha256" in record and hashlib.sha256(restored).hexdigest() != record["restore_sha256"]:
        raise ValueError("Sealed recovery report changed")
    report = decode_json(restored)
    if (type(report.get("tables")) is not int or report["tables"] != record["tables"]
            or report.get("network") != "none" or type(report.get("host_mounts")) is not int
            or report["host_mounts"] != 0 or any(report.get(k) is not True for k in (
                "restored", "source_snapshot_matched", "encryption_authenticated", "source_signature_verified"))):
        raise ValueError("Invalid independent recovery report")
    return record


def published(config, identifier):
    try:
        raw = small(Path(config["status"]) / (identifier + ".json"), 0)
        record = decode_json(raw)
        if isinstance(record, dict) and record.get("id") == identifier:
            return record
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def audit(config):
    # Reconcile both sides under the verifier's exclusive lock. A lost
    # directory must not leave a permanent verified reply for the sender.
    root, status = Path(config["sealed"]), Path(config["status"])
    entries = {p.name for p in root.iterdir() if ID_RE.fullmatch(p.name)}
    receipts = {p.stem for p in status.iterdir() if p.suffix == ".json" and ID_RE.fullmatch(p.stem)}
    checked, damaged = 0, 0
    for identifier in sorted(entries | receipts):
        prior = published(config, identifier)
        if identifier not in entries and prior and prior.get("status") in {"expired", "failed", "unavailable"}:
            continue
        try:
            record = checked_record(root / identifier, config)
        except Exception as error:
            damaged += 1
            if not prior or prior.get("status") != "unavailable":
                root_receipt(config, {"status": "unavailable", "id": identifier,
                                     "reason": type(error).__name__, "checked_at": datetime.now(timezone.utc).isoformat()})
        else:
            if prior != record:
                root_receipt(config, record)
            checked += 1
    return {"checked": checked, "damaged": damaged}


def seal_one(config, parent_fd, name):
    uploader = pwd.getpwnam(config["upload_user"])
    directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    staging = None
    header, stage = None, "header"
    preserve_verified = False
    try:
        inode = os.fstat(directory)
        if inode.st_uid != uploader.pw_uid or inode.st_mode & 0o077:
            raise ValueError("Unsafe incoming job directory")
        header = header_check(decode_json(small("header.json", uploader.pw_uid, dir_fd=directory)))
        if name != header["id"] + ".ready":
            raise ValueError("Incoming directory and signed ID differ")
        stage = "source_signature"
        verify_header(config, header)
        final = Path(config["sealed"]) / header["id"]
        quarantine = None
        if os.path.lexists(final):
            try:
                previous = checked_record(final, config)
            except Exception:
                quarantine = final.with_name(".corrupt-" + final.name + "-" + secrets.token_hex(6))
            else:
                preserve_verified = True
                if previous["manifest_sha256"] != header["manifest_sha256"]:
                    raise ValueError("Refusing to replace a different sealed checkpoint")
                root_receipt(config, previous)
                return previous
        stage = "capacity"
        used, daily = quota(config)
        if (used + header["size"] > config["max_sealed_bytes"] or daily + header["size"] > config["max_daily_bytes"] or
                shutil.disk_usage(config["sealed"]).free < config["min_free_bytes"] + 3 * header["size"]):
            raise ValueError("Vault capacity limit reached")
        staging = Path(config["work"]) / ("job-" + header["id"] + "-" + secrets.token_hex(6))
        staging.mkdir(mode=0o700)
        stage = "ciphertext_snapshot"
        copy_input(directory, uploader.pw_uid, header, staging / "payload.gpg")
        exclusive(staging / "header.json", json.dumps(header, sort_keys=True).encode())
        stage = "independent_recovery"
        manifest, verification = decrypt_and_check(config, header, staging)
        result = {"status": "verified", "id": header["id"], "sha256": header["sha256"], "size": header["size"],
                  "manifest_sha256": header["manifest_sha256"], "verified_at": datetime.now(timezone.utc).isoformat(),
                  "tables": len(manifest["tables"]), "source_snapshot_matched": True,
                  "encrypted": True, "signature_verified": True}
        restored = json.dumps(verification, sort_keys=True).encode()
        result["restore_sha256"] = hashlib.sha256(restored).hexdigest()
        exclusive(staging / "verification.json", json.dumps(result, sort_keys=True).encode())
        exclusive(staging / "restore-verification.json", restored)
        for path in list(staging.iterdir()):
            if path.name not in {"payload.gpg", "header.json", "manifest.json", "verification.json", "restore-verification.json"}:
                path.unlink()
        dir_sync(staging)
        # Keep the original in place until the replacement has been
        # restored, checked and synced. Preserve it for manual recovery.
        if quarantine is not None:
            final.rename(quarantine)
        try:
            staging.rename(final)
        except BaseException:
            if quarantine is not None and not os.path.lexists(final):
                quarantine.rename(final)
                dir_sync(final.parent)
            raise
        dir_sync(Path(config["sealed"]))
        staging = None
        root_receipt(config, result)
        return result
    except Exception as error:
        if header is not None and stage not in {"header", "source_signature"} and not preserve_verified:
            failed = {"status": "failed", "id": header["id"], "sha256": header["sha256"],
                      "manifest_sha256": header["manifest_sha256"], "stage": stage,
                      "reason": type(error).__name__, "checked_at": datetime.now(timezone.utc).isoformat()}
            root_receipt(config, failed)
        raise
    finally:
        if staging is not None and staging.exists():
            # Root-created, root-private directory. No unprivileged pathname operations.
            assert staging.parent == Path(config["work"]) and staging.name.startswith("job-")
            shutil.rmtree(staging)
        remove_incoming(parent_fd, name, directory, os.fstat(directory).st_ino)
        os.close(directory)


def prune(config):
    root = Path(config["sealed"])
    verified = []
    for path in root.iterdir():
        if ID_RE.fullmatch(path.name) and path.is_dir() and not path.is_symlink():
            try:
                record = decode_json(small(path / "verification.json", 0))
                if (record.get("id") != path.name or record.get("status") != "verified"
                        or published(config, path.name) != record):
                    continue
                when = datetime.fromisoformat(record["verified_at"]).timestamp()
            except Exception:
                # audit() already marks damaged copies unavailable. Preserve
                # unknown data; a fresh authenticated copy can quarantine it.
                continue
            verified.append((when, path, record))
    ordered = sorted(verified, reverse=True)
    for when, path, record in ordered[7:]:
        if when > time.time() - 7 * 86400:
            continue
        assert path.parent == root and path.resolve().parent == root.resolve()
        # Stop acknowledging this copy before removing it. An interrupted
        # prune can rediscover a complete archive on the next audit.
        root_receipt(config, {"status": "expired", "id": path.name, "manifest_sha256": record["manifest_sha256"]})
        shutil.rmtree(path)
        dir_sync(root)


def run(config):
    if os.geteuid() != 0:
        raise ValueError("Sealing requires root")
    vault_transport.isolated_identities(config)
    runtime = Path(config["runtime"])
    if not runtime.exists():
        runtime.mkdir(mode=0o711)
        os.chmod(runtime, 0o711)
    if runtime.is_symlink() or runtime.stat().st_uid != 0:
        raise ValueError("Unsafe verifier runtime")
    lock = os.open(runtime / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "busy"}
        parent = os.open(config["incoming"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        results, failures = [], 0
        try:
            integrity = audit(config)
            for name in sorted(os.listdir(parent)):
                if not name.endswith(".ready") or not ID_RE.fullmatch(name[:-6]):
                    continue
                try:
                    result = seal_one(config, parent, name)
                    results.append({"id": result["id"], "status": result["status"]})
                except Exception as error:
                    failures += 1
                    results.append({"id": name[:-6], "status": "failed", "reason": type(error).__name__})
        finally:
            os.close(parent)
        prune(config)
        return {"status": "failed" if failures else "ok", "jobs": results, "failures": failures, "integrity": integrity}
    finally:
        os.close(lock)


def main():
    def interrupted(_signal, _frame):
        raise InterruptedError("Vault verification interrupted")
    signal.signal(signal.SIGTERM, interrupted)
    os.umask(0o077)
    config = vault_transport.configuration("/etc/pauk-bot-vault/seal.json", decode_json)
    result = run(config)
    print(json.dumps(result))
    if result.get("failures"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
