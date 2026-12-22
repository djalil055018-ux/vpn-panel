"""Read-only backup evidence, with a deliberately small public schema.

The web process never receives archive, Docker, SSH or decryption access.
This module has no backup creation or restore operation.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import secrets
import selectors
import stat
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.2.1"
CONFIG_PURPOSE = 'pauk-portable-backup-health-v1'
OUTPUT = Path('/var/lib/pauk-backup-health')
LAYOUT = None
LOCAL_ROOTS = {'panel': '/var/backups/vpn-platform/managed/control-plane', 'bot': '/var/lib/pauk-bot-backups'}
VAULT_ROOT = Path('/var/backups')
PEER_CODE = Path('/usr/local/share/pauk-panel-vault')
PEER_CONFIG = Path('/etc/pauk-panel-vault/sender.json')
LIMIT = 16384
ID = re.compile(r"\d{8}T\d{6}Z-[a-f0-9]{8}(?:[a-f0-9]{4})?\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")
FRESH_SECONDS = 36 * 3600
PEER_SECONDS = 300
AUDIT_SECONDS = 2 * 3600


def now():
    return datetime.now(timezone.utc).isoformat()


def timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.timestamp() if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def age(value, at):
    t, n = timestamp(value), timestamp(at)
    return n - t if n is not None and t is not None and t <= n + 30 else None


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("Duplicate key")
        out[key] = value
    return out


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite number")))


def protected_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("Expected absolute directory")
    for item in [*reversed(path.parents), path]:
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Unprotected directory")
    return path


def read(path, limit=LIMIT):
    path = Path(path)
    protected_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > limit:
            raise ValueError("Unprotected metadata")
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Oversize metadata")
    return raw


def json_file(path, limit=LIMIT):
    return decode(read(path, limit))


def empty_record(state="missing"):
    return {"state": state, "id": None, "created_at": None, "verified_at": None,
            "size_bytes": 0, "tables": 0, "manifest_sha256": None}


def integer(value, maximum=2**50):
    return type(value) is int and 0 <= value <= maximum


def records(root, suffix):
    root = protected_directory(root)
    entries = list(root.iterdir())
    if len(entries) > 512:
        raise ValueError("Metadata collection exceeds limit")
    names = sorted([p for p in entries if re.fullmatch(r"\d{8}T\d{6}Z-[a-f0-9]{" + suffix + r"}", p.name)], reverse=True)
    for path in names:
        protected_directory(path)
    return names


def local_backup(role):
    root = LOCAL_ROOTS[role]
    try:
        paths = records(root, "8" if role == "panel" else "12")
        if not paths:
            return empty_record()
        for path in paths:
            try:
                raw = read(path / "manifest.json", 2 << 20)
            except FileNotFoundError:
                # Native create publishes its directory before the archive. Keep
                # the previous saved evidence while systemd reports this run.
                continue
            m = decode(raw)
            if m.get("status") == "created":
                continue
            break
        else:
            return empty_record()
        result = empty_record("invalid")
        if m.get("id") != path.name or m.get("status") != "verified" or timestamp(m.get("created_at")) is None:
            return result
        verified = m.get("verified_at") if role == "panel" else m.get("created_at")
        if timestamp(verified) is None:
            return result
        size = 0
        for name in ("database.dump", "configuration.tgz"):
            item = m.get("files", {}).get(name, {})
            n = item.get("size_bytes" if role == "panel" else "size")
            try:
                meta = (path / name).lstat()
            except FileNotFoundError:
                # A published manifest without both archives is not an empty store.
                return result
            if not integer(n) or n == 0 or not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_nlink != 1 or meta.st_size != n:
                return result
            size += n
        if role == 'panel' and any(field in m for field in ('tables', 'table_reference_policy', 'postgres_restore')):
            # Old counts-only manifests have none of the reference fields.
            # Do not silently downgrade partial independent verification to counts.
            proof = m.get('postgres_restore', {})
            if (type(m.get('table_reference_policy')) is not int or m['table_reference_policy'] != 2
                    or not isinstance(m.get('tables'), dict) or not isinstance(proof, dict)
                    or not integer(proof.get('tables'), 4096) or not integer(proof.get('host_mounts'))
                    or proof.get('restored') is not True or proof.get('source_snapshot_matched') is not True
                    or proof.get('network') != 'none' or proof.get('host_mounts') != 0
                    or proof.get('tables') != len(m['tables'])):
                return result
            tables = proof['tables']
        else:
            tables = len(m.get("restored_counts", {})) if role == "panel" else m.get("postgres_restore", {}).get("tables")
        if role == "bot" and (m.get("postgres_restore", {}).get("restored") is not True or m.get("postgres_restore", {}).get("source_snapshot_matched") is not True):
            return result
        if not integer(tables, 4096) or tables == 0:
            return result
        return {"state": "verified", "id": path.name, "created_at": m["created_at"], "verified_at": verified,
                "size_bytes": size, "tables": tables, "manifest_sha256": hashlib.sha256(raw).hexdigest()}
    except FileNotFoundError:
        return empty_record()
    except Exception:
        return empty_record("invalid")


def received_backup(role):
    # role is the producer; the opposite server owns the corresponding vault.
    root = VAULT_ROOT / ('pauk-' + role + '-vault')
    try:
        paths = records(root / "sealed", "8" if role == "panel" else "12")
        if not paths:
            return {**empty_record(), "copies": 0}
        valid, latest = 0, None
        for path in paths:
            record = empty_record("invalid")
            try:
                receipt = json_file(root / "status" / (path.name + ".json"))
                saved = json_file(path / "verification.json")
                raw = read(path / "manifest.json", 2 << 20)
                manifest = decode(raw)
                if receipt != saved or receipt.get("status") != "verified" or receipt.get("id") != path.name:
                    raise ValueError("Missing current root receipt")
                if any(receipt.get(flag) is not True for flag in ("encrypted", "signature_verified", "source_snapshot_matched")):
                    raise ValueError("Unverified copy")
                if hashlib.sha256(raw).hexdigest() != receipt.get("manifest_sha256") or manifest.get("id") != path.name:
                    raise ValueError("Manifest changed")
                payload = (path / "payload.gpg").lstat()
                if not stat.S_ISREG(payload.st_mode) or payload.st_uid != 0 or payload.st_nlink != 1 or payload.st_size != receipt.get("size"):
                    raise ValueError("Payload changed")
                if (not integer(receipt.get("tables"), 4096) or not receipt["tables"]
                        or not integer(receipt.get("size")) or not receipt["size"]):
                    raise ValueError("Invalid verification counts")
                if timestamp(receipt.get("verified_at")) is None or timestamp(manifest.get("created_at")) is None:
                    raise ValueError("Invalid verification dates")
                record = {"state": "verified", "id": path.name, "created_at": manifest["created_at"],
                          "verified_at": receipt["verified_at"], "size_bytes": receipt["size"],
                          "tables": receipt["tables"], "manifest_sha256": receipt["manifest_sha256"]}
                valid += 1
            except Exception:
                pass
            if latest is None:
                latest = record
        return {**latest, "copies": valid}
    except FileNotFoundError:
        return {**empty_record(), "copies": 0}
    except Exception:
        return {**empty_record("invalid"), "copies": 0}


def system_time(value):
    try:
        return datetime.strptime(value, "%a %Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc).isoformat()
    except (ValueError, TypeError):
        return None


def unit(service, timer=None):
    names = [service] + ([timer] if timer else [])
    props = "Id,LoadState,ActiveState,SubState,Result,MainPID,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp,NextElapseUSecRealtime,UnitFileState"
    raw = subprocess.check_output(["systemctl", "show", *names, "-p", props], timeout=8,
                                  env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}, text=True)
    groups = [dict(line.split("=", 1) for line in group.splitlines() if "=" in line) for group in raw.split("\n\n") if group.strip()]
    values = {g["Id"]: g for g in groups}
    s = values.get(service, {})
    running = s.get("MainPID", "0") != "0" and s.get("ActiveState") in {"activating", "active", "deactivating"}
    state = "missing" if s.get("LoadState") != "loaded" else "running" if running else "failed" if s.get("Result") != "success" or s.get("ExecMainStatus", "0") != "0" else "idle"
    t = values.get(timer, {})
    return {"state": state, "started_at": system_time(s.get("ExecMainStartTimestamp")),
            "finished_at": system_time(s.get("ExecMainExitTimestamp")),
            "scheduled": t.get("ActiveState") == "active" and t.get("UnitFileState") == "enabled" if timer else True,
            "next_at": system_time(t.get("NextElapseUSecRealtime"))}


def collect(role):
    panel = role == "panel"
    backup = 'vpn-platform-managed-backup' if panel else ('pauk-commerce-backup' if LAYOUT == 'commerce' else 'pauk-bot-backup')
    return {"schema": 1, "role": role, "generated_at": now(), "local": local_backup(role),
            "vault": received_backup("bot" if panel else "panel"),
            "blocked": os.path.lexists('/var/lib/vpn-platform/web-write-boundary/pending.json') if panel else os.path.lexists('/var/lib/pauk-commerce-maintenance/pending.json'),
            "jobs": {
                "backup": unit(backup + '.service', backup + '.timer'),
                "sync": unit("pauk-panel-vault-sync.service" if panel else "pauk-bot-vault-sync.service", "pauk-panel-vault-sync.timer" if panel else "pauk-bot-vault-sync.timer"),
                "audit": unit("pauk-bot-vault-seal.service" if panel else "pauk-panel-vault-seal.service", "pauk-bot-vault-seal.timer" if panel else "pauk-panel-vault-seal.timer")}}


def validate_raw(value, role):
    if not isinstance(value, dict) or set(value) != {"schema", "role", "generated_at", "local", "vault", "blocked", "jobs"} or type(value["schema"]) is not int or value["schema"] != 1 or value["role"] != role:
        raise ValueError("Unexpected health schema")
    if timestamp(value["generated_at"]) is None or type(value["blocked"]) is not bool:
        raise ValueError("Invalid health observation")
    for key in ("local", "vault"):
        r = value[key]
        if not isinstance(r, dict) or set(r) != set(empty_record()) | ({"copies"} if key == "vault" else set()):
            raise ValueError("Unexpected record")
        if r["state"] not in {"verified", "missing", "invalid"} or not integer(r["size_bytes"]) or not integer(r["tables"], 4096):
            raise ValueError("Invalid record")
        for field in ("created_at", "verified_at"):
            if r[field] is not None and timestamp(r[field]) is None:
                raise ValueError("Invalid time")
        if r["id"] is not None and (not isinstance(r["id"], str) or not ID.fullmatch(r["id"])):
            raise ValueError("Invalid ID")
        if r["manifest_sha256"] is not None and (not isinstance(r["manifest_sha256"], str) or not SHA.fullmatch(r["manifest_sha256"])):
            raise ValueError("Invalid checksum")
        if r["state"] == "verified" and (any(r[f] is None for f in ("id", "created_at", "verified_at", "manifest_sha256")) or r["tables"] == 0):
            raise ValueError("Incomplete verified evidence")
        if key == "vault" and not integer(r["copies"], 512):
            raise ValueError("Invalid copy count")
    if not isinstance(value["jobs"], dict) or set(value["jobs"]) != {"backup", "sync", "audit"}:
        raise ValueError("Invalid jobs")
    for j in value["jobs"].values():
        if not isinstance(j, dict) or set(j) != {"state", "started_at", "finished_at", "scheduled", "next_at"} or j["state"] not in {"idle", "running", "failed", "missing"} or type(j["scheduled"]) is not bool:
            raise ValueError("Invalid job")
        for field in ("started_at", "finished_at", "next_at"):
            if j[field] is not None and timestamp(j[field]) is None:
                raise ValueError("Invalid job time")
    return value


def coherent_record(record, observed, at):
    if not record["size_bytes"] or not record["tables"]:
        return False
    if age(record["created_at"], at) is None or age(record["verified_at"], at) is None:
        return False
    if age(record["created_at"], observed) is None or age(record["verified_at"], observed) is None:
        return False
    return age(record["created_at"], record["verified_at"]) is not None


def card(source, destination, at):
    local = source["local"]
    vault = destination["vault"] if destination else {**empty_record(), "copies": 0}
    jobs = source["jobs"]
    observed = destination and age(destination["generated_at"], at)
    valid_peer = observed is not None and -30 <= observed <= PEER_SECONDS
    audit = destination["jobs"]["audit"] if destination else None
    state = "verified"
    if source["blocked"]:
        state = "blocked"
    elif jobs["backup"]["state"] == "failed":
        state = "backup_failed"
    elif local["state"] == "invalid":
        state = "invalid"
    elif local["state"] != "verified":
        state = "running" if jobs["backup"]["state"] == "running" else "missing"
    elif not coherent_record(local, source["generated_at"], at):
        state = "invalid"
    elif age(local["created_at"], at) > FRESH_SECONDS:
        state = "stale"
    elif jobs["sync"]["state"] == "failed":
        state = "copy_failed"
    elif not valid_peer:
        state = "peer_unavailable"
    elif audit["state"] == "failed" or vault["state"] == "invalid":
        state = "copy_failed"
    elif vault["state"] != "verified" or vault["id"] != local["id"] or vault["manifest_sha256"] != local["manifest_sha256"]:
        state = "copy_pending"
    elif (not vault["copies"] or not coherent_record(vault, destination["generated_at"], at)
          or timestamp(vault["created_at"]) != timestamp(local["created_at"])
          or age(local["verified_at"], vault["verified_at"]) is None):
        state = "invalid"
    elif audit["state"] == "running":
        state = "running"
    elif (age(audit["finished_at"], at) is None or age(audit["finished_at"], at) > AUDIT_SECONDS
          or age(audit["finished_at"], destination["generated_at"]) is None
          or (audit["started_at"] is not None and age(audit["started_at"], audit["finished_at"]) is None)):
        state = "audit_stale"
    elif any(not j["scheduled"] or j["state"] == "missing" for j in [jobs["backup"], jobs["sync"], audit]):
        state = "automation_off"
    # The source audit checks the other producer. It cannot change this card.
    elif jobs["backup"]["state"] == "running" or jobs["sync"]["state"] == "running":
        state = "running"
    return {"role": source["role"], "state": state,
            "local_at": local["created_at"], "local_verified_at": local["verified_at"],
            "copied_at": vault["verified_at"] if valid_peer else None,
            "audited_at": audit["finished_at"] if valid_peer else None,
            "next_backup_at": jobs["backup"]["next_at"], "next_copy_at": jobs["sync"]["next_at"],
            "copies": vault["copies"] if valid_peer else 0, "size_bytes": vault["size_bytes"] if valid_peer else 0,
            "tables": vault["tables"] if valid_peer else 0}


def bounded_command(args, timeout=25):
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL,
                               env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    data, deadline = bytearray(), time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise TimeoutError("Health response deadline exceeded")
                chunk = os.read(process.stdout.fileno(), min(4096, LIMIT + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > LIMIT:
                    raise ValueError("Health response exceeds limit")
        if process.wait(timeout=max(.01, deadline - time.monotonic())):
            raise ValueError("Health operation failed")
        return bytes(data)
    finally:
        if process.poll() is None:
            process.kill();process.wait(timeout=5)
        process.stdout.close()


def remote_health():
    import sys
    # This optional connection is enabled only after the public vault installer
    # publishes a protected peer. Never search cwd/PYTHONPATH for a sender.
    protected_directory(PEER_CODE)
    for name in ('send.py', 'common.py'):
        read(PEER_CODE / name, 1 << 20)
    sys.path.insert(0, str(PEER_CODE))
    from send import ssh_args
    config = json_file(PEER_CONFIG)
    return validate_raw(decode(bounded_command(ssh_args(config, ["health-v1"]))), "bot")


def atomic(path, value, gid):
    path = Path(path)
    protected_directory(path.parent)
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    if len(data) > LIMIT:
        raise ValueError("Oversize health export")
    temp = path.with_name(".health-" + secrets.token_hex(12))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchown(out.fileno(), 0, gid)
            os.fchmod(out.fileno(), 0o640)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
        d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        temp.unlink(missing_ok=True)


def upgraded_program(path, config, actual_sha):
    """Allow a pinned predecessor only with a private receipt for both installed programs."""
    def private(file, mode=0o600):
        data = read(file, 2 << 20)
        info = file.lstat()
        if info.st_gid != 0 or stat.S_IMODE(info.st_mode) != mode:
            raise ValueError("Invalid monitoring file permissions")
        return data

    if config["program_sha256"] != "f714aded58dcf7cca45d85957fa014641d52efd5236ce2edf160874c0995f8cf":
        return False
    source = private(path.parent / "backup-health-install.json")
    state = decode(source)
    raw = private(path)
    if (decode(raw) != config or state.get("purpose") != "pauk-backup-health-install-v1"
            or state.get("phase") != "ready" or state["blueprint"]["layout"] != config["layout"]
            or not re.fullmatch(r"[a-f0-9]{48}", state["nonce"])):
        return False
    update = decode(private(path.parent / "backup-health-update.json"))
    digest = lambda data: hashlib.sha256(data).hexdigest()
    code = Path(__file__).parent
    expected = dict(schema=1, purpose="pauk-backup-health-update-v1", layout=config["layout"],
                    nonce=state["nonce"], original_ready_at=state["ready_at"], source_sha256=digest(source), config_sha256=digest(raw),
                    program_sha256=actual_sha, recovery_sha256=digest(private(code / "recover.py", 0o700)))
    if (not isinstance(update, dict) or set(update) != set(expected) | {"phase", "ready_at", "published_at"}
            or type(update["schema"]) is not int or any(update[key] != value for key, value in expected.items())
            or update["phase"] not in {"prepared", "published", "ready"}):
        return False
    previous = timestamp(state['ready_at'])
    if previous is None:
        return False
    times = [previous]
    for field, needed in (("published_at", update["phase"] != "prepared"), ("ready_at", update["phase"] == "ready")):
        if not needed and update[field] is None:
            continue
        stamp = timestamp(update[field])
        if not needed or stamp is None or stamp <= previous or stamp < times[-1] or stamp > time.time() + 30:
            return False
        times.append(stamp)
    return digest(private(Path(__file__), 0o700)) == actual_sha


def configure(path):
    global LAYOUT, OUTPUT
    config = json_file(path)
    actual = hashlib.sha256(read(Path(__file__), 1 << 20)).hexdigest()
    if (not isinstance(config, dict) or set(config) != {'schema', 'purpose', 'layout', 'program_sha256'}
            or type(config['schema']) is not int or config['schema'] != 1 or config['purpose'] != CONFIG_PURPOSE
            or config['layout'] not in {'native', 'commerce'}
            or (config['program_sha256'] != actual and not upgraded_program(path, config, actual))):
        raise ValueError('Unknown installed backup health configuration')
    LAYOUT = config['layout']
    OUTPUT = Path('/var/lib/pauk-backup-health' if LAYOUT=='native' else '/var/lib/pauk-commerce-backup-health')
    return 'panel' if LAYOUT == 'native' else 'bot'


def main():
    import grp
    if os.geteuid() != 0:
        raise ValueError("Health exporter requires root")
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path, required=True)
    role = configure(parser.parse_args().config)
    own = validate_raw(collect(role), role)
    # A prepared receiver grants this bounded raw report to its restricted SSH
    # identity. Until then it stays Root-only; no accounts are created here.
    try:
        peer_gid = grp.getgrnam('pauk-bot-upload' if role == 'panel' else 'pauk-panel-upload').gr_gid
    except KeyError:
        peer_gid = 0
    atomic(OUTPUT / 'raw.json', own, peer_gid)
    if role == "bot":
        pass
    else:
        try:
            peer = remote_health()
        except Exception:
            peer = None
        panel = card(own, peer, own["generated_at"])
        bot = card(peer, own, own["generated_at"]) if peer and age(peer["generated_at"], own["generated_at"]) is not None and age(peer["generated_at"], own["generated_at"]) <= PEER_SECONDS else {"role": "bot", "state": "peer_unavailable", **{f: None for f in ("local_at", "local_verified_at", "copied_at", "audited_at", "next_backup_at", "next_copy_at")}, "copies": 0, "size_bytes": 0, "tables": 0}
        atomic(OUTPUT / 'summary.json', {"schema": 1, "generated_at": own["generated_at"], "cards": [panel, bot]}, grp.getgrnam("vpnplatform-web").gr_gid)
    print(json.dumps({"status": "ok", "role": role, "version": VERSION}))


if __name__ == "__main__":
    main()
