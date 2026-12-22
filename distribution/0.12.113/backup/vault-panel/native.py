"""Schema-2 native panel adapter; native files, manifests and fences stay intact."""
from __future__ import annotations
import base64
import hashlib
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path

from common import *
import pg_check
import postgres_reference as references
import native_companions

COUNTS = {"tenants": "public.tenants", "nodes": "public.nodes", "clients": "public.vpn_clients",
          "services": "public.vpn_services", "plans": "public.vpn_access_plans",
          "certificates": "public.node_certificates", "desired_states": "public.desired_states"}


def manifest(raw, identifier):
    value = decode_json(raw)
    if (not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != 2 or
            value.get("role") != "control-plane" or value.get("id") != identifier or
            not ID_RE.fullmatch(identifier) or value.get("status") != "verified" or
            set(value.get("files", {})) != {"database.dump", "configuration.tgz"} or
            set(value.get("restored_counts", {})) != set(COUNTS)):
        raise ValueError("Invalid verified native checkpoint")
    for record in value["files"].values():
        if (type(record.get("size_bytes")) is not int or not 0 < record["size_bytes"] <= MAX_PLAIN or
                not SHA_RE.fullmatch(record.get("sha256", ""))):
            raise ValueError("Invalid native file record")
    if any(type(number) is not int or number < 0 for number in value["restored_counts"].values()):
        raise ValueError("Invalid native restored counts")
    if ('tables' in value)!=('table_reference_policy' in value):
        raise ValueError('Incomplete native source snapshot reference')
    if 'tables' in value:
        if references.manifest_policy(value)!=references.CURRENT:
            raise ValueError('Unsupported native source snapshot policy')
        references.validate(value['tables'],set(COUNTS.values()),references.CURRENT)
        if any(value['tables'][table]['count']!=value['restored_counts'][alias] for alias,table in COUNTS.items()):
            raise ValueError('Native source snapshot counts disagree')
    activity = value.get("components", {}).get("subscription_activity")
    if activity is not None:
        if (activity.get("restore_user") != "vpnplatform-activity" or activity.get("restore_group") != "vpnplatform-activity"
                or activity.get("validation_user") != "vpnplatform-backup-check"):
            raise ValueError("Unexpected observer restore identity")
    return value


def reference_check(raw, native, identifier, native_sha):
    value = decode_json(raw)
    if (type(value.get("schema_version")) is not int or value["schema_version"] not in (1, 2) or
            value.get("role") != "control-plane" or value.get("id") != identifier or
            value.get("native_manifest_sha256") != native_sha or value.get("restored_counts") != native["restored_counts"] or
            not isinstance(value.get("tables"), dict) or not set(COUNTS.values()).issubset(value["tables"]) or
            len(value["tables"]) > 2048 or not isinstance(value.get("images"), list) or len(value["images"]) != 1):
        raise ValueError("Invalid independent restore reference")
    references.validate(value['tables'], set(COUNTS.values()), references.manifest_policy(value))
    if 'tables' in native and (references.manifest_policy(value)!=native['table_reference_policy'] or value['tables']!=native['tables']):
        raise ValueError('Independent reference differs from the native source snapshot')
    for key, name in COUNTS.items():
        if value["tables"][name]["count"] != native["restored_counts"][key]:
            raise ValueError("Native and independent counts disagree")
    image = value["images"][0]
    if (image.get("image") != value.get("postgres_image") or not image["image"].startswith("sha256:") or
            not SHA_RE.fullmatch(image["image"][7:]) or image.get("file") != "images/" + image["image"][7:] + "/image.tar" or
            not SHA_RE.fullmatch(image.get("sha256", "")) or type(image.get("size")) is not int or not 0 < image["size"] <= MAX_PLAIN):
        raise ValueError("Invalid PostgreSQL recovery image")
    for field in ["postgres_uid", "postgres_gid"]:
        if type(value.get(field)) is not int or not 1 <= value[field] <= 65533:
            raise ValueError("Invalid isolated PostgreSQL identity")
    return value


def verify_activity(config, archive, native):
    # Exact validated native verifier; no snapshot of a live receiver database.
    native_companions.STAGING_PARENT = Path(config["snapshot_runtime"])
    # A receiver need not run a subscription observer. Its dedicated checker
    # stays separate from the untrusted upload UID and the decryption identity.
    native_companions.VALIDATOR_USER = config.get("activity_validator", "vpnplatform-backup-check")
    native_companions.SNAPSHOT_USER = config.get("activity_source_user", "vpnplatform-activity")
    return native_companions.verify(archive, native.get("components", {}).get("subscription_activity"),
                                    native.get("required_companion_members", ()))


def archive_packet(config, identifier, raw, native, staging):
    root = Path(config["backup_root"])
    for name, expected in native["files"].items():
        if hash_file(root / identifier / name) != (expected["sha256"], expected["size_bytes"]):
            raise ValueError("Native checkpoint changed before replication")
    activity = verify_activity(config, root / identifier / "configuration.tgz", native)
    db = json.loads(pg_check.run(["docker", "inspect", config["database"]]))[0]
    image = db["Image"]
    uid = int(pg_check.run(["docker", "exec", config["database"], "id", "-u", "postgres"]))
    gid = int(pg_check.run(["docker", "exec", config["database"], "id", "-g", "postgres"]))
    if not 1 <= uid <= 65533 or not 1 <= gid <= 65533:
        raise ValueError("Invalid source PostgreSQL UID")
    # Reference derives from restoring THIS dump, never from a later live DB query.
    inspected = pg_check.inspect_dump(root / identifier / "database.dump", image, uid, gid)
    tables = inspected.pop("table_reference")
    cache = Path(config["state"]) / "images"
    pg_check.private_dir(cache)
    saved = pg_check.image_cache(cache, image)
    reference = {"schema_version": 2, "table_reference_policy": references.CURRENT, "role": "control-plane", "id": identifier,
                 "native_manifest_sha256": hashlib.sha256(raw).hexdigest(), "tables": tables,
                 "restored_counts": native["restored_counts"], "images": [saved], "postgres_image": image,
                 "postgres_uid": uid, "postgres_gid": gid, "activity_counts": activity}
    reference_raw = json.dumps(reference, sort_keys=True, separators=(",", ":")).encode()
    reference_check(reference_raw, native, identifier, hashlib.sha256(raw).hexdigest())
    reference_sha = hashlib.sha256(reference_raw).hexdigest()
    path = staging / "bundle.tar"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as output, tarfile.open(fileobj=output, mode="w") as archive:
        def add_bytes(name, data):
            info = tarfile.TarInfo(name)
            info.mode, info.size = 0o600, len(data)
            archive.addfile(info, io.BytesIO(data))
        add_bytes("vault.json", json.dumps({"version": 1, "role": "control-plane", "id": identifier}).encode())
        add_bytes(identifier + "/manifest.json", raw)
        add_bytes(identifier + "/reference.json", reference_raw)
        paths = [(identifier + "/" + name, root / identifier / name, record["size_bytes"], record["sha256"])
                 for name, record in native["files"].items()]
        paths.append((saved["file"], Path(config["state"]) / saved["file"], saved["size"], saved["sha256"]))
        total = 0
        for name, file, size, expected_sha in paths:
            if hash_file(file) != (expected_sha, size):
                raise ValueError("Checkpoint payload checksum changed")
            total += size
            if total > MAX_PLAIN - 4 * 1024 * 1024:
                raise ValueError("Native recovery bundle exceeds limit")
            fd, meta = open_file(file, 0, max_size=MAX_PLAIN)
            with os.fdopen(fd, "rb") as source:
                info = tarfile.TarInfo(name)
                info.mode, info.size = 0o600, meta.st_size
                archive.addfile(info, source)
    return path, reference_sha


def verify_plain(config, header, staging, as_user):
    files = {"dump": staging / "database.dump", "pg": staging / "postgres-image.tar", "config": staging / "configuration.tgz"}
    with (staging / "bundle.tar").open("rb") as source, files["dump"].open("xb") as dump, files["pg"].open("xb") as pg, files["config"].open("xb") as cfg, (staging / "bundle-check.json").open("xb") as metadata:
        args = ["/usr/bin/python3", "-I", str(Path(__file__).parent / "check_bundle.py"), "--id", header["id"],
                "--manifest-sha256", header["manifest_sha256"], "--reference-sha256", header["reference_sha256"],
                "--postgres-fd", str(pg.fileno()), "--config-fd", str(cfg.fileno())]
        result = as_user(config["check_user"], args, stdin=source, stdout=dump, stderr=metadata,
                         pass_fds=(pg.fileno(), cfg.fileno()), timeout=300)
    if result.returncode:
        raise ValueError("Native bundle failed streaming validation")
    receipt = decode_json(small(staging / "bundle-check.json", 0, 4 * MAX_MANIFEST))
    raw = base64.b64decode(receipt["manifest_b64"], validate=True)
    raw_reference = base64.b64decode(receipt["reference_b64"], validate=True)
    if hashlib.sha256(raw).hexdigest() != header["manifest_sha256"] or hashlib.sha256(raw_reference).hexdigest() != header["reference_sha256"]:
        raise ValueError("Unprivileged result differs from signed native/reference manifest")
    value = manifest(raw, header["id"])
    reference = reference_check(raw_reference, value, header["id"], header["manifest_sha256"])
    for key, name in [("dump", "database.dump"), ("config", "configuration.tgz")]:
        record = value["files"][name]
        if hash_file(files[key]) != (record["sha256"], record["size_bytes"]):
            raise ValueError("Validated native output bytes changed")
    image = reference["images"][0]
    if hash_file(files["pg"]) != (image["sha256"], image["size"]):
        raise ValueError("Validated recovery image changed")
    activity = verify_activity(config, files["config"], value)
    if activity != reference["activity_counts"]:
        raise ValueError("Independent SQLite counts differ")
    exclusive(staging / "manifest.json", raw)
    exclusive(staging / "reference.json", raw_reference)
    subprocess.run(["docker", "image", "load", "--input", str(files["pg"])], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=120)
    subprocess.run(["docker", "image", "inspect", image["image"]], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=10)
    report = pg_check.inspect_dump(files["dump"], image["image"], reference["postgres_uid"], reference["postgres_gid"], reference["tables"],
                                   policy=references.manifest_policy(reference))
    report.pop("table_reference")
    report.update({"encryption_authenticated": True, "source_signature_verified": True,
                   "native_schema_version": 2, "native_counts": value["restored_counts"],
                   "activity_counts": activity, "archive_files_verified": receipt["payloads_verified"]})
    return value, report
