#!/usr/bin/env python3
"""Unprivileged streaming tar validator. No extraction to paths at all.

Input tar is supplied on stdin. Database and PostgreSQL image have distinct,
already-opened root-created output descriptors. Small metadata goes to stderr.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
import sys
import tarfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import *
import postgres_reference as references


def check(stream, expected_id, manifest_sha, database, postgres_image):
    hashes, seen = {}, set()
    original, manifest, envelope = None, None, None
    total = 0
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for position, member in enumerate(archive):
            if (position >= 16 or not member.isfile() or member.name in seen or
                    member.size < 0 or member.size > MAX_PLAIN or
                    PurePosixPath(member.name).is_absolute() or ".." in PurePosixPath(member.name).parts):
                raise ValueError("Invalid bundle member")
            seen.add(member.name)
            total += member.size
            if total > MAX_PLAIN:
                raise ValueError("Bundle exceeds plaintext limit")
            source = archive.extractfile(member)
            if position == 0:
                if member.name != "vault.json" or member.size > MAX_HEADER:
                    raise ValueError("Missing vault envelope")
                envelope = decode_json(source.read(MAX_HEADER + 1))
                if (set(envelope) != {"version", "id", "postgres_uid", "postgres_gid"} or
                        type(envelope["version"]) is not int or envelope["version"] != 1 or envelope["id"] != expected_id or
                        any(type(envelope[k]) is not int or not 1 <= envelope[k] <= 65533 for k in ["postgres_uid", "postgres_gid"])):
                    raise ValueError("Invalid vault envelope")
                continue
            if position == 1:
                if member.name != expected_id + "/manifest.json" or member.size > MAX_MANIFEST:
                    raise ValueError("Missing checkpoint manifest")
                original = source.read(MAX_MANIFEST + 1)
                if hashlib.sha256(original).hexdigest() != manifest_sha:
                    raise ValueError("Signed manifest checksum mismatch")
                manifest = decode_json(original)
                if (manifest.get("id") != expected_id or manifest.get("status") != "verified" or
                        type(manifest.get("schema_version")) is not int or manifest["schema_version"] not in (1, 2) or
                        manifest.get("postgres_restore", {}).get("source_snapshot_matched") is not True or
                        not isinstance(manifest.get("tables"), dict) or not 3 <= len(manifest["tables"]) <= 2048 or
                        not isinstance(manifest.get("images"), list) or not 1 <= len(manifest["images"]) <= 4):
                    raise ValueError("Invalid source checkpoint")
                selected = references.manifest_policy(manifest)
                references.validate(manifest["tables"], {"public.telegram_users", "public.vpn_accounts", "public.orders"}, selected)
                for image in manifest["images"]:
                    if (not isinstance(image.get("image"), str) or not image["image"].startswith("sha256:") or
                            not SHA_RE.fullmatch(image["image"][7:]) or
                            image.get("file") != "images/" + image["image"][7:] + "/image.tar" or
                            not SHA_RE.fullmatch(image.get("sha256", "")) or type(image.get("size")) is not int):
                        raise ValueError("Invalid image record")
                pg = manifest["postgres_restore"].get("postgres_image")
                if not any(image["image"] == pg for image in manifest["images"]):
                    raise ValueError("PostgreSQL image is missing")
                expected = {expected_id + "/" + name: record for name, record in manifest["files"].items()}
                if set(expected) != {expected_id + "/database.dump", expected_id + "/configuration.tgz"}:
                    raise ValueError("Unexpected checkpoint files")
                expected.update({image["file"]: image for image in manifest["images"]})
                continue
            if manifest is None or member.name not in expected:
                raise ValueError("Unexpected payload")
            record = expected[member.name]
            if (type(record.get("size")) is not int or record["size"] != member.size or
                    not SHA_RE.fullmatch(record.get("sha256", ""))):
                raise ValueError("Invalid payload metadata")
            target = None
            if member.name == expected_id + "/database.dump":
                target = database
            if member.name == "images/" + pg[7:] + "/image.tar":
                target = postgres_image
            h, length = hashlib.sha256(), 0
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                length += len(chunk)
                if length > record["size"]:
                    raise ValueError("Payload size changed")
                h.update(chunk)
                if target:
                    target.write(chunk)
            if length != record["size"] or h.hexdigest() != record["sha256"]:
                raise ValueError("Payload checksum mismatch")
            hashes[member.name] = h.hexdigest()
    if manifest is None or set(hashes) != set(expected):
        raise ValueError("Incomplete bundle")
    database.flush()
    postgres_image.flush()
    return {"id": expected_id, "manifest_b64": base64.b64encode(original).decode(),
            "postgres_uid": envelope["postgres_uid"], "postgres_gid": envelope["postgres_gid"],
            "payloads_verified": len(hashes)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--id", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--postgres-fd", type=int, required=True)
    args = parser.parse_args()
    try:
        if not ID_RE.fullmatch(args.id) or not SHA_RE.fullmatch(args.manifest_sha256):
            raise ValueError("Invalid signed metadata")
        with os.fdopen(args.postgres_fd, "wb", closefd=False) as pg:
            result = check(sys.stdin.buffer, args.id, args.manifest_sha256, sys.stdout.buffer, pg)
        sys.stderr.write(json.dumps(result, separators=(",", ":")))
    except Exception as error:
        sys.stderr.write(json.dumps({"failed": type(error).__name__}))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
