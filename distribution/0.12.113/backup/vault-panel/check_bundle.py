#!/usr/bin/env python3
"""Validate native panel bundle without extracting any member pathname."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import *
import native


def check(stream, identifier, manifest_sha, reference_sha, database, pg, config):
    seen, hashes = set(), {}
    original, reference_raw, value, reference = None, None, None, None
    total = 0
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for position, member in enumerate(archive):
            if (position >= 12 or not member.isfile() or member.name in seen or
                    member.size < 0 or member.size > MAX_PLAIN or PurePosixPath(member.name).is_absolute()
                    or ".." in PurePosixPath(member.name).parts):
                raise ValueError("Unsafe native bundle member")
            seen.add(member.name)
            total += member.size
            if total > MAX_PLAIN:
                raise ValueError("Native bundle exceeds plaintext limit")
            source = archive.extractfile(member)
            if position == 0:
                if member.name != "vault.json" or member.size > MAX_HEADER:
                    raise ValueError("Missing native envelope")
                envelope = decode_json(source.read(MAX_HEADER + 1))
                if (set(envelope) != {"version", "role", "id"} or type(envelope["version"]) is not int or
                        envelope["version"] != 1 or envelope["role"] != "control-plane" or envelope["id"] != identifier):
                    raise ValueError("Invalid native envelope")
                continue
            if position == 1:
                if member.name != identifier + "/manifest.json" or member.size > MAX_MANIFEST:
                    raise ValueError("Native manifest must be second")
                original = source.read(MAX_MANIFEST + 1)
                if hashlib.sha256(original).hexdigest() != manifest_sha:
                    raise ValueError("Signed native manifest mismatch")
                value = native.manifest(original, identifier)
                continue
            if position == 2:
                if member.name != identifier + "/reference.json" or member.size > MAX_MANIFEST:
                    raise ValueError("Restore reference must be third")
                reference_raw = source.read(MAX_MANIFEST + 1)
                if hashlib.sha256(reference_raw).hexdigest() != reference_sha:
                    raise ValueError("Signed restore reference mismatch")
                reference = native.reference_check(reference_raw, value, identifier, manifest_sha)
                expected = {identifier + "/" + name: {"size": record["size_bytes"], "sha256": record["sha256"]}
                            for name, record in value["files"].items()}
                expected.update({image["file"]: image for image in reference["images"]})
                continue
            if reference is None or member.name not in expected:
                raise ValueError("Unexpected native payload")
            record = expected[member.name]
            if record["size"] != member.size:
                raise ValueError("Native payload size mismatch")
            target = database if member.name == identifier + "/database.dump" else (
                config if member.name == identifier + "/configuration.tgz" else pg)
            digest, length = hashlib.sha256(), 0
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                length += len(chunk)
                if length > record["size"]:
                    raise ValueError("Native member grew")
                digest.update(chunk)
                target.write(chunk)
            if length != record["size"] or digest.hexdigest() != record["sha256"]:
                raise ValueError("Native member checksum mismatch")
            hashes[member.name] = digest.hexdigest()
    if reference is None or set(hashes) != set(expected):
        raise ValueError("Incomplete native recovery bundle")
    database.flush()
    pg.flush()
    config.flush()
    return {"id": identifier, "manifest_b64": base64.b64encode(original).decode(),
            "reference_b64": base64.b64encode(reference_raw).decode(), "payloads_verified": len(hashes)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--id", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--reference-sha256", required=True)
    parser.add_argument("--postgres-fd", required=True, type=int)
    parser.add_argument("--config-fd", required=True, type=int)
    args = parser.parse_args()
    try:
        if not ID_RE.fullmatch(args.id) or not SHA_RE.fullmatch(args.manifest_sha256) or not SHA_RE.fullmatch(args.reference_sha256):
            raise ValueError("Invalid signed native identity")
        with os.fdopen(args.postgres_fd, "wb", closefd=False) as pg, os.fdopen(args.config_fd, "wb", closefd=False) as cfg:
            result = check(sys.stdin.buffer, args.id, args.manifest_sha256, args.reference_sha256, sys.stdout.buffer, pg, cfg)
        sys.stderr.write(json.dumps(result, separators=(",", ":")))
    except Exception as error:
        sys.stderr.write(json.dumps({"failed": type(error).__name__}))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
