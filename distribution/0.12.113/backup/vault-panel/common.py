"""Bounded wire format. No user-controlled paths or executable operations."""
from __future__ import annotations
import base64
import hashlib
import json
import os
import re
import stat
from pathlib import Path

VERSION = "0.1.0"
NAMESPACE = "pauk-panel-vault-v1"
IDENTITY = "pauk-panel-backup"
MAX_HEADER = 16 * 1024
MAX_CIPHER = 1024 * 1024 * 1024
MAX_PLAIN = 1536 * 1024 * 1024
MAX_MANIFEST = 2 * 1024 * 1024
ID_RE = re.compile(r"\d{8}T\d{6}Z-[a-f0-9]{8}\Z")
SHA_RE = re.compile(r"[a-f0-9]{64}\Z")


def unique_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def decode_json(data):
    return json.loads(data, object_pairs_hook=unique_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Invalid JSON number")))


def canonical(header):
    return json.dumps({key: value for key, value in header.items() if key != "signature_b64"},
                      sort_keys=True, separators=(",", ":")).encode()


def header_check(value):
    if not isinstance(value, dict) or set(value) != {"version", "id", "size", "sha256", "manifest_sha256", "reference_sha256", "signature_b64"}:
        raise ValueError("Unexpected header fields")
    if type(value["version"]) is not int or value["version"] != 1:
        raise ValueError("Unsupported protocol")
    if not isinstance(value["id"], str) or not ID_RE.fullmatch(value["id"]):
        raise ValueError("Invalid checkpoint ID")
    if type(value["size"]) is not int or not 1024 <= value["size"] <= MAX_CIPHER:
        raise ValueError("Invalid encrypted length")
    for field in ["sha256", "manifest_sha256", "reference_sha256"]:
        if not isinstance(value[field], str) or not SHA_RE.fullmatch(value[field]):
            raise ValueError("Invalid digest")
    if not isinstance(value["signature_b64"], str) or len(value["signature_b64"]) > 8192:
        raise ValueError("Invalid signature")
    signature = base64.b64decode(value["signature_b64"], validate=True)
    if not signature.startswith(b"-----BEGIN SSH SIGNATURE-----\n") or len(signature) > 4096:
        raise ValueError("Invalid signature encoding")
    return value


def open_file(path, uid, *, dir_fd=None, max_size=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != uid or meta.st_nlink != 1:
            raise ValueError("Unsafe file")
        if max_size is not None and meta.st_size > max_size:
            raise ValueError("File exceeds limit")
        return fd, meta
    except BaseException:
        os.close(fd)
        raise


def small(path, uid, limit=MAX_HEADER, *, dir_fd=None):
    fd, _ = open_file(path, uid, dir_fd=dir_fd, max_size=limit)
    with os.fdopen(fd, "rb") as source:
        value = source.read(limit + 1)
    if len(value) > limit:
        raise ValueError("Metadata exceeds limit")
    return value


def exclusive(path: Path, data: bytes, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())


def hash_file(path, uid=0):
    fd, meta = open_file(path, uid)
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as source:
        for data in iter(lambda: source.read(1024 * 1024), b""):
            h.update(data)
    return h.hexdigest(), meta.st_size


def dir_sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
