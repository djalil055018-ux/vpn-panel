"""FD-bound ownership migration for a verified local Docker backup volume.

Caller must stop every writer and persist the plan under its maintenance fence
BEFORE apply(). No file data is rewritten or deleted, including during recovery.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat

MAX_ENTRIES = 4096
MAX_BYTES = 50 * 1024 ** 3


def _parents(path):
    for parent in reversed((path, *path.parents)):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("Docker volume ancestor is not protected by root")


def verified_volume(record, docker_root):
    name = record.get("Name", "")
    if (record.get("Driver") != "local" or record.get("Options")
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}", name)
            or name in {".", ".."}):
        raise RuntimeError("Only an ordinary named local Docker volume can be migrated")
    base = Path(docker_root)
    if not base.is_absolute():
        raise RuntimeError("Docker data root must be absolute")
    _parents(base)
    expected = base / "volumes" / name / "_data"
    if (not base.is_absolute() or base.resolve() != base
            or Path(record.get("Mountpoint", "")) != expected
            or expected.resolve() != expected):
        raise RuntimeError("Backup volume escaped the verified Docker data root")
    _parents(expected.parent)
    return expected


def _parts(relative):
    value = PurePosixPath(relative)
    if (value.is_absolute() or not value.parts or ".." in value.parts
            or str(value) != relative or any("\0" in part for part in value.parts)):
        raise RuntimeError("Unsafe relative backup path")
    return value.parts


class Volume:
    def __init__(self, root):
        self.root = Path(root)
        if not self.root.is_absolute() or self.root.resolve() != self.root:
            raise RuntimeError("Unsafe backup volume root")
        _parents(self.root.parent)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.fd)

    def _root_bound(self):
        path, descriptor = self.root.lstat(), os.fstat(self.fd)
        if not stat.S_ISDIR(path.st_mode) or (path.st_dev, path.st_ino) != (descriptor.st_dev, descriptor.st_ino):
            raise RuntimeError("Backup volume root changed")

    def _open(self, relative, directory=False):
        if relative == ".":
            return os.dup(self.fd)
        parts = _parts(relative)
        fd = os.dup(self.fd)
        try:
            for part in parts[:-1]:
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = following
            result = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                             (os.O_DIRECTORY if directory else 0), dir_fd=fd)
            return result
        finally:
            os.close(fd)

    @staticmethod
    def _record(fd, owners, max_bytes):
        before = os.fstat(fd)
        mode = stat.S_IMODE(before.st_mode)
        if before.st_uid not in owners:
            raise RuntimeError("Unexpected backup owner")
        if stat.S_ISDIR(before.st_mode):
            if mode != 0o700:
                raise RuntimeError("Backup directories must be private")
            kind, checksum = "directory", None
        elif stat.S_ISREG(before.st_mode):
            if before.st_nlink != 1 or mode & 0o177:
                raise RuntimeError("Backup file is linked, executable or exposed to another user")
            if before.st_size > max_bytes:
                raise RuntimeError("Backup migration exceeds its bounded size")
            kind, checksum = "file", hashlib.sha256()
            while chunk := os.read(fd, 1024 * 1024):
                checksum.update(chunk)
            checksum = checksum.hexdigest()
        else:
            raise RuntimeError("Backup volume contains a link or special file")
        after = os.fstat(fd)
        stable = lambda item: (item.st_dev,item.st_ino,item.st_uid,item.st_gid,item.st_mode,
                               item.st_size,item.st_mtime_ns,item.st_ctime_ns,item.st_nlink)
        if stable(before) != stable(after):
            raise RuntimeError("Backup changed while being read")
        return {"type": kind, "dev": before.st_dev, "ino": before.st_ino, "uid": before.st_uid,
                "gid": before.st_gid, "mode": mode, "size": before.st_size,
                "mtime_ns": before.st_mtime_ns, "ctime_ns": before.st_ctime_ns, "sha256": checksum}

    def snapshot(self, owners):
        self._root_bound()
        result, total = {}, 0

        def visit(fd, relative):
            nonlocal total
            if len(result) >= MAX_ENTRIES:
                raise RuntimeError("Backup volume has too many entries")
            entry = self._record(fd, owners, MAX_BYTES - total)
            result[relative] = entry
            if entry["type"] == "file":
                total += entry["size"]
                if total > MAX_BYTES:
                    raise RuntimeError("Backup migration exceeds its bounded size")
                return
            for name in sorted(os.listdir(fd)):
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    raise RuntimeError("Backup volume contains a link or special file")
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                                (os.O_DIRECTORY if stat.S_ISDIR(info.st_mode) else 0), dir_fd=fd)
                try:
                    opened = os.fstat(child)
                    if (opened.st_dev,opened.st_ino,opened.st_mode) != (info.st_dev,info.st_ino,info.st_mode):
                        raise RuntimeError("Backup entry changed before opening")
                    visit(child, name if relative == "." else relative + "/" + name)
                finally:
                    os.close(child)
            after = os.fstat(fd)
            if (after.st_dev,after.st_ino,after.st_mtime_ns) != (entry["dev"],entry["ino"],entry["mtime_ns"]):
                raise RuntimeError("Backup directory changed during traversal")

        root = os.dup(self.fd)
        try:
            visit(root, ".")
        finally:
            os.close(root)
        self._root_bound()
        return result

    def plan(self, old_uid=0, new_uid=10001, new_gid=10001):
        entries = self.snapshot({old_uid})
        return {"schema": 1, "root": str(self.root), "old_uid": old_uid,
                "new_uid": new_uid, "new_gid": new_gid, "entries": entries}

    @staticmethod
    def _content(entry):
        return (entry["type"],entry["dev"],entry["ino"],entry["mtime_ns"] if entry["type"] == "file" else None,
                entry["size"] if entry["type"] == "file" else None,entry["sha256"])

    def _validate_plan(self, plan):
        if (plan.get("schema") != 1 or plan.get("root") != str(self.root)
                or plan.get("old_uid") != 0 or plan.get("new_uid") != 10001 or plan.get("new_gid") != 10001
                or not isinstance(plan.get("entries"),dict) or "." not in plan["entries"]):
            raise RuntimeError("Unsupported backup ownership plan")
        current = os.fstat(self.fd)
        root = plan["entries"]["."]
        if (current.st_dev,current.st_ino) != (root["dev"],root["ino"]):
            raise RuntimeError("Ownership journal refers to a different volume")

    def _set(self, relative, record, uid, gid, mode):
        fd = self._open(relative, record["type"] == "directory")
        try:
            info = os.fstat(fd)
            if (info.st_dev,info.st_ino) != (record["dev"],record["ino"]):
                raise RuntimeError("Backup entry changed before ownership update")
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)

    def apply(self, plan):
        self._validate_plan(plan)
        if self.snapshot({plan["old_uid"]}) != plan["entries"]:
            raise RuntimeError("Backup files changed after the durable ownership plan")
        entries = plan["entries"]
        for relative in sorted(entries, key=lambda value:(value.count("/"),value), reverse=True):
            if relative == ".":
                continue
            record = entries[relative]
            self._set(relative,record,plan["new_uid"],plan["new_gid"],0o700 if record["type"]=="directory" else 0o600)
        self._set(".",entries["."],plan["new_uid"],plan["new_gid"],0o700)
        actual = self.snapshot({plan["new_uid"]})
        if (set(actual) != set(entries)
                or any(self._content(value) != self._content(entries[key]) or value["mtime_ns"] != entries[key]["mtime_ns"] for key,value in actual.items())):
            raise RuntimeError("Backup data changed during ownership migration")

    def rollback(self, plan):
        self._validate_plan(plan)
        current = self.snapshot({plan["old_uid"],plan["new_uid"]})
        original = plan["entries"]
        for relative,entry in current.items():
            prior = original.get(relative)
            if prior and self._content(entry) != self._content(prior):
                raise RuntimeError("An original backup changed; contents were left untouched for review")
        # New archives created by the candidate are retained and made readable
        # by the original root application. Missing retained archives are not
        # resurrected: the application's normal retention may have removed them.
        for relative in sorted(current,key=lambda value:(value.count("/"),value),reverse=True):
            if relative == ".":
                continue
            entry = current[relative]
            prior = original.get(relative)
            self._set(relative,entry,prior["uid"] if prior else plan["old_uid"],
                      prior["gid"] if prior else original["."]["gid"],
                      prior["mode"] if prior else (0o700 if entry["type"]=="directory" else 0o600))
        self._set(".",current["."],original["."]["uid"],original["."]["gid"],original["."]["mode"])
        after = self.snapshot({plan["old_uid"]})
        if set(after) != set(current) or any(self._content(entry) != self._content(after[key]) for key,entry in current.items()):
            raise RuntimeError("Backup data changed during rollback")
        return {"retained_new_files":sum(key not in original for key in after),
                "missing_old_files":sum(key not in after for key in original)}
