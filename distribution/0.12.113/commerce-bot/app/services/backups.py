from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import secrets
import stat
import tempfile
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aiogram import Bot
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.session import SessionFactory, engine
from app.models.backup import BackupSettings

log = logging.getLogger(__name__)
settings = get_settings()
BACKUP_LOCK = asyncio.Lock()


@dataclass(slots=True)
class BackupInfo:
    name: str
    path: Path
    size: int
    created_at: datetime
    sha256: str | None = None


@dataclass(slots=True)
class BackupDiskInfo:
    total: int
    used: int
    free: int


def _backup_dir() -> Path:
    path = Path(os.path.abspath(settings.backup_dir or "/app/backups"))
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        meta = os.fstat(fd)
        if meta.st_uid != os.geteuid():
            raise RuntimeError("Backup directory must belong to the bot user")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return path


def _backup_stat(path: Path) -> os.stat_result:
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_nlink != 1:
        raise ValueError("Unsafe backup file")
    return meta


def _pg_env() -> dict[str, str]:
    url = make_url(settings.database_url)
    env = os.environ.copy()
    if url.host:
        env["PGHOST"] = str(url.host)
    if url.port:
        env["PGPORT"] = str(url.port)
    if url.username:
        env["PGUSER"] = str(url.username)
    if url.password:
        env["PGPASSWORD"] = str(url.password)
    if url.database:
        env["PGDATABASE"] = str(url.database)
    return env


def _database_name() -> str:
    url = make_url(settings.database_url)
    if not url.database:
        raise RuntimeError("DATABASE_URL does not contain database name")
    return str(url.database)


async def ensure_backup_settings(session: AsyncSession) -> BackupSettings:
    obj = await session.get(BackupSettings, 1)
    if obj is None:
        obj = BackupSettings(
            id=1,
            auto_backup_enabled=True,
            interval_hours=24,
            retention_count=7,
            last_status="NEVER",
        )
        session.add(obj)
        await session.commit()
        await session.refresh(obj)
    return obj


def list_backups(limit: int = 30) -> list[BackupInfo]:
    root = _backup_dir()
    rows: list[BackupInfo] = []
    for path in root.glob("*.dump"):
        try:
            st = _backup_stat(path)
        except (FileNotFoundError, ValueError):
            continue
        rows.append(
            BackupInfo(
                name=path.name,
                path=path,
                size=st.st_size,
                created_at=datetime.fromtimestamp(st.st_mtime, tz=UTC),
            )
        )
    rows.sort(key=lambda x: x.created_at, reverse=True)
    return rows[: max(1, int(limit))]


def latest_backup() -> BackupInfo | None:
    rows = list_backups(limit=1)
    return rows[0] if rows else None


def backup_disk_info() -> BackupDiskInfo:
    usage = shutil.disk_usage(_backup_dir())
    return BackupDiskInfo(total=usage.total, used=usage.used, free=usage.free)


def _safe_path(name: str) -> Path:
    if not name or Path(name).name != name or not name.endswith(".dump"):
        raise ValueError("Invalid backup filename")
    path = _backup_dir() / name
    _backup_stat(path)
    return path


async def _run(*args: str) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *args,
        env=_pg_env(),
        umask=0o077,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await proc.communicate()
    except asyncio.CancelledError:
        if proc.returncode is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except TimeoutError:
                proc.kill()
                await proc.wait()
        raise
    return (
        int(proc.returncode or 0),
        stdout.decode("utf-8", "replace"),
        stderr.decode("utf-8", "replace"),
    )


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as fh:
        meta = os.fstat(fh.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_nlink != 1:
            raise ValueError("Unsafe backup file")
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


async def prune_backups(retention_count: int) -> int:
    keep = max(1, min(int(retention_count or 7), 60))
    rows = list_backups(limit=500)
    # Safety snapshots are subject to the same retention policy, but newest files always survive.
    removed = 0
    for row in rows[keep:]:
        try:
            row.path.unlink()
            removed += 1
        except FileNotFoundError:
            pass
    return removed


async def create_backup(*, prefix: str = "wps_vpn", update_status: bool = True) -> BackupInfo:
    async with BACKUP_LOCK:
        now = datetime.now(UTC)
        try:
            info = await _create_backup_without_lock(prefix=prefix)
            if update_status:
                async with SessionFactory() as session:
                    cfg = await ensure_backup_settings(session)
                    cfg.last_backup_at = now
                    cfg.last_status = "SUCCESS"
                    cfg.last_error = None
                    await session.commit()
                    await prune_backups(cfg.retention_count)
            return info
        except Exception as exc:
            if update_status:
                try:
                    async with SessionFactory() as session:
                        cfg = await ensure_backup_settings(session)
                        cfg.last_status = "ERROR"
                        cfg.last_error = str(exc)[:2000]
                        await session.commit()
                except Exception:
                    log.exception("Could not persist backup error")
            raise


async def restore_backup(name: str) -> tuple[BackupInfo, BackupInfo]:
    """Restore one local custom-format dump.

    Always creates a safety snapshot immediately before restore. The caller should put the
    bot in maintenance mode before invoking this method. SQLAlchemy pools are disposed after
    pg_restore so subsequent queries reconnect to the restored database.
    """
    target = _safe_path(name)
    async with BACKUP_LOCK:
        safety = await _create_backup_without_lock(prefix="pre_restore")
        code, _out, err = await _run(
            "pg_restore",
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-privileges",
            "--exit-on-error",
            "--single-transaction",
            "--dbname",
            _database_name(),
            str(target),
        )
        await engine.dispose()
        if code != 0:
            raise RuntimeError((err or "pg_restore failed")[-2000:])
        # After the database is restored, record a fresh status in the restored DB.
        async with SessionFactory() as session:
            cfg = await ensure_backup_settings(session)
            cfg.last_status = "RESTORED"
            cfg.last_error = None
            await session.commit()
        st = target.stat()
        restored = BackupInfo(
            name=target.name,
            path=target,
            size=st.st_size,
            created_at=datetime.fromtimestamp(st.st_mtime, tz=UTC),
            sha256=_sha256(target),
        )
        return restored, safety


async def _create_backup_without_lock(*, prefix: str) -> BackupInfo:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", prefix):
        raise ValueError("Invalid backup prefix")
    now = datetime.now(UTC)
    stamp = now.strftime("%Y-%m-%d_%H-%M-%S_%f")
    root = _backup_dir()
    final_path = root / f"{prefix}_{stamp}_{secrets.token_hex(4)}.dump"
    fd, tmp_name = tempfile.mkstemp(prefix=".pauk-backup-", suffix=".tmp", dir=root)
    tmp_path = Path(tmp_name)
    os.close(fd)
    published = False
    try:
        code, _out, err = await _run(
            "pg_dump", "--format=custom", "--compress=6", "--no-owner",
            "--no-privileges", "--file", str(tmp_path), _database_name(),
        )
        if code != 0:
            raise RuntimeError((err or "pg_dump failed")[-1500:])
        if _backup_stat(tmp_path).st_size < 1024:
            raise RuntimeError("pg_dump created an empty or invalid backup")
        code, _out, err = await _run("pg_restore", "--list", str(tmp_path))
        if code != 0:
            raise RuntimeError((err or "pg_restore could not read backup")[-1500:])
        fd = os.open(tmp_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            os.fchmod(fd, 0o600)
            os.fsync(fd)
        finally:
            os.close(fd)
        # Hard-link publication is atomic and refuses to overwrite an existing file.
        os.link(tmp_path, final_path, follow_symlinks=False)
        published = True
        tmp_path.unlink()
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return BackupInfo(
            name=final_path.name, path=final_path,
            size=_backup_stat(final_path).st_size, created_at=now,
            sha256=_sha256(final_path),
        )
    except BaseException:
        if published:
            final_path.unlink(missing_ok=True)
        raise
    finally:
        tmp_path.unlink(missing_ok=True)


async def backup_scheduler_loop(bot: Bot, check_interval_seconds: int = 300) -> None:
    while True:
        try:
            due = False
            async with SessionFactory() as session:
                cfg = await ensure_backup_settings(session)
                if cfg.auto_backup_enabled:
                    interval = max(1, min(int(cfg.interval_hours or 24), 168))
                    last = cfg.last_backup_at
                    due = last is None or datetime.now(UTC) - last >= timedelta(hours=interval)
            if due:
                try:
                    info = await create_backup()
                    log.info("Automatic backup created: %s", info.name)
                except Exception as exc:
                    log.exception("Automatic backup failed")
                    for admin_id in settings.admin_ids:
                        try:
                            await bot.send_message(
                                admin_id,
                                "❌ <b>Автоматический backup не создан</b>\n\n"
                                f"<code>{str(exc)[:1200]}</code>",
                            )
                        except Exception:
                            log.exception("Could not notify admin %s about backup failure", admin_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Backup scheduler failed")
        await asyncio.sleep(max(60, int(check_interval_seconds)))
