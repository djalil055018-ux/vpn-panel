#!/usr/bin/env python3
"""Manage PAUK's optional first sign-in on the local Ubuntu panel host.

Run as root from an interactive terminal. Only --self-test runs off-host.
The installer, primary admin account, subscriptions and nginx are untouched.
"""
import base64
import contextlib
import getpass
import hashlib
import hmac
import http.client
from html.parser import HTMLParser
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time
import warnings


UNIT = "vpn-platform-web.service"
ENV = Path("/etc/vpn-platform/workshop-access.env")
DROP = Path("/etc/systemd/system") / (UNIT + ".d") / "90-pauk-workshop-access.conf"
PENDING = Path("/var/lib/vpn-platform/web-write-boundary/pending.json")
LOCKS = ("pauk-0113-upgrade.lock", "vpn-platform-backup.lock")
HEADER = b"# Managed by PAUK workshop-access v1\n"
PREFIX = HEADER + b"PAUK_WORKSHOP_REQUIRED=1\nPAUK_WORKSHOP_HASH=v1."
UNIT_CONFIG = HEADER + b"[Service]\nEnvironmentFile=" + bytes(ENV) + b"\n"
MODES = {ENV: 0o600, DROP: 0o644}
OPTIONS = ("--status", "--enable", "--rotate", "--disable", "--self-test")
USAGE = "Usage: python3 tools/workshop-access.py " + " | ".join(OPTIONS)


class Failure(Exception):
    """Only fixed messages may be displayed to the operator."""


def require(ok, message):
    if not ok:
        raise Failure(message)


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


def credential(username, password, confirm):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", username),
            "Use 1-64 ASCII letters, digits, dot, underscore or hyphen. Start with a letter or digit.")
    raw = password.encode("utf-8")
    require(15 <= len(password) <= 256 and len(raw) <= 1024 and b"\0" not in raw,
            "Use 15-256 characters, up to 1024 UTF-8 bytes, without NUL.")
    require(hmac.compare_digest(raw, confirm.encode("utf-8")), "Password confirmation did not match.")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(username.encode("ascii") + b"\0" + raw, salt=salt,
                            n=131072, r=8, p=1, dklen=32, maxmem=192 * 1024 * 1024)
    return PREFIX + encode(salt) + b"." + encode(digest) + b"\n"


def prompt():
    require(sys.stdin.isatty(), "An interactive terminal is required.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return credential(getpass.getpass("Username: "), getpass.getpass("Password: "),
                          getpass.getpass("Confirm password: "))


def managed(path, data):
    if path == DROP:
        return data == UNIT_CONFIG
    if not data.startswith(PREFIX):
        return False
    match = re.fullmatch(rb"([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})\n", data[len(PREFIX):])
    return bool(match and all(encode(base64.urlsafe_b64decode(s + pad)) == s
                              for s, pad in zip(match.groups(), (b"==", b"="))))


def directory(path, *, optional=False, lock=False):
    for parent in (*reversed(path.parents), path):
        if optional and parent == path and not os.path.lexists(path):
            return
        meta = parent.lstat()
        sticky = lock and parent == path and meta.st_mode & stat.S_ISVTX
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and
                (sticky or not meta.st_mode & 0o022), "Unexpected system directory or permissions.")


@contextlib.contextmanager
def locked():
    # Same nonblocking lock order as tools/0113-update.py and tools/commerce-pair.py.
    import fcntl
    folder = Path("/run/lock")
    directory(folder, lock=True)
    with contextlib.ExitStack() as stack:
        for name in LOCKS:
            fd = os.open(folder / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            stack.callback(os.close, fd)
            meta = os.fstat(fd)
            require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and
                    meta.st_uid == 0 and not meta.st_mode & 0o022, "Unexpected lock file.")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Failure("Another panel operation is running. Try again later.") from None
        require(not os.path.lexists(PENDING), "Finish the pending web update first.")
        directory(ENV.parent)
        directory(DROP.parent, optional=True)
        yield


def read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == 0
                and stat.S_IMODE(meta.st_mode) == MODES[path] and meta.st_size <= 512,
                "Unexpected workshop file type, owner or permissions.")
        data = stream.read(513)
    require(managed(path, data), "Unrecognized workshop configuration. Refusing to replace it.")
    return data


def sync_folder(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, old, new):
    if path == DROP and not os.path.lexists(path.parent):
        path.parent.mkdir(mode=0o755)
        path.parent.chmod(0o755)
        sync_folder(path.parent.parent)
    directory(path.parent)
    require(read(path) == old, "Workshop configuration changed concurrently.")
    if new is None:
        path.unlink()
    else:
        require(managed(path, new), "Invalid workshop configuration.")
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".workshop-")
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(fd, MODES[path])
                stream.write(new)
                stream.flush()
                os.fsync(stream.fileno())
            if old is None:
                # Create without replacing any existing path.
                os.link(tmp, path)
            else:
                require(read(path) == old, "Workshop configuration changed concurrently.")
                os.replace(tmp, path)
        finally:
            Path(tmp).unlink(missing_ok=True)
    sync_folder(path.parent)


class LoginPage(HTMLParser):
    public = False
    form = False
    supported = False

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if values.get("data-workshop") == "public":
            self.public = True
        if tag == "form" and "login-form" in (values.get("class") or "").split():
            self.form = True
            self.supported = values.get("data-workshop-capable") == "v1"

    def matches(self, enabled):
        return (self.public and not self.form) if enabled else (self.form and self.supported and not self.public)


def systemctl(*args):
    subprocess.run(["/usr/bin/systemctl", *args], check=True, timeout=60, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def check(enabled, restart=False):
    if restart:
        systemctl("daemon-reload")
        systemctl("restart", UNIT)
    systemctl("is-active", "--quiet", UNIT)
    until = time.monotonic() + (35 if restart else 0)
    while True:
        try:
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1", 3000, timeout=3)) as conn:
                conn.request("GET", "/login", headers={"Accept": "text/html"})
                reply = conn.getresponse()
                if reply.status == 200 and reply.headers.get_content_type() == "text/html":
                    body = reply.read(1048577)
                    if len(body) <= 1048576:
                        page = LoginPage()
                        page.feed(body.decode("utf-8"))
                        page.close()
                        if page.matches(enabled):
                            return
        except (OSError, UnicodeError, http.client.HTTPException):
            pass
        require(time.monotonic() < until, "Expected PAUK login mode unavailable. Check the installed web release.")
        time.sleep(0.5)


def transition(before, after, *, reader=read, writer=write, verify=check):
    # Install the environment first. When disabling, detach the drop-in first.
    old = {ENV: before, DROP: UNIT_CONFIG if before else None}
    new = {ENV: after, DROP: UNIT_CONFIG if after else None}
    order = (ENV, DROP) if after else (DROP, ENV)
    activating = False
    try:
        for path in order:
            if old[path] != new[path]:
                writer(path, old[path], new[path])
        require(all(reader(p) == new[p] for p in order), "Could not verify workshop files.")
        activating = True
        verify(bool(after), True)
    except BaseException:
        try:
            for path in reversed(order):
                if reader(path) != old[path]:
                    writer(path, new[path], old[path])
            require(all(reader(p) == old[p] for p in order), "Could not verify restored files.")
            verify(bool(before), activating)
        except BaseException:
            raise Failure("Workshop change failed. Previous mode could not be verified. Keep the console open.") from None
        raise Failure("Workshop change failed. Previous login mode restored and verified.") from None


def self_test():
    # No filesystem, systemd, terminal, HTTP or real credentials.
    sample = secrets.token_urlsafe(24) + "Я"
    value = credential("Example.7", sample, sample)
    require(managed(ENV, value) and not managed(ENV, value + b"\n") and
            not managed(DROP, b"[Service]\n"), "Format test failed.")
    salt, digest = value[len(PREFIX):-1].split(b".")
    expected = hashlib.scrypt(b"Example.7\0" + sample.encode(), salt=base64.urlsafe_b64decode(salt + b"=="),
                              n=131072, r=8, p=1, dklen=32, maxmem=201326592)
    require(encode(expected) == digest, "Credential test failed.")
    for html, enabled in (('<form class="login-form" data-workshop-capable="v1">', False),
                          ('<main data-workshop="public">', True)):
        page = LoginPage()
        page.feed(html)
        require(page.matches(enabled) and not page.matches(not enabled), "Page test failed.")
    for before, after in ((None, value), (value, None), (value, PREFIX + encode(bytes(16)) + b"." + digest + b"\n")):
        files = {ENV: before, DROP: UNIT_CONFIG if before else None}
        saved = files.copy()
        calls = []

        def put(path, old, new):
            require(files[path] == old, "Unexpected write.")
            files[path] = new

        def probe(mode, restart):
            calls.append((mode, restart))
            if len(calls) == 1:
                raise OSError()

        try:
            transition(before, after, reader=files.get, writer=put, verify=probe)
        except Failure:
            require(files == saved and calls == [(bool(after), True), (bool(before), True)], "Rollback test failed.")
        else:
            raise Failure("Expected rollback.")
        transition(before, after, reader=files.get, writer=put, verify=probe)
        require(files == {ENV: after, DROP: UNIT_CONFIG if after else None}, "Change test failed.")
    print("WORKSHOP_SELF_TEST=ok")


def interrupted(*_):
    raise KeyboardInterrupt


def main(args):
    if args in (["-h"], ["--help"]):
        print(USAGE)
        return
    require(len(args) == 1 and args[0] in OPTIONS, USAGE)
    action = args[0]
    if action == "--self-test":
        return self_test()
    require(sys.platform == "linux" and os.geteuid() == 0, "Run as root on the Ubuntu panel host.")
    os.umask(0o077)
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupted)
    with locked():
        before = read(ENV)
        require(bool(before) == bool(read(DROP)), "Workshop configuration is incomplete. Inspect the managed files.")
        check(bool(before))
        require(action != "--enable" or not before, "Already enabled. Use --rotate to replace the first sign-in.")
        require(action != "--rotate" or before, "Use --enable first.")
        if action in ("--enable", "--rotate"):
            after = prompt()
        else:
            after = None if action == "--disable" else before
        if after != before:
            transition(before, after)
    print("WORKSHOP_ACCESS=" + ("enabled" if after else "disabled"))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Failure as error:
        print(error, file=sys.stderr)
        sys.exit(1)
    except (Exception, KeyboardInterrupt):
        print("Workshop operation interrupted or unavailable. Check --status.", file=sys.stderr)
        sys.exit(1)
