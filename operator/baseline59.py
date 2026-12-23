"""Read-only M62 baseline for two 2.1.26 Compose adoptions.

A completed Caddy -> Nginx successor requires its guarded host backup.
A direct Nginx adoption requires the exact M57b image source manifest,
the original Nginx patch evidence and no historical host-backup service.
Both require an intact adopted boot unit and a live, validated runtime.

Interface: check(updater, container) -> public summary or Blocked(stage).
The caller supplies the verified, freshly imported M57b commerce-update module
(or its runpy dict) and a local Docker container name or ID. Disable the
legacy failure logger by using a fresh import. No installation/repair path.
The only CLI operation is --self-test. It uses in-memory fixtures, not a host.

This is NOT a switch authorization, a SQL/schema inspection, a running HTTP
probe, a backup restore, or a substitute for revalidation under the updater's
own maintenance locks. The installed model check concerns Python sources.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from types import SimpleNamespace

VERSION = "2.1.26"
OPERATION = "pauk-commerce-update-" + VERSION
RUNTIME_SHA = "8195c667a5141ef5bacf3cfbe57c533d884615da9a518ce12e2567c3b62e1bbe"
MODELS_SHA = "106ffb68521f9a0cb77b542ab207aa016971f7ba5a0f89e6864afc26da9b91ff"
M57B_SOURCE = "ce61846b30c5730c4cd4dd23da382d5948e5bc647acbbbcb15147b1930065f26"
BASE_SHA = "5460bfec4d5bed126e998c2d8e1d1fef0d88f2e37d947674459b9bdfa37cf857"


class Blocked(RuntimeError):
    """Fixed stage identifier only. Never include a path, credentials or command output."""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _digest(obj):
    return _sha(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def _need(condition):
    if not condition:
        raise ValueError("mismatch")


def _path(name):
    value = PurePosixPath(name)
    _need(isinstance(name, str) and value.is_absolute() and ".." not in value.parts
          and name == str(value) and not name.startswith("//"))
    return value


def _live(obj):
    state = obj["State"]
    _need(state["Running"] is True and not state.get("Restarting") and not state.get("Paused")
          and (state.get("Health") or {}).get("Status", "healthy") == "healthy")


def _journal(u, info):
    labels = info["Config"]["Labels"]
    nonce = labels["org.pauk.commerce-update"]
    _need(re.fullmatch(r"[a-f0-9]{48}", nonce))
    path = u.JOURNALS / nonce / "journal.json"
    journal = u.private(path)
    _need(type(journal["schema"]) is int and journal["schema"] == 1 and journal["nonce"] == nonce
          and journal["operation"] == OPERATION and journal["phase"] == "ready"
          and journal["old_version"] == "2.1.25" and journal["journal"] == str(path)
          and journal["candidate_image"] == info["Image"] and journal["old_image"] != info["Image"]
          and journal["old_container"] != info["Id"])
    ctx = journal["context"]
    project = ctx["project"]
    _need(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,99}", project)
          and labels["com.docker.compose.project"] == project
          and labels["com.docker.compose.service"] == ctx["service"] == "bot")
    work = _path(ctx["workdir"])
    _need(labels["com.docker.compose.project.working_dir"] == str(work))
    layers = ctx["compose_files"]
    _need(1 <= len(layers) <= 64 and len(set(layers)) == len(layers))
    for item in layers:
        _need(item in ctx["files"] and _path(item).is_absolute())
    for key in ("overlay", "rollback_overlay"):
        expected = work / ".pauk-managed-updates" / nonce / (key + ".json")
        _need(journal[key] == str(expected) and journal[key] not in layers)
    _need(labels["com.docker.compose.project.config_files"].split(",") == layers + [journal["overlay"]])
    return path, journal


def _image(u, j, info):
    # The historic image digest is bound to the approved journal. Do not equate
    # later repackaging of the same version with the running image.
    image = u.legacy.inspect(j["candidate_image"], "image")
    _need(image["Id"] == info["Image"] and re.fullmatch("sha256:[0-9a-f]{64}", info["Image"]))
    _need(re.fullmatch("[0-9a-f]{64}", j["source_sha256"])
          and image["Config"]["Labels"]["org.pauk.source-manifest"] == j["source_sha256"])
    if j["proxy"]["kind"] == "nginx":
        _need(j["source_sha256"] == M57B_SOURCE
              and image["Config"]["Labels"]["org.opencontainers.image.version"] == VERSION)
    host = info["HostConfig"]
    _need(info["Config"]["User"] == image["Config"]["User"] == "10001:10001"
          and host["ReadonlyRootfs"] is True and not host.get("Privileged")
          and "ALL" in (host["CapDrop"] or [])
          and any(v in {"no-new-privileges", "no-new-privileges:true"} for v in host["SecurityOpt"]))
    actual = u.legacy.environment(info)
    _need(j["proxy_secret"] and actual.get("WEB_PROXY_SECRET") == j["proxy_secret"]
          and actual.get("PUBLIC_BASE_URL") == j["public_origin"]
          and all(actual.get(k) == v for k, v in j["explicit_environment"].items()))
    mounts = [m for m in info["Mounts"] if m["Destination"] == "/app/backups"]
    ports = [row for rows in info["NetworkSettings"]["Ports"].values()
             for row in rows or [] if row["HostPort"] == "8088"]
    _need(len(ports) == 1 and ports[0]["HostIp"] == "127.0.0.1")
    _need(len(mounts) == len(info["Mounts"]) == 1 and mounts[0]["Type"] == "volume" and mounts[0]["RW"] is True
          and mounts[0]["Name"] == j["volume"]["name"] and mounts[0]["Source"] == j["volume"]["root"])
    u.legacy.no_other_writers(j["volume"], info["Id"])


def _proxy(u, j):
    config = j["proxy"]
    if config["kind"] == "caddy":
        # Never treat a missing, null or invalid receipt as a direct installation.
        _need(j["proxy_successor"] and j["backup"])
        successor = u.proxy_successor.binding(j, u.safety)
        _need(successor and successor["proxy"]["kind"] == "nginx")
    else:
        _need(config["kind"] == "nginx" and "proxy_successor" not in j)
        _need(type(config["gid"]) is int and config["gid"] == 0)
        site = u.Path(_path(config["path"]))
        _need(site.resolve() == site)
        directory = u.Path(j["journal"]).parent
        original, changed = directory / "proxy-original", directory / "proxy-new"
        source = u.safety.read_file(original)
        patch = u.safety.read_file(changed)
        _need((original.stat().st_mode & 0o7777) == (changed.stat().st_mode & 0o7777) == 0o600)
        _need(_sha(source) == config["before"]["sha256"] and _sha(patch) == config["after_sha256"]
              and u.proxy.patch(source.decode(), "nginx", j["proxy_secret"]).encode() == patch)
        # commerce-update.py proxy_replace() sets root:root 0640 for Nginx.
        _need(u.legacy.file_record(site, u.safety) == dict(uid=0, gid=0, mode=0o640, sha256=_sha(patch)))
        # The M57b reader checks the local master PID and Nginx include chain.
        u.legacy.proxy_binding("nginx", site)
        successor = None
    u.run("systemctl", "is-active", "--quiet", "nginx.service")
    return successor


def _backup(u, j, successor, info):
    if successor is None:
        _need(j["backup"] is None and not u.os.path.lexists(u.BACKUP_CONFIG)
              and not u.os.path.lexists(u.BACKUP_CODE))
        return
    # The migration receipt supersedes both historical host-backup configurations.
    _need(u.legacy.file_record(u.BACKUP_CONFIG, u.safety) == successor["backup_config"])
    _need(u.safety.sha(u.BACKUP_CODE) == u.GUARDED_BACKUP)
    cfg = u.private(u.BACKUP_CONFIG)
    _need(cfg["root"] == j["backup"]["root"]
          and u.legacy.inspect(cfg["bot"])["Id"] == info["Id"]
          and u.legacy.inspect(cfg["database"])["Id"] == j["database"]["container_id"])
    # Compose permits overlays in siblings of its working directory. Legacy
    # adoption requires the backup's project root to cover all of them.
    project_root = _path(cfg["project_root"])
    u.safety.safe_parents(Path(project_root))
    _need(all(_path(n).is_relative_to(project_root) for n in
              [*j["context"]["compose_files"], j["context"]["workdir"], j["overlay"], j["rollback_overlay"]]))
    paths = {_path(name) for name in cfg["configuration_paths"]}
    for name in [successor["proxy"]["path"], *(j["boot"][k + "_path"] for k in ("code", "unit", "plan"))]:
        _need(any(_path(name).is_relative_to(base) for base in paths))


def _runtime(u, j, info):
    boot = j["boot"]
    project, nonce = j["context"]["project"], j["nonce"]
    unit = "pauk-commerce-adopted-" + _sha(project.encode())[:16] + ".service"
    plan_path = u.startup.STATE_ROOT / unit.removesuffix(".service") / (nonce + ".json")
    _need(boot["unit"] == unit and boot["unit_path"] == str(u.startup.UNIT_ROOT / unit)
          and boot["code_sha256"] == RUNTIME_SHA
          and boot["code_path"] == str(u.startup.CODE_ROOT / RUNTIME_SHA / "runtime.py")
          and boot["plan_path"] == str(plan_path))
    # Boot.verify checks code/plan/unit hashes, local drop-ins, service enablement,
    # installed files, object identities, labels, mounts and service bindings.
    u.boot_service().verify(j)
    u.run("systemctl", "is-active", "--quiet", unit)
    plan = u.private(plan_path)
    _need(plan["project"] == project and plan["version"] == VERSION
          and plan["ownership"] == "adopted-bot" and plan["nonce"] == nonce
          and {j["overlay"], boot["code_path"], *j["context"]["files"]}.issubset(plan["files"]))
    services = plan["services"]
    _need(services["bot"] == info["Id"] and services["postgres"] == j["database"]["container_id"]
          and len(set(services.values())) == len(services))
    _need("redis" in services and len(services) == len(plan["objects"]["container"])
          and plan["objects"]["network"] and j["volume"]["name"] in plan["objects"]["volume"])
    for key in services:
        obj = u.legacy.inspect(services[key])
        _need(obj["Id"] == services[key])
        _live(obj)
        for mount in obj["Mounts"]:
            if mount["Type"] == "bind":
                _need(mount["RW"] is False and mount["Source"] in plan["files"])


def check(updater, container):
    """Inspect a 2.1.26 adoption journal, never calling a mutating updater entry point."""
    stage = "contract"
    try:
        u = SimpleNamespace(**updater) if isinstance(updater, dict) else updater
        _need(u.OPERATION == OPERATION and u.legacy.FAILURE_HANDLER is None
              and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", container))
        stage = "maintenance"
        u.no_pending()
        stage = "container"
        info = u.legacy.inspect(container)
        _need(re.fullmatch("[0-9a-f]{64}", info["Id"]))
        _live(info)
        stage = "journal"
        path, j = _journal(u, info)
        stage = "application"
        _need(u.selected(j)["Id"] == info["Id"])
        _image(u, j, info)
        stage = "proxy_journal" if j["proxy"]["kind"] == "nginx" else "proxy_successor"
        successor = _proxy(u, j)
        stage = "backup_configuration"
        _backup(u, j, successor, info)
        stage = "original_inputs"
        u.unchanged(j)
        stage = "runtime"
        _runtime(u, j, info)
        stage = "models"
        probe = u.legacy.app_probe(info)
        _need(probe["version"] == VERSION and (probe["uid"], probe["gid"]) == (10001, 10001)
              and probe["public_origin"] == j["public_origin"]
              and len(probe["models"]) == 30 and _digest(probe["models"]) == MODELS_SHA)
        stage = "recheck"
        current = u.selected(j)
        _need(u.private(path) == j and current["Id"] == info["Id"] and _proxy(u, j) == successor)
        _live(current)
        _backup(u, j, successor, current)
        u.unchanged(j)
        u.no_pending()
        return dict(status="matched", version=VERSION, installation="adopted-bot",
                    proxy="nginx", original_compose_files=len(j["context"]["compose_files"]),
                    managed_overlays=1, python_models=len(probe["models"]),
                    proxy_binding="successor" if successor else "journal",
                    host_backup=successor is not None,
                    backup_configuration="matched" if successor else "absent", runtime="matched")
    except Exception:
        pass
    # Outside the handler so a transport error containing private operator data
    # cannot survive as __context__ on the public exception.
    raise Blocked(stage)


def _self_test():
    """Run selected, verified original M57b readers on an in-memory Linux fixture."""
    import ast
    from copy import deepcopy
    import stat
    from zipfile import ZipFile

    base = Path(__file__).absolute().parents[3] / "candidates/pauk-0.12.113-m57b-test.zip"
    _need(base.resolve(strict=True) == base and _sha(base.read_bytes()) == BASE_SHA)
    support = "distribution/0.12.113/support/commerce_"
    with ZipFile(base) as archive:
        src = {key: archive.read(support + key + ".py") for key in
               ["legacy", "runtime", "proxy", "proxy_successor", "adopted_boot"]}
        src["updater"] = archive.read("tools/commerce-update.py")
        manifest = json.loads(archive.read("distribution/0.12.113/commerce-bot/source-manifest.json"))
        models = {n.rsplit("/", 1)[1]: row["sha256"] for n, row in manifest["files"].items()
                  if n.startswith("app/models/") and n.endswith(".py")}
    _need(manifest["version"] == VERSION and _digest(manifest) == M57B_SOURCE
          and _digest(models) == MODELS_SHA and _sha(src["runtime"]) == RUNTIME_SHA)

    # The virtual paths never touch host paths, including /etc and /var.
    disk = {}
    file_modes = {}

    class Virtual(PurePosixPath):
        def stat(self):
            if str(self) in disk:
                return SimpleNamespace(st_mode=stat.S_IFREG | file_modes.get(str(self), 0o600), st_uid=0, st_gid=0)
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0)

        lstat = stat

        def exists(self):
            return str(self) in disk or any(name.startswith(str(self) + "/") for name in disk)

        def resolve(self):
            return self

        def iterdir(self):
            raise AssertionError("Unexpected filesystem operation")

    def read(path, limit=None):
        data = disk[str(path)]
        _need(limit is None or len(data) <= limit)
        return data

    fake_os = SimpleNamespace(path=SimpleNamespace(lexists=lambda path: str(path) in disk))
    safety = SimpleNamespace(sha=lambda p: _sha(read(p)), read_file=read, safe_parents=lambda _: None)

    def readers(key, functions, constants=()):
        """Only compile the named readers from the pinned archive, never its CLI."""
        tree = ast.parse(src[key])
        selected = []
        for item in tree.body:
            if isinstance(item, ast.FunctionDef) and item.name in functions:
                selected.append(item)
            if isinstance(item, ast.Assign) and getattr(item.targets[0], "id", "") in constants:
                selected.append(item)
            if key == "adopted_boot" and isinstance(item, ast.ClassDef) and item.name == "Boot":
                item.body = [f for f in item.body if isinstance(f, ast.FunctionDef) and f.name in {"__init__", "verify"}]
                selected.append(item)
        module = SimpleNamespace(Path=Virtual, hashlib=hashlib, json=json, os=fake_os, stat=stat, re=re)
        exec(compile(ast.Module(body=selected, type_ignores=[]), key, "exec"), vars(module))
        return module

    legacy = readers("legacy", {"file_record", "environment", "env_digest", "check_files", "no_other_writers",
                                "proxy_binding"},
                     {"FAILURE_HANDLER"})
    proxy = readers("proxy_successor", {"binding"})
    runtime = readers("runtime", {"digest", "object_record", "validate", "labels", "owned", "parents"},
                      {"HOST_FIELDS", "LABEL"})
    boot = readers("adopted_boot", {"unit_name"}, {"STATE_ROOT", "UNIT_ROOT", "CODE_ROOT"})
    u = readers("updater", {"no_pending", "private", "selected", "unchanged", "boot_service"},
                {"PENDING", "JOURNALS", "BACKUP_CONFIG", "BACKUP_CODE", "GUARDED_BACKUP", "OPERATION"})
    u.legacy, u.proxy_successor, u.runtime, u.startup, u.safety = legacy, proxy, runtime, boot, safety

    u.proxy = readers("proxy", {"patch"}, {"MARKER"})

    nonce, project = "a"*48, "fixture"
    unit = boot.unit_name(project)
    roles = {"bot": "b"*64, "postgres": "d"*64, "redis": "e"*64, "fixture-api": "f"*64}
    root = Virtual("/fixture")
    layers = [str(root / f"layer{i}.yml") for i in range(16)]
    overlay = root / ".pauk-managed-updates" / nonce / "overlay.json"
    rollback = overlay.with_name("rollback_overlay.json")
    journal = u.JOURNALS / nonce / "journal.json"
    plan = boot.STATE_ROOT / unit.removesuffix(".service") / (nonce + ".json")
    code, service = boot.CODE_ROOT / RUNTIME_SHA / "runtime.py", boot.UNIT_ROOT / unit
    site, pointer = "/fixture/nginx-site", "/fixture/receipt"
    backup_dir = "/fixture/backups"
    path = "/fixture/volumes/files/_data"
    version = _sha(b"historical image sources")
    server = "https://shop.fixture.invalid"

    def put(name, value):
        disk[str(name)] = value if isinstance(value, bytes) else json.dumps(value, sort_keys=True).encode()

    def record(name):
        return legacy.file_record(Virtual(name), safety)

    for name in [*layers, root / ".env", overlay, rollback, service, site]:
        put(name, str(name).encode())
    put(code, src["runtime"])
    # No backup executable is read or executed in the fixture.
    put(u.BACKUP_CODE, b"simulated backup guard")
    u.GUARDED_BACKUP = _sha(read(u.BACKUP_CODE))
    put(u.BACKUP_CONFIG, dict(root=backup_dir, project_root=str(root), bot=roles["bot"], database=roles["postgres"],
                              configuration_paths=[site, str(code), str(service), str(plan)]))
    containers = {}
    for key, identifier in roles.items():
        labels = {"com.docker.compose.project": project, "com.docker.compose.service": key}
        containers[identifier] = dict(Id=identifier, Image="sha256:" + _sha(key.encode()), Name="/" + key,
                                       State={"Running": True}, HostConfig={}, Config={"Labels": labels, "Env": []},
                                       Mounts=[])
    info = containers[roles["bot"]]
    marker = "F" * 54
    info["Config"].update(User="10001:10001", Env=["WEB_PROXY_SECRET="+marker, "PUBLIC_BASE_URL="+server])
    info["NetworkSettings"] = dict(Ports={"8088/tcp": [dict(HostIp="127.0.0.1", HostPort="8088")]})
    extra = str(root / "fixture.py")
    put(extra, b"synthetic read-only file")
    containers[roles["fixture-api"]]["Mounts"] = [dict(Type="bind", Destination="/fixture/fixture.py",
                                                      RW=False, Source=extra)]
    info["Config"]["Labels"].update({
        "org.pauk.commerce-update": nonce, "com.docker.compose.project.working_dir": str(root),
        "com.docker.compose.project.config_files": ",".join(layers + [str(overlay)])})
    info["HostConfig"].update(ReadonlyRootfs=True, CapDrop=["ALL"], SecurityOpt=["no-new-privileges:true"])
    info["Mounts"] = [dict(Destination="/app/backups", Type="volume", Name="files", RW=True, Source=path)]
    image = {"Id": info["Image"], "Config": {"User": "10001:10001", "Labels": {"org.pauk.source-manifest": version}}}
    ids = {"com.docker.compose.project": project}
    objects = {"container": list(containers.values()), "network": [dict(Id="net", Name="network", Labels=ids)],
               "volume": [dict(Name="files", Mountpoint=path, Driver="local", Labels=ids)]}
    runtime.objects = lambda _, kind: objects[kind]
    runtime.file_record = record
    legacy.inspect = lambda name, kind=None: image if kind == "image" and name == image["Id"] else containers[name]
    probe = dict(version=VERSION, uid=10001, gid=10001, models=models, public_origin=server)
    legacy.app_probe = lambda _: probe

    def fake_run(*args):
        if args[:2] == ("docker", "ps"):
            return roles["bot"].encode()
        if args[0] == "systemctl" and args[1] in {"is-enabled", "is-active"} and args[2] == "--quiet":
            _need(args[3] in {unit, "nginx.service"})
            return b""
        if args == ("systemctl", "show", "nginx.service", "-p", "MainPID", "--value"):
            return b"1234"
        if args == ("nginx", "-T"):
            return ("# configuration file " + nginx_include + ":\n").encode()
        raise AssertionError("Unexpected command")

    u.run = legacy.run = fake_run
    ctx = dict(workdir=str(root), project=project, service="bot", compose_files=layers,
               files={name: record(name) for name in [*layers, str(root / ".env")]})
    state = dict(schema=1, purpose="pauk-commerce-installed-runtime-v1", version=VERSION, ownership="adopted-bot",
                 nonce=nonce, project=project, services=roles,
                 files={**ctx["files"], str(overlay): record(overlay), str(code): record(code), extra: record(extra)}, objects={})
    for kind, sequence in objects.items():
        state["objects"][kind] = {obj["Id" if kind == "container" else "Name"]: runtime.object_record(obj, kind)
                                  for obj in sequence}
    put(plan, state)
    receipt = dict(schema=1, operation="pauk-caddy-to-nginx", status="complete", update_nonce=nonce, nonce="f"*48,
                   candidate_image=info["Image"], proxy=dict(kind="nginx", path=site, after_sha256=safety.sha(site),
                                                           after=record(site)),
                   backup_config=record(u.BACKUP_CONFIG))
    put(pointer, receipt)
    j = dict(schema=1, nonce=nonce, operation=OPERATION, phase="ready", journal=str(journal), context=ctx,
             old_version="2.1.25", old_image="sha256:" + "1"*64, old_container="9"*64, candidate_image=info["Image"],
             source_sha256=version, proxy={"kind": "caddy"}, proxy_secret=marker,
             proxy_successor=dict(path=pointer, sha256=safety.sha(pointer)), public_origin=server,
             explicit_environment={"PUBLIC_BASE_URL": server}, volume=dict(name="files", root=path),
             database=dict(container_id=roles["postgres"], image_id=containers[roles["postgres"]]["Image"],
                           environment_sha256=legacy.env_digest({})),
             backup=dict(root=backup_dir, config=record(u.BACKUP_CONFIG)),
             overlay=str(overlay), overlay_sha256=safety.sha(overlay),
             rollback_overlay=str(rollback), rollback_overlay_sha256=safety.sha(rollback),
             boot=dict(unit=unit, unit_path=str(service), unit_sha256=safety.sha(service),
                       plan_path=str(plan), plan_sha256=safety.sha(plan), code_path=str(code), code_sha256=RUNTIME_SHA))
    put(journal, j)
    original = deepcopy(disk)
    summary = check(u, roles["bot"])
    _need(summary["status"] == "matched" and summary["original_compose_files"] == 16 and disk == original
          and summary["proxy_binding"] == "successor" and summary["host_backup"] is True
          and summary["backup_configuration"] == "matched")
    rejections = 0

    def refused(stage):
        nonlocal rejections
        before = deepcopy(disk)
        try:
            check(u, roles["bot"])
        except Blocked as error:
            _need(str(error) == stage and error.__context__ is None and disk == before)
            rejections += 1
        else:
            raise AssertionError("Expected refusal at " + stage)
        disk.clear()
        disk.update(original)

    for field, value in [("operation", "other"), ("phase", "prepared"), ("nonce", "0"*48),
                         ("journal", "/other"), ("old_version", VERSION)]:
        put(journal, {**j, field: value})
        refused("journal")
    put(u.PENDING, {})
    refused("maintenance")
    put(journal, {**j, "source_sha256": "0"*64})
    refused("application")
    put(journal, {**j, "proxy_successor": None})
    refused("proxy_successor")
    put(site, b"changed")
    refused("proxy_successor")
    for field, value in [("status", "pending"), ("update_nonce", "0"*48), ("candidate_image", "other")]:
        put(pointer, {**receipt, field: value})
        put(journal, {**j, "proxy_successor": dict(path=pointer, sha256=safety.sha(pointer))})
        refused("proxy_successor")
    for name, stage in [(u.BACKUP_CONFIG, "backup_configuration"), (u.BACKUP_CODE, "backup_configuration"),
                        (layers[0], "original_inputs"), (overlay, "original_inputs"), (code, "runtime"),
                        (service, "runtime"), (plan, "runtime")]:
        put(name, b"changed")
        refused(stage)
    for field, value in [("version", "2.1.27"), ("ownership", "installation"), ("nonce", "0"*48)]:
        put(plan, {**state, field: value})
        put(journal, {**j, "boot": {**j["boot"], "plan_sha256": safety.sha(plan)}})
        refused("runtime")
    redis = containers[roles["redis"]]
    redis["State"]["Running"] = False
    refused("runtime")
    redis["State"]["Running"] = True
    redis["Config"]["Env"] = ["DRIFT=1"]
    refused("runtime")
    redis["Config"]["Env"] = []
    probe["version"] = "2.1.27"
    refused("models")
    probe["version"] = VERSION
    probe["models"] = {**models, "__init__.py": "0"*64}
    refused("models")
    probe["models"] = models
    before_probe = legacy.app_probe
    before_exists = fake_os.path.lexists

    def maintenance_begins(_):
        fake_os.path.lexists = lambda name: name == u.PENDING or before_exists(name)
        return probe

    legacy.app_probe = maintenance_begins
    refused("recheck")
    legacy.app_probe = before_probe
    fake_os.path.lexists = before_exists
    _need(check(u, roles["bot"]) == summary and disk == original)
    put(journal, {**j, "backup": None})
    refused("proxy_successor")
    put(journal, {k: v for k, v in j.items() if k != "proxy_successor"})
    refused("proxy_successor")
    owner_rejections = rejections

    # As in lab19/adopt59.py, an existing Nginx site is adopted directly.
    # An app backup volume exists; the separately guarded host backup does not.
    for name in [u.BACKUP_CONFIG, u.BACKUP_CODE, pointer]:
        del disk[str(name)]
    nginx_include = site
    file_modes[site] = 0o640
    before, after = journal.parent / "proxy-original", journal.parent / "proxy-new"
    put(before, b"location / {\n  proxy_pass http://127.0.0.1:8088;\n}\n")
    put(after, u.proxy.patch(read(before).decode(), "nginx", marker).encode())
    put(site, read(after))
    config = dict(kind="nginx", path=site, gid=0, before=record(before), after_sha256=safety.sha(after))
    direct = {**j, "source_sha256": M57B_SOURCE, "proxy": config, "backup": None}
    del direct["proxy_successor"]
    image_labels = image["Config"]["Labels"]
    image_labels.update({"org.pauk.source-manifest": M57B_SOURCE, "org.opencontainers.image.version": VERSION})
    put(journal, direct)
    original = deepcopy(disk)
    second = check(vars(u), roles["bot"])
    _need(second == {**summary, "proxy_binding": "journal", "host_backup": False,
                     "backup_configuration": "absent"} and disk == original)
    for value in (None, j["proxy_successor"]):
        put(journal, {**direct, "proxy_successor": value})
        refused("proxy_journal")
    for value in (j["backup"], {}, False):
        put(journal, {**direct, "backup": value})
        refused("backup_configuration")
    for name in [u.BACKUP_CODE, u.BACKUP_CONFIG]:
        put(name, b"unrelated file")
        refused("backup_configuration")
    for name in [site, before, after]:
        put(name, b"changed")
        refused("proxy_journal")
    put(after, read(after).replace(marker.encode(), b"X"*54))
    put(site, read(after))
    put(journal, {**direct, "proxy": {**config, "after_sha256": safety.sha(after)}})
    refused("proxy_journal")
    file_modes[site] = 0o644
    refused("proxy_journal")
    file_modes[site] = 0o640
    nginx_include = "/somewhere/else"
    refused("proxy_journal")
    nginx_include = site
    image_labels["org.pauk.source-manifest"] = version
    put(journal, {**direct, "source_sha256": version})
    refused("application")
    image_labels["org.pauk.source-manifest"] = M57B_SOURCE
    image_labels["org.opencontainers.image.version"] = "2.1.25"
    refused("application")
    image_labels["org.opencontainers.image.version"] = VERSION
    port = info["NetworkSettings"]["Ports"]["8088/tcp"][0]
    port["HostIp"] = "0.0.0.0"
    refused("application")
    port["HostIp"] = "127.0.0.1"
    for name, stage in [(rollback, "original_inputs"), (root / ".env", "original_inputs"),
                        (plan, "runtime"), (extra, "runtime")]:
        put(name, b"changed")
        refused(stage)
    peer = containers[roles["fixture-api"]]
    peer["State"]["Paused"] = True
    refused("runtime")
    del peer["State"]["Paused"]
    redis["State"]["Health"] = {"Status": "starting"}
    refused("runtime")
    del redis["State"]["Health"]
    _need(check(u, roles["bot"]) == second and disk == original)
    print(json.dumps(dict(synthetic=True, successor=summary, journal=second, refusals=rejections,
                          successor_refusals=owner_rejections, journal_refusals=rejections-owner_rejections,
                          fixture_writes_by_check=0)))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", required=True)
    parser.parse_args()
    _self_test()
