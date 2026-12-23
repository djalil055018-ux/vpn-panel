"""Verified M57b readers and narrowly scoped M62b Compose changes for adopted bots."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
from copy import deepcopy

OLD = "2.1.26"
NEW = "2.1.28"
REV = "org.pauk.commerce-revision"
ANCHOR = "org.pauk.commerce-update"
MANIFEST = "45347375483b341cf0024cfc0ff172f67533254954000ac19add25f5755bbe0d"
MODELS = "c11a22b00808af5446692320b538c1b554a88860cbe49b5824085210b417e08b"
PAYLOAD = "91ff18e900b4f38bf51e4bdc44793854bc8456a11d7c9ca04eefa45eb31d0979"
PAYLOAD_FILES = 144
# Immutable M57b release, including the transitive imports of the updater.
PINS = {
    "distribution/0.12.113/support/postgres_reference.py": "f1698719a359b76acc6aa7a48a21463ceac7f32f04c1845fb798180757cc30de",
    "tools/commerce-update.py": "e8e3385cada8d39a43f9728b05551a5c458082ffb25c1c7308e142bb959a2a5d",
    "tools/commerce.py": "dd1fb510bb9b4081e9d0417b78ea32ee44b4a7fcbbb0e3b27c0bfdca9915c451",
    "tools/0113-update.py": "7301bdb6aea1d7d99632bd2e1d5d50351f46e66d3076dde351e5f345837d27e5",
    "distribution/0.12.113/support/commerce_legacy.py": "5454e433b0b5484f4f76734fa3e56dc526f4a97655c850a2cd0900fcbc01dfe4",
    "distribution/0.12.113/support/commerce_volume.py": "32e5f01a1817d22287779038e0d42d342f34b915cd7dfef045d5c3102136dfce",
    "distribution/0.12.113/support/commerce_proxy.py": "70b77fbc64c34b9d0fed32b074afb70ba8116b3e5d90feeac1365d8e0adc2d3f",
    "distribution/0.12.113/support/native_postgres_backup.py": "454d43704143643ba87924048800a968332c268fbc72904f989a4364ca4b17ef",
    "distribution/0.12.113/support/commerce_runtime.py": "8195c667a5141ef5bacf3cfbe57c533d884615da9a518ce12e2567c3b62e1bbe",
    "distribution/0.12.113/support/commerce_adopted_boot.py": "6c6579658bdad37e5067dbec3ad7413123ad939d8ccd05d24272a596b95e96a8",
    "distribution/0.12.113/support/commerce_proxy_successor.py": "e597dd98eefe0fa4cacbe551078065dbbdb9e5029605339b70c1904ad3095029",
    "distribution/0.12.113/support/commerce_config.py": "8322303fe7ea2d5f256941149d0ef6e72e5b33432e91c847b981088b7da691b9",
    "distribution/0.12.113/support/commerce_native_config.py": "2889670b38a3f48c4c47fc54f403ccd7649460aab06bee685dabc3af0c7bcdec",
    "distribution/0.12.113/support/commerce_tls.py": "e52da5b6421238168db1b0c9d5872f61360ee598f803a80d7c07838fc964d77a",
}


class Refused(RuntimeError):
    """Only constant stage names may be shown to an operator."""


def need(ok, stage):
    if not ok:
        raise Refused(stage)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def readers(root):
    root = Path(root)
    need(sys.flags.isolated and os.geteuid() == 0 and not sys.flags.optimize, "interpreter")
    need(root.is_absolute() and root.resolve(strict=True) == root, "release_root")
    for rel, expected in PINS.items():
        p = root / rel
        for parent in p.parents:
            st = parent.lstat()
            need(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022, "reader_directory")
        st = p.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not st.st_uid
             and not st.st_mode & 0o022 and st.st_size < 1_000_000
             and hashlib.sha256(p.read_bytes()).hexdigest() == expected, "reader_pin")
        need(not os.path.lexists(p.parent / "__pycache__"), "bytecode_cache")
    path = root / "tools/commerce-update.py"
    spec = importlib.util.spec_from_file_location("adopted_m57b", path)
    u = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(u)
    u.legacy.FAILURE_HANDLER = None
    need(u.OPERATION == "pauk-commerce-update-2.1.26", "reader_version")
    return u


# Does not start an application, mount customer data or access any network.
CHECK_IMAGE = """
from pathlib import Path
import hashlib,json,os
root=Path('/app')
files={}
for name in ['app','assets','VERSION','requirements.lock']:
 p=root/name
 for f in (p.rglob('*') if p.is_dir() else [p]):
  assert not f.is_symlink()
  if f.is_file():files[f.relative_to(root).as_posix()]=hashlib.sha256(f.read_bytes()).hexdigest()
print(json.dumps([os.getuid(),os.getgid(),len(files),hashlib.sha256(json.dumps(files,sort_keys=True,separators=(',',':')).encode()).hexdigest()]))
"""


def image(u, identifier, *, probe=True):
    need(re.fullmatch(r"sha256:[a-f0-9]{64}", identifier), "image_id")
    obj = u.legacy.inspect(identifier, "image")
    cfg = obj["Config"]
    labels = cfg.get("Labels") or {}
    need(obj["Id"] == identifier and cfg["User"] == "10001:10001"
         and cfg["Cmd"] == ["python", "-m", "app.main"] and not cfg.get("Entrypoint")
         and cfg["WorkingDir"] == "/app" and labels.get("org.pauk.source-manifest") == MANIFEST
         and labels.get("org.opencontainers.image.version") == NEW, "image_contract")
    if probe:
        result = u.run("docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
                       "--cap-drop=ALL", "--security-opt=no-new-privileges", "--entrypoint=python",
                       identifier, "-I", "-B", "-c", CHECK_IMAGE)
        need(json.loads(result) == [10001, 10001, PAYLOAD_FILES, PAYLOAD], "image_payload")
    return obj


def anchor(u, nonce):
    need(re.fullmatch(r"[a-f0-9]{48}", nonce), "adoption_id")
    path = u.JOURNALS / nonce / "journal.json"
    j = u.private(path)
    need(j["nonce"] == nonce and j["journal"] == str(path) and j["context"]["service"] == "bot"
         and j["operation"] == u.OPERATION, "adoption_journal")
    return j


def plan_path(j):
    return Path(j["boot"]["plan_path"])


def revision_path(j, rid):
    need(re.fullmatch("[a-f0-9]{48}", rid) and rid != j["nonce"], "revision_id")
    return Path(j["context"]["workdir"]) / ".pauk-managed-updates" / rid / "overlay.json"


def overlay(j, r):
    return {"services": {"bot": {"image": r["image"], "labels": {REV: r["id"]}}}}


def compose(u, j, r, *args, new=True):
    chain = [*u.legacy.compose_args(j["context"]), "-f", j["overlay"]]
    if new:
        path = revision_path(j, r["id"])
        need(u.private(path) == overlay(j, r) and u.safety.sha(path) == r["overlay_sha256"], "overlay")
        chain.extend(("-f", str(path)))
    return u.run(*chain, *args, timeout=180)


def render(u, j, r):
    old, new = (json.loads(compose(u, j, r, "config", "--format", "json", new=v))
                for v in (False, True))
    service = old["services"]["bot"]
    need(REV not in service["labels"] and service["labels"][ANCHOR] == j["nonce"]
         and service["image"] == j["candidate_image"], "compose_base")
    service["image"] = r["image"]
    service["labels"][REV] = r["id"]
    need(old == new, "compose_change")
    return digest(new)


def bot(u, j, r):
    rows = [o for o in u.runtime.objects(j["context"]["project"], "container")
            if o["Config"]["Labels"].get("com.docker.compose.service") == "bot"]
    need(len(rows) == 1, "unique_bot")
    obj = rows[0]
    labels = obj["Config"]["Labels"]
    need(labels.get(ANCHOR) == j["nonce"] and obj["Name"] == r["name"], "bot_owner")
    current = obj["Image"] == r["image"]
    if current:
        need(labels.get(REV) == r["id"], "bot_revision")
    else:
        need(obj["Image"] == j["candidate_image"] and REV not in labels, "old_bot")
    return obj, current


def bot_contract(u, obj):
    cfg = deepcopy(obj["Config"])
    host = obj["HostConfig"]
    labels = cfg["Labels"]
    need(cfg["User"] == "10001:10001" and host["ReadonlyRootfs"] and not host["Privileged"]
         and "ALL" in (host["CapDrop"] or [])
         and any(v.split(":")[0] == "no-new-privileges" for v in host["SecurityOpt"]), "isolation")
    # Image ID, default hostname and generated Compose labels are deployment details.
    # All actual environment values (including credentials) remain bound by digest.
    if cfg["Hostname"] == obj["Id"][:12]:
        cfg["Hostname"] = ""
    cfg.pop("Image")
    for key in (REV, "com.docker.compose.config-hash", "com.docker.compose.image",
                "com.docker.compose.replace", "com.docker.compose.project.config_files",
                "com.docker.compose.version", "org.pauk.source-manifest", "org.opencontainers.image.version"):
        labels.pop(key, None)
    cfg["Env"] = sorted(cfg["Env"])
    host_fields = (*u.runtime.HOST_FIELDS, "RestartPolicy", "LogConfig", "Memory", "NanoCpus")
    return {"configuration": digest(cfg), "host": digest({k: host.get(k) for k in host_fields}),
            "mounts": u.runtime.object_record(obj, "container")["mounts_sha256"]}


def dependencies(u, plan):
    started = {}
    for key, identifier in plan["services"].items():
        if key == "bot":
            continue
        service = u.legacy.inspect(identifier)
        state = service["State"]
        need(service["Id"] == identifier and state["Running"] and not state["Paused"]
             and not state["Restarting"] and state.get("Health", {}).get("Status", "healthy") == "healthy",
             "dependency")
        started[key] = state["StartedAt"]
    return started


def same_plan(before, after, j, r, new):
    a, b = deepcopy(before), deepcopy(after)
    need(a.pop("version") == OLD and b.pop("version") == (NEW if new else OLD), "boot_version")
    for item in (a, b):
        item["objects"]["container"].pop(item["services"].pop("bot"))
    if new:
        path = str(revision_path(j, r["id"]))
        need(path not in a["files"] and b["files"].pop(path)["sha256"] == r["overlay_sha256"], "boot_overlay")
    need(a == b, "boot_scope")


def assert_live(u, j, obj, new):
    version = NEW if new else OLD
    u.run("systemctl", "is-active", "--quiet", j["boot"]["unit"])
    u.run("systemctl", "is-active", "--quiet", "nginx.service")
    u.runtime.health(version)
    probe = u.legacy.app_probe(obj)
    need(probe["version"] == version and probe["public_origin"] == j["public_origin"]
         and (probe["uid"], probe["gid"]) == (10001, 10001), "application")
    if new:
        need(digest(probe["models"]) == MODELS, "model_contract")
