#!/usr/bin/env python3
"""Install an independent PAUK commerce service with private local PG/Redis.

Configuration and pairing secrets stay outside the source checkout and image.
This entry never reuses an unowned Docker project or deletes data volumes.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "distribution/0.12.113/commerce-bot"
PKG = Path("/opt/pauk-commerce")
ENV = Path("/etc/pauk-commerce")
STATE_DIR = Path("/var/lib/pauk-commerce")
STATE = STATE_DIR / "installation.json"
SITE = Path("/etc/nginx/sites-available/pauk-commerce")
ENABLED = Path("/etc/nginx/sites-enabled/pauk-commerce")
PROJECT = "pauk-commerce"
RUNTIME_CODE = Path('/usr/local/libexec/pauk-commerce/runtime.py')
RUNTIME_STATE = ENV / 'runtime.json'
RUNTIME_UNIT = Path('/etc/systemd/system/pauk-commerce.service')


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


safety = module("web_update_safety", ROOT / "tools/0113-update.py")
config = module("commerce_config", ROOT / "distribution/0.12.113/support/commerce_config.py")
native_config = module('commerce_native_config',ROOT/'distribution/0.12.113/support/commerce_native_config.py')
tls = module('commerce_tls',ROOT/'distribution/0.12.113/support/commerce_tls.py')


def run(*args, timeout=60, **kwargs):
    result = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    if result.returncode:
        # Keep useful diagnostics locally, never echo raw errors/credentials.
        # Ubuntu can ship /var/log as root:syslog0775. Keep diagnostics in
        # this installer's protected state instead of weakening that parent or
        # masking the original error while trying to create a private log.
        # A first apt/Docker failure precedes the ownership journal. Creating
        # STATE_DIR here would cause the next prepare to reject its own log.
        folder = (STATE_DIR / "logs" if os.path.lexists(STATE_DIR)
                  else STATE_DIR.with_name(STATE_DIR.name + "-setup-logs"))
        safety.safe_parents(folder)
        folder.mkdir(mode=0o700, exist_ok=True)
        raw = (result.stdout + result.stderr)[-65536:]
        try:
            for key, value in read_env().items():
                if len(value) > 6 and any(word in key for word in ["TOKEN", "PASSWORD", "SECRET", "KEY", "DATABASE_URL", "REDIS_URL"]):
                    raw = raw.replace(value.encode(), b"[private value]")
        except (OSError, RuntimeError, ValueError):
            pass
        fd = os.open(folder / "install.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "ab") as log:
            info = os.fstat(log.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
                raise RuntimeError("Unsafe private installer log")
            log.write(Path(args[0]).name.encode() + b" failed\n" + raw + b"\n")
        raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode}); see the private {folder / 'install.log'}")
    return result.stdout


def private_json(path):
    raw = safety.read_file(path)
    if stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise RuntimeError("Private JSON configuration must have mode0600")
    return json.loads(raw)


def source_digest(source=SOURCE):
    data = json.loads((source / "source-manifest.json").read_bytes())
    actual = {}
    for path in sorted(source.rglob("*")):
        rel = path.relative_to(source)
        if "__pycache__" in rel.parts or path.suffix == ".pyc":
            continue
        if any(part.startswith(".env") or part in {"backups", "data", ".git"} for part in rel.parts):
            raise RuntimeError("Private/data files must never enter the commerce source bundle")
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise RuntimeError("Unsafe commerce source")
        if path.is_file() and rel.as_posix() != "source-manifest.json":
            raw = path.read_bytes()
            actual[path.relative_to(source).as_posix()] = {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if data.get("version") != "2.1.28" or data.get("files") != actual:
        raise RuntimeError("Commerce source differs from its release manifest")
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def own_project(nonce):
    # Name collisions without Compose labels must not be silently adopted.
    for kind, names in [("volume", [PROJECT + "_" + suffix for suffix in ["postgres-data", "redis-data", "bot-backups"]]),
                        ("network", [PROJECT + "_" + suffix for suffix in ["private", "egress"]]),
                        ("container", [PROJECT + "-" + suffix + "-1" for suffix in ["bot", "postgres", "redis"]])]:
        for name in names:
            argv = ["docker", "inspect", name] if kind == "container" else ["docker", kind, "inspect", name]
            result = subprocess.run(argv, capture_output=True, timeout=15)
            if result.returncode == 0:
                item = json.loads(result.stdout)[0]
                labels = item["Config"].get("Labels", {}) if kind == "container" else item.get("Labels", {})
                if (labels or {}).get("org.pauk.installation") != nonce:
                    raise RuntimeError("A reserved Docker resource name is already owned by another installation")
    containers = run("docker", "ps", "-a", "-q", "--filter", "label=com.docker.compose.project=" + PROJECT).decode().split()
    for identifier in containers:
        item = json.loads(run("docker", "inspect", identifier))[0]
        if item["Config"]["Labels"].get("org.pauk.installation") != nonce:
            raise RuntimeError("Existing Docker container belongs to another installation")
    volumes = run("docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project=" + PROJECT).decode().split()
    for name in volumes:
        item = json.loads(run("docker", "volume", "inspect", name))[0]
        if item.get("Labels", {}).get("org.pauk.installation") != nonce:
            raise RuntimeError("Existing Docker volume belongs to another installation")
    networks = run("docker", "network", "ls", "-q", "--filter", "label=com.docker.compose.project=" + PROJECT).decode().split()
    for identifier in networks:
        item = json.loads(run("docker", "network", "inspect", identifier))[0]
        if item.get("Labels", {}).get("org.pauk.installation") != nonce:
            raise RuntimeError("Existing Docker network belongs to another installation")


def compose(state, *args, timeout=120):
    own_project(state["nonce"])
    return run("docker", "compose", "--env-file", str(ENV / "commerce.env"), "-p", PROJECT,
               "-f", str(PKG / "compose.json"), *args, timeout=timeout)


def read_env():
    return parse_env(safety.read_file(ENV / "commerce.env"))


def parse_env(contents):
    result = {}
    for line in contents.decode().removesuffix("\n").split("\n"):
        key, equal, value = line.partition("=")
        if not equal or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,79}", key) or key in result:
            raise RuntimeError("Invalid saved commerce environment")
        result[key] = value
    return result


def saved_environment(state, values):
    """Check a retry before enabling Docker and again before using the file."""
    path = ENV / "commerce.env"
    first_write = state["phase"] == "preparing" and "environment_sha256" not in state
    if not os.path.lexists(path):
        if first_write:
            return None
        raise RuntimeError("Existing generated credentials are missing; no replacement passwords generated")
    contents = safety.read_file(path)
    if stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise RuntimeError("Saved commerce environment must have mode 0600")
    if not first_write and hashlib.sha256(contents).hexdigest() != state.get("environment_sha256"):
        raise RuntimeError("Saved environment changed during preparation")
    env = parse_env(contents)
    if first_write:
        # A previous invocation may have persisted the new file just before
        # recording its hash. Never accept a partial set of secrets.
        original = dict(values)
        for key in (config.GENERATED | config.PAIRED) - values.keys():
            if not re.fullmatch(r"[a-zA-Z0-9_-]{64}", env.get(key, "")):
                raise RuntimeError("Incomplete initial commerce environment; existing files preserved")
            original[key] = env[key]
        if config.env_bytes(config.environment(original)) != contents:
            raise RuntimeError("Initial commerce environment does not match the saved settings")
    return env


def save(state, phase):
    state["phase"] = phase
    safety.atomic_json(STATE, state)


def compose_version():
    result = subprocess.run(["docker", "compose", "version", "--short"],
                            capture_output=True, timeout=30)
    if result.returncode:
        return None
    version = result.stdout.decode("ascii", "replace").strip()
    match = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.\d+)?(?:[-+~][a-zA-Z0-9.+~-]+)?", version)
    if not match:
        raise RuntimeError("Cannot determine the installed Docker Compose version")
    return tuple(map(int, match.groups()))


def install_dependencies():
    packages = [name for name in ("nginx", "certbot", "openssl") if not shutil.which(name)]
    docker = shutil.which("docker")
    version = None
    if not docker:
        packages.extend(["docker.io", "docker-compose-v2"])
    else:
        version = compose_version()
        if version is None:
            distro = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Status}", "docker.io"],
                                    capture_output=True, timeout=20)
            if (distro.returncode or distro.stdout.strip() != b"installed"
                    or Path(docker).resolve() != Path("/usr/bin/docker")):
                raise RuntimeError("Install the Compose plugin for your Docker distribution and retry. "
                                   "The existing Docker installation was preserved.")
            packages.append("docker-compose-v2")
        elif version < (2, 30):
            raise RuntimeError("Upgrade Docker Compose to 2.30 or newer and retry")
    if packages:
        print("Installing signed Ubuntu prerequisites...", flush=True)
        run("apt-get", "update", timeout=300)
        run("apt-get", "install", "-y", "--no-install-recommends", "--no-remove", "--no-upgrade",
            "ca-certificates", *packages, timeout=600,
            env=os.environ | {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "l"})
        version = compose_version()
    if version is None or version < (2, 30):
        raise RuntimeError("Docker Compose 2.30 or newer is required for literal private environment values")
    run("systemctl", "enable", "--now", "docker")


def dependencies():
    release = Path("/etc/os-release").read_text()
    if 'ID=ubuntu' not in release or 'VERSION_ID="24.04"' not in release:
        raise RuntimeError("The commerce installer currently supports Ubuntu 24.04 amd64")
    if os.uname().machine != "x86_64":
        raise RuntimeError("The commerce image requires amd64")
    install_dependencies()


def prepare(args):
    if args.config.resolve().is_relative_to(ROOT):
        raise RuntimeError("Keep private merchant configuration outside the source checkout")
    input_values=private_json(args.config)
    if getattr(args, 'native_config', None):
        if args.native_config.resolve().is_relative_to(ROOT):raise RuntimeError('Keep the native operator credential outside the source checkout')
        input_values=native_config.merge(input_values,private_json(args.native_config))
    values = config.validate_input(input_values)
    desired = hashlib.sha256(config.env_bytes(values)).hexdigest()
    digest = source_digest()
    if STATE.exists():
        state = private_json(STATE)
        require_release(state)
        if state.get("input_sha256") != desired or state.get("source_sha256") != digest:
            raise RuntimeError("Existing commerce configuration/release preserved. Use its explicit configuration/update workflow")
        if state["phase"] not in {"preparing", "configured", "built", "prepared", "starting", "ready"}:
            raise RuntimeError("Unknown installation journal phase")
        previous_env = saved_environment(state, values)
        dependencies()
        own_project(state["nonce"])
        if saved_environment(state, values) != previous_env:
            raise RuntimeError("Saved environment changed while checking dependencies")
        if state["phase"] in {"prepared", "starting", "ready"}:
            return state
    else:
        for path in [ENV, PKG, STATE_DIR, SITE, ENABLED]:
            if os.path.lexists(path):
                raise RuntimeError("Commerce files already exist without this installer's ownership journal")
        if shutil.disk_usage("/opt").free < 5 * 1024 ** 3:
            raise RuntimeError("At least 5 GiB free disk space is required")
        dependencies()
        own_project("not-an-existing-installation")
        state = {"schema": 1, "nonce": secrets.token_hex(24), "project": PROJECT, "phase": "preparing",
                 "input_sha256": desired, "source_sha256": digest, "public_origin": values["PUBLIC_BASE_URL"],
                 "panel_origin": values["VPN_PLATFORM_BASE_URL"], "version": "2.1.28",
                 "subscription_activity_proxy": True}
        # The ownership journal is durable before any other managed path is created.
        safety.atomic_json(STATE, state)
        previous_env = None
    for folder, mode in [(ENV, 0o700), (PKG, 0o755)]:
        safety.safe_parents(folder)
        folder.mkdir(mode=mode, exist_ok=True)
    if previous_env is None:
        if os.path.lexists(ENV / "commerce.env"):
            raise RuntimeError("Unexpected environment appeared during preparation")
        env = config.environment(values)
        safety.atomic_bytes(ENV / "commerce.env", config.env_bytes(env))
    else:
        env = previous_env
    state["environment_sha256"] = hashlib.sha256(config.env_bytes(env)).hexdigest()
    if saved_environment(state, values) != env:
        raise RuntimeError("Saved environment changed during preparation")
    save(state, "configured")
    copied = PKG / "releases" / digest
    copied.parent.mkdir(mode=0o755, exist_ok=True)
    copied.mkdir(mode=0o755, exist_ok=True)
    for path in sorted(SOURCE.rglob("*")):
        relative = path.relative_to(SOURCE)
        if "__pycache__" in relative.parts or path.suffix == ".pyc" or not path.is_file():
            continue
        target = copied / relative
        if os.path.lexists(target):
            if safety.sha(target) != hashlib.sha256(path.read_bytes()).hexdigest():
                raise RuntimeError("A copied release file changed; it was left untouched")
        else:
            safety.atomic_bytes(target, path.read_bytes(), 0o644)
    if source_digest(copied) != digest:
        raise RuntimeError("Copied release differs from the source manifest")
    for path in [copied, *copied.rglob("*")]:
        path.chmod(0o755 if path.is_dir() else 0o644)
    image = "pauk-commerce-bot:2.1.28-" + digest[:12]
    print("Building independent non-root commerce image...", flush=True)
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=15).returncode:
        run("docker", "build", "--label", "org.pauk.source-manifest=" + digest, "-t", image,
            str(copied), timeout=1800)
    item = json.loads(run("docker", "image", "inspect", image))[0]
    if item["Config"]["User"] != "10001:10001" or item["Config"]["Labels"].get("org.pauk.source-manifest") != digest:
        raise RuntimeError("Commerce image provenance/user checks failed")
    state["image_id"] = item["Id"]
    raw = run("docker", "compose", "--env-file", str(ENV / "commerce.env"), "-p", PROJECT,
              "-f", str(copied / "compose.yml"), "config", "--no-env-resolution", "--no-interpolate", "--format", "json")
    stack = json.loads(raw)
    stack["name"] = PROJECT
    stack["services"]["bot"].pop("build", None)
    stack["services"]["bot"]["image"] = item["Id"]
    for group in [stack["services"], stack["volumes"], stack["networks"]]:
        for spec in group.values():
            spec.setdefault("labels", {})["org.pauk.installation"] = state["nonce"]
    if (PKG / "compose.json").exists() and json.loads(safety.read_file(PKG / "compose.json")) != stack:
        raise RuntimeError("Existing stack configuration differs; it was left untouched")
    safety.atomic_json(PKG / "compose.json", stack)
    activity_key=env['PAUK_STORE_DIRECTORY_KEY'] if state.get('subscription_activity_proxy') is True else None
    safety.atomic_bytes(ENV / "nginx-proxy-headers.conf", config.proxy_headers(env["WEB_PROXY_SECRET"],activity_key=activity_key))
    safety.atomic_json(ENV / "panel-pairing.json", {
        "schema": 1, "panel_origin": state["panel_origin"], "commerce_origin": state["public_origin"],
        "PAUK_STORE_DIRECTORY_KEY": env["PAUK_STORE_DIRECTORY_KEY"],
        "CUSTOMER_PORTAL_BRIDGE_SECRET": env["CUSTOMER_PORTAL_BRIDGE_SECRET"]})
    save(state, "built")
    publish_tls(state, args)
    save(state, "prepared")
    return state


def replace_site(contents):
    old = safety.read_file(SITE) if SITE.exists() else None
    if old is not None and not old.startswith(b"# PAUK commerce managed site v1\n"):
        raise RuntimeError("An existing Nginx site was left untouched")
    safety.atomic_bytes(SITE, contents.encode(), 0o644)
    created_link = not os.path.lexists(ENABLED)
    if created_link:
        ENABLED.symlink_to(SITE)
    elif not ENABLED.is_symlink() or ENABLED.resolve() != SITE:
        raise RuntimeError("Nginx enabled-site path belongs to another configuration")
    try:
        run("nginx", "-t")
        run("systemctl", "reload-or-restart", "nginx")
    except Exception:
        if old is None:
            SITE.unlink(missing_ok=True)
        else:
            safety.atomic_bytes(SITE, old, 0o644)
        if created_link:
            ENABLED.unlink(missing_ok=True)
        raise


def publish_tls(state, args):
    host = urlsplit(state["public_origin"]).hostname
    rendered = run("nginx", "-T").decode()
    if SITE.exists():
        if not safety.read_file(SITE).startswith(b"# PAUK commerce managed site v1\n"):
            raise RuntimeError("An unowned Nginx commerce site was left untouched")
        sections = re.split(r"(?m)^# configuration file ([^\n:]+):\n", rendered)
        filtered = sections[0]
        for index in range(1, len(sections), 2):
            if Path(sections[index]) not in {SITE, ENABLED}:
                filtered += sections[index + 1]
        rendered = filtered
    if any(host in names.split() for names in re.findall(r"server_name\s+([^;]+);", rendered)):
        raise RuntimeError("Another Nginx site already claims the commerce hostname")
    if bool(args.tls_fullchain) != bool(args.tls_key):
        raise RuntimeError("Supply both TLS files or use automatic ACME")
    if args.tls_fullchain:
        certificate, private_key = args.tls_fullchain.resolve(), args.tls_key.resolve()
        safety.read_file(certificate)
        safety.read_file(private_key)
        run("openssl", "x509", "-in", str(certificate), "-checkend", "2592000", "-noout")
        run("openssl", "verify", "-verify_hostname", host, "-partial_chain", "-trusted", str(certificate), str(certificate))
        if run("openssl", "x509", "-in", str(certificate), "-pubkey", "-noout") != run("openssl", "pkey", "-in", str(private_key), "-pubout"):
            raise RuntimeError("TLS certificate and private key do not match")
        safety.atomic_bytes(ENV / "tls/certificate.pem", certificate.read_bytes(), 0o644)
        safety.atomic_bytes(ENV / "tls/private-key.pem", private_key.read_bytes())
        state["tls_certificate"], state["tls_key"] = str(ENV / "tls/certificate.pem"), str(ENV / "tls/private-key.pem")
        state['tls']={'mode':'supplied','certificate_sha256':safety.sha(ENV/'tls/certificate.pem'),
                      'private_key_sha256':safety.sha(ENV/'tls/private-key.pem')}
    else:
        if not args.email or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", args.email):
            raise RuntimeError("Supply an email for ACME or existing TLS files")
        Path("/var/www/pauk-commerce-acme").mkdir(mode=0o755, exist_ok=True)
        replace_site(config.nginx_site(state["public_origin"], "", "", http_only=True,
            subscription_activity=state.get('subscription_activity_proxy') is True))
        run("certbot", "certonly", "--webroot", "-w", "/var/www/pauk-commerce-acme", "--non-interactive",
            "--agree-tos", "--email", args.email, "--cert-name", "pauk-commerce", "-d", host, timeout=300)
        state["tls_certificate"], state["tls_key"] = "/etc/letsencrypt/live/pauk-commerce/fullchain.pem", "/etc/letsencrypt/live/pauk-commerce/privkey.pem"
        state['tls']={'mode':'acme','renewal':tls.ensure(safety,run)}
    safety.atomic_bytes(ENV / "nginx-site.conf", config.nginx_site(state["public_origin"], state["tls_certificate"], state["tls_key"],
        subscription_activity=state.get('subscription_activity_proxy') is True).encode())


def health(state):
    raw = compose(state, "ps", "-q", "bot").decode().strip()
    if not re.fullmatch(r"[a-f0-9]{64}", raw):
        raise RuntimeError("The commerce application is not running")
    info = json.loads(run("docker", "inspect", raw))[0]
    if info["Image"] != state["image_id"] or info["Config"]["User"] != "10001:10001" or not info["HostConfig"]["ReadonlyRootfs"]:
        raise RuntimeError("Commerce runtime differs from the protected image")
    connection = http.client.HTTPConnection("127.0.0.1", 8088, timeout=5)
    try:
        connection.request("GET", "/health")
        response = connection.getresponse()
        value = json.loads(response.read(16384))
    finally:
        connection.close()
    if response.status != 200 or value.get("status") != "ok" or value.get("version") != "2.1.28":
        raise RuntimeError("Commerce readiness checks failed")
    return value


def confirm_runtime_unit(*, retry=False):
    """Require the installed oneshot to have finished, independently of HTTP."""
    fields = ('LoadState', 'FragmentPath', 'DropInPaths', 'ActiveState', 'SubState', 'Result')
    for attempt in range(2 if retry else 1):
        raw = run('systemctl', 'show', RUNTIME_UNIT.name, '--all', '--property=' + ','.join(fields))
        lines = raw.decode().splitlines()
        unit = dict(line.split('=', 1) for line in lines if '=' in line)
        if (len(lines) != len(fields) or set(unit) != set(fields)
                or unit['LoadState'] != 'loaded' or unit['FragmentPath'] != str(RUNTIME_UNIT)
                or unit['DropInPaths']):
            raise RuntimeError('Cannot confirm the installed commerce systemd unit')
        if (unit['ActiveState'], unit['SubState'], unit['Result']) == ('active', 'exited', 'success'):
            return
        if not retry or attempt or unit['ActiveState'] not in {'failed', 'inactive', 'activating'}:
            break
        # Join a pending boot or start the bound IDs once. A restart would
        # invoke ExecStop and interrupt the already running store.
        run('systemctl', 'start', RUNTIME_UNIT.name, timeout=450)
    raise RuntimeError('pauk-commerce.service did not finish startup successfully')


def install_runtime(state):
    """Bind the already working installation before enabling installed startup."""
    runtime=module('installed_commerce_runtime',ROOT/'distribution/0.12.113/support/commerce_runtime.py')
    old_unit="""[Unit]
Description=PAUK commerce service
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=/usr/bin/docker compose --env-file /etc/pauk-commerce/commerce.env -p pauk-commerce -f /opt/pauk-commerce/compose.json up -d --no-build
ExecStop=/usr/bin/docker compose --env-file /etc/pauk-commerce/commerce.env -p pauk-commerce -f /opt/pauk-commerce/compose.json stop
TimeoutStartSec=180
TimeoutStopSec=90
[Install]
WantedBy=multi-user.target
""".encode()
    unit="""# PAUK installed commerce runtime v1
[Unit]
Description=PAUK commerce service
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=/usr/bin/python3 /usr/local/libexec/pauk-commerce/runtime.py start --config /etc/pauk-commerce/runtime.json
ExecStop=/usr/bin/python3 /usr/local/libexec/pauk-commerce/runtime.py stop --config /etc/pauk-commerce/runtime.json
TimeoutStartSec=420
TimeoutStopSec=150
[Install]
WantedBy=multi-user.target
""".encode()
    if RUNTIME_UNIT.exists() and safety.read_file(RUNTIME_UNIT) not in {old_unit,unit}:
        raise RuntimeError('An unrelated commerce systemd unit was left untouched')
    dropins=RUNTIME_UNIT.with_name(RUNTIME_UNIT.name+'.d')
    if os.path.lexists(dropins):
        safety.safe_parents(dropins)
        if any(dropins.iterdir()):raise RuntimeError('Existing commerce unit overrides require a separate configuration review')
    own_project(state['nonce'])
    # An already installed service may be stopped or still booting. Bind its
    # existing container rather than asking Compose to recreate missing data.
    ids=compose(state,'ps','-aq','bot').decode().split()
    if len(ids)!=1:raise RuntimeError('The installed application container is missing; no container or data volume was recreated')
    obj=json.loads(run('docker','inspect',ids[0]))[0]
    if (obj['Image']!=state['image_id'] or obj['Config'].get('User')!='10001:10001'
            or not obj['HostConfig']['ReadonlyRootfs']):
        raise RuntimeError('Existing installed application identity differs from the protected release')
    if os.path.lexists(RUNTIME_STATE):
        if state.get('runtime_state_sha256')!=safety.sha(RUNTIME_STATE):
            raise RuntimeError('Installed runtime state changed or belongs to another installation')
        previous=private_json(RUNTIME_STATE)
        if previous.get('nonce')!=state['nonce']:raise RuntimeError('Installed runtime belongs to another installation')
        runtime.validate(previous)
    payload=safety.read_file(ROOT/'distribution/0.12.113/support/commerce_runtime.py')
    digest=hashlib.sha256(payload).hexdigest()
    if os.path.lexists(RUNTIME_CODE):
        actual=safety.sha(RUNTIME_CODE)
        if actual not in {digest,state.get('runtime_code_sha256')}:
            raise RuntimeError('An unrelated installed runtime helper was left untouched')
    safety.atomic_bytes(RUNTIME_CODE,payload,0o700)
    sources={PKG/'compose.json',ENV/'commerce.env',RUNTIME_CODE}
    for obj in runtime.objects(PROJECT,'container'):
        for mount in obj['Mounts']:
            if mount['Type']=='bind':
                if mount['RW']:raise RuntimeError('Writable host bind mounts are not supported by the installed commerce runtime')
                source=Path(mount['Source']);safety.read_file(source);sources.add(source)
    plan=runtime.capture(state['nonce'],PROJECT,sorted(sources),state['version'])
    safety.atomic_json(RUNTIME_STATE,plan)
    state['runtime_code_sha256']=digest;state['runtime_state_sha256']=safety.sha(RUNTIME_STATE)
    # The ownership receipt is durable before installing/enabling its unit.
    save(state,state['phase'])
    safety.atomic_bytes(RUNTIME_UNIT,unit,0o644)
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now','pauk-commerce.service',timeout=450)
    # `start` on a systemd RemainAfterExit unit is a no-op if it is already
    # active. Explicitly start only the frozen IDs as well, so a manually stopped
    # application can recover without any Compose create/recreate operation.
    with runtime.lock(PROJECT):runtime.start(plan)
    confirm_runtime_unit(retry=True)
    runtime.validate(plan);health(state)


def require_release(state):
    if state.get("version") != "2.1.28":
        raise RuntimeError("Commerce release mismatch. Use the kit matching the installed bot version.")


def start(state):
    require_release(state)
    if state["phase"] not in {"prepared", "starting", "ready"}:
        raise RuntimeError("Preparation is incomplete; inspect its durable journal before continuing")
    saved_environment(state, None)
    if state["phase"] == "ready":
        install_runtime(state)
        save(state,'ready')
        module('commerce_local_backups',ROOT/'tools/commerce-backup.py').ensure(state,first_copy=False)
        run('python3',str(ROOT/'tools/backup-health.py'),'install','--layout','commerce',timeout=1100)
        module('commerce_local_backups',ROOT/'tools/commerce-backup.py').ensure(state)
        confirm_runtime_unit()
        print(json.dumps({"status": "ready", "version": "2.1.28", "already_installed": True}))
        return
    save(state, "starting")
    compose(state, "up", "-d", "--no-build", "--wait", "--wait-timeout", "150", timeout=180)
    health(state)
    replace_site(safety.read_file(ENV / "nginx-site.conf").decode())
    install_runtime(state)
    save(state, "ready")
    module('commerce_local_backups',ROOT/'tools/commerce-backup.py').ensure(state,first_copy=False)
    run('python3',str(ROOT/'tools/backup-health.py'),'install','--layout','commerce',timeout=1100)
    module('commerce_local_backups',ROOT/'tools/commerce-backup.py').ensure(state)
    confirm_runtime_unit()
    print(json.dumps({"status": "ready", "version": "2.1.28", "public_origin": state["public_origin"],
                      "pairing_file": str(ENV / "panel-pairing.json"), "application_uid": 10001}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for action in ["prepare", "install"]:
        p = sub.add_parser(action)
        p.add_argument("--config", type=Path, required=True, help="Root-only JSON outside this checkout")
        p.add_argument('--native-config',type=Path,help='Private operator bundle issued on the native panel server')
        p.add_argument("--email")
        p.add_argument("--tls-fullchain", type=Path)
        p.add_argument("--tls-key", type=Path)
    sub.add_parser("start")
    sub.add_parser("status")
    sub.add_parser('tls-status')
    sub.add_parser('tls-enable-renewal')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Run with sudo")
    os.umask(0o077)
    with safety.lock(Path("/run/lock/pauk-commerce-install.lock")):
        if args.command in {"prepare", "install"}:
            state = prepare(args)
            if args.command == "install":
                start(state)
            else:
                print(json.dumps({"phase": state["phase"], "public_origin": state["public_origin"], "secrets_printed": False}))
        else:
            state = private_json(STATE)
            require_release(state)
            if args.command == "start":
                start(state)
            elif args.command in {'tls-status','tls-enable-renewal'}:
                mode=state.get('tls',{}).get('mode')
                if args.command=='tls-enable-renewal':
                    if mode!='acme':raise RuntimeError('Automatic renewal applies only to this installer\'s ACME certificate')
                    state['tls']['renewal']=tls.ensure(safety,run);save(state,state['phase'])
                if mode=='acme':tls.verify(safety,run,state['tls'].get('renewal'))
                elif mode=='supplied':
                    if (safety.sha(Path(state['tls_certificate']))!=state['tls']['certificate_sha256']
                            or safety.sha(Path(state['tls_key']))!=state['tls']['private_key_sha256']):
                        raise RuntimeError('The supplied certificate changed outside the managed certificate workflow')
                else:raise RuntimeError('This earlier installation has no managed TLS receipt; its configuration was preserved')
                run('openssl','x509','-in',state['tls_certificate'],'-checkend','604800','-noout')
                print(json.dumps({'tls_mode':mode,'certificate_valid_for_seven_days':True,'automatic_renewal':mode=='acme'}))
            else:
                health(state)
                confirm_runtime_unit()
                print(json.dumps({"phase": state["phase"], "version": state["version"], "healthy": True}))


if __name__ == "__main__":
    try:
        main()
    except subprocess.TimeoutExpired:
        raise SystemExit("Commerce operation timed out; inspect the existing job/state before retrying") from None
    except (ValueError, OSError, RuntimeError, KeyError) as error:
        raise SystemExit(str(error)) from None
