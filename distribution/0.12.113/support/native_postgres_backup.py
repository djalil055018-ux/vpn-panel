"""Read-only native PostgreSQL snapshot and isolated restore verification.

No SQL restore is ever sent to the application container.
"""
from __future__ import annotations
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import stat
import subprocess
import time
from urllib.parse import parse_qs, unquote, urlsplit


_spec = importlib.util.spec_from_file_location('pauk_pg_reference', Path(__file__).with_name('postgres_reference.py'))
references = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(references)
SNAPSHOT_SQL = references.sql()


REQUIRED_TABLES = {"public.tenants", "public.nodes", "public.vpn_clients", "public.vpn_services", "public.vpn_access_plans", "public.node_certificates", "public.desired_states"}


def protected_configuration(path):
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:
        raise RuntimeError('Controller configuration path is not canonical')
    for parent in reversed(path.parents):
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise RuntimeError('Controller configuration parent is not protected')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or info.st_mode&0o022 or info.st_size>1<<20:
            raise RuntimeError('Controller configuration is not protected')
        raw=stream.read((1<<20)+1)
        if len(raw)>1<<20:raise RuntimeError('Controller configuration exceeds limit')
        return raw


def database_source_identity(configuration=Path('/etc/vpn-platform/control-plane.env'), *,
                             command=None, require_controller=False, proc_root=Path('/proc')):
    """Authenticate the configured CP role to the exact local snapshot source.

    Supports the published loopback TCP install and an isolated container sharing
    a protected Unix socket. Passwords travel only through a private stdin pipe.
    The returned identity contains neither credentials nor the connection URL.
    """
    import hashlib
    command=run if command is None else command
    raw=protected_configuration(configuration)
    connections=[]
    for line in raw.decode().splitlines():
        key,equals,value=line.partition('=')
        if equals and key=='DATABASE_URL':
            parsed=shlex.split(value,comments=False)
            if len(parsed)!=1:raise RuntimeError('Invalid controller database configuration')
            connections.append(parsed[0])
    if len(connections)!=1:raise RuntimeError('Controller database must be specified once')
    connection=urlsplit(connections[0]);query=parse_qs(connection.query,strict_parsing=True)
    native=json.loads(command(['docker','inspect','vpn-platform-postgres']))[0]
    runtime=dict(item.split('=',1) for item in native['Config']['Env'] if '=' in item)
    if (connection.scheme not in {'postgres','postgresql'} or connection.fragment or not native['State']['Running']
            or unquote(connection.path)!='/'+runtime.get('POSTGRES_DB','')):
        raise RuntimeError('Controller database does not match the local snapshot source')
    uid=int(command(['docker','exec','vpn-platform-postgres','id','-u','postgres']))
    gid=int(command(['docker','exec','vpn-platform-postgres','id','-g','postgres']))
    if not 1<=uid<=65533 or not 1<=gid<=65533:raise RuntimeError('PostgreSQL verifier must be non-root')
    socket_binding=None
    if connection.hostname=='127.0.0.1' and connection.port==5432:
        if (query not in [{},{'sslmode':['disable']}]
                or native['HostConfig']['NetworkMode']=='host'
                or native['HostConfig']['PortBindings']!={'5432/tcp':[{'HostIp':'127.0.0.1','HostPort':'5432'}]}):
            raise RuntimeError('Controller TCP database does not match its loopback binding')
        transport='loopback-tcp';host='127.0.0.1'
    elif connection.hostname is None and connection.port is None and set(query)=={'host','sslmode'} and query['sslmode']==['disable'] and len(query['host'])==1:
        transport='unix-socket';source=Path(query['host'][0])
        if (not source.is_absolute() or source.resolve()!=source or native['HostConfig']['NetworkMode']!='none'
                or native['HostConfig']['PortBindings'] or set(native['NetworkSettings']['Networks'])!={'none'}):raise RuntimeError('Controller socket database is not isolated')
        for parent in reversed(source.parents):
            info=parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
                raise RuntimeError('PostgreSQL socket parent is not protected')
        directory=source.lstat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid not in {0,uid} or directory.st_mode&0o002
                or (directory.st_mode&0o020 and not directory.st_mode&stat.S_ISVTX)):
            raise RuntimeError('PostgreSQL socket directory permits unsafe replacement')
        mounts=[m for m in native['Mounts'] if m['Type']=='bind' and m['Source']==str(source)]
        if len(mounts)!=1 or not mounts[0]['RW']:raise RuntimeError('PostgreSQL socket bind is ambiguous')
        host=mounts[0]['Destination']
        if not Path(host).is_absolute() or str(Path(host))!=os.path.normpath(host):raise RuntimeError('Invalid PostgreSQL socket destination')
        socket=(source/'.s.PGSQL.5432').lstat()
        inside=command(['docker','exec','vpn-platform-postgres','stat','-c','%d:%i',host+'/.s.PGSQL.5432']).decode().strip()
        if not stat.S_ISSOCK(socket.st_mode) or socket.st_uid!=uid or inside!=f'{socket.st_dev}:{socket.st_ino}':
            raise RuntimeError('Controller socket is not the snapshot container socket')
        socket_binding=[str(source),host,socket.st_dev,socket.st_ino,directory.st_uid,directory.st_gid,directory.st_mode]
    else:raise RuntimeError('Controller database does not match a supported local transport')
    def pid():
        value=command(['systemctl','show','vpn-platform-control-plane.service','-p','MainPID','--value']).strip()
        if not re.fullmatch(rb'[0-9]+',value):raise RuntimeError('Invalid controller process identity')
        return int(value)
    controller=pid()
    if require_controller and controller==0:raise RuntimeError('Controller is not running')
    if controller:
        fd=os.open(Path(proc_root)/str(controller)/'environ',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:environment=stream.read((1<<20)+1)
        active=[entry.split(b'=',1)[1] for entry in environment.split(b'\0') if entry.startswith(b'DATABASE_URL=')]
        if len(environment)>1<<20 or active!=[connections[0].encode()]:
            raise RuntimeError('Controller runtime database differs from its protected file')
    user,password=unquote(connection.username or ''),unquote(connection.password or '')
    if not user or any(c in user+password for c in '\r\n\0'):raise RuntimeError('Unsupported controller database credential')
    sql="SELECT json_build_object('database',current_database(),'oid',(SELECT oid FROM pg_database WHERE datname=current_database()),'started',extract(epoch FROM pg_postmaster_start_time()));"
    actual=command(['docker','exec','-i','vpn-platform-postgres','sh','-ec',
        'IFS= read -r PGPASSWORD; export PGPASSWORD; exec psql -X -qAt -v ON_ERROR_STOP=1 -h "$1" -U "$2" -d "$3" -c "$4"',
        'pauk-source-proof',host,user,runtime['POSTGRES_DB'],sql],stdin=(password+'\n').encode())
    expected=command(source_psql('vpn-platform-postgres'),stdin=sql.encode())
    after=json.loads(command(['docker','inspect','vpn-platform-postgres']))[0]
    def mounts(value):
        return sorted(value.get('Mounts',[]),key=lambda item:(item.get('Destination',''),item.get('Source',''),item.get('Type','')))
    if (json.loads(actual)!=json.loads(expected) or pid()!=controller
            or (native['Id'],native['Image'],native['State']['StartedAt'])!=(after['Id'],after['Image'],after['State']['StartedAt'])
            or any(native.get(key)!=after.get(key) for key in ['HostConfig','NetworkSettings'])
            or mounts(native)!=mounts(after)
            or protected_configuration(configuration)!=raw):
        raise RuntimeError('Controller and snapshot source changed or are different databases')
    return {'container_id':native['Id'],'image_id':native['Image'],'database':runtime['POSTGRES_DB'],
            'postgres_uid':uid,'postgres_gid':gid,'transport':transport,'controller_pid':controller,
            'controller_configuration_sha256':hashlib.sha256(raw).hexdigest(),
            'socket_binding_sha256':hashlib.sha256(json.dumps(socket_binding).encode()).hexdigest() if socket_binding else None}


def run(args, *, stdin=None, output=None, timeout=180):
    with contextlib.ExitStack() as stack:
        err = stack.enter_context(open(os.devnull, "wb"))
        result = subprocess.run(args, input=stdin, stdout=output or subprocess.PIPE,
                                stderr=err, check=False, timeout=timeout)
        if result.returncode:
            # Credentials and rows must never reach journald via subprocess errors.
            raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode})")
        return result.stdout if output is None else None


def inspect(name):
    return json.loads(run(["docker", "inspect", name]))[0]


def source_psql(container):
    return ["docker", "exec", "-i", container, "sh", "-ec",
            'exec psql -X -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"']


class Snapshot:
    def __init__(self, source):
        self.process = subprocess.Popen(source_psql(source), stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.buffer = b""
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.process.stdout, selectors.EVENT_READ)

    def query(self, sql, timeout=120):
        marker = ("PAUK_" + secrets.token_hex(16)).encode()
        self.process.stdin.write(sql.encode() + b"\n\\echo " + marker + b"\n")
        self.process.stdin.flush()
        lines, deadline = [], time.monotonic() + timeout
        while time.monotonic() < deadline:
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                if line.strip() == marker:
                    return [line.decode() for line in lines if line.strip()]
                lines.append(line)
            if sum(map(len, lines)) + len(self.buffer) > 2 * 1024 * 1024:
                raise RuntimeError("Snapshot metadata exceeds limit")
            if self.selector.select(min(1, max(0, deadline - time.monotonic()))):
                data = os.read(self.process.stdout.fileno(), 65536)
                if not data:
                    raise RuntimeError("Read-only snapshot session ended early")
                self.buffer += data
        raise TimeoutError("Read-only snapshot session timed out")

    def close(self):
        try:
            if self.process.poll() is None:
                self.process.communicate(input=b"ROLLBACK;\n\\q\n", timeout=5)
        except (BrokenPipeError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait(timeout=5)
        finally:
            self.selector.close()
            self.process.stdin.close()
            self.process.stdout.close()


def decode_tables(lines, required=None, *, policy=references.CURRENT):
    required = REQUIRED_TABLES if required is None else required
    return references.decode(lines, required, policy)


def database_dump(source, path, *, required=None, policy=references.CURRENT):
    references.policy(policy)
    snapshot = Snapshot(source)
    try:
        rows = snapshot.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSELECT pg_export_snapshot();")
        if len(rows) != 1 or not re.fullmatch(r"[0-9A-Fa-f]+-[0-9A-Fa-f]+-[0-9]+", rows[0]):
            raise RuntimeError("Invalid PostgreSQL snapshot identifier")
        expected = decode_tables(snapshot.query(references.sql(policy)), required, policy=policy)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as target:
            run(["docker", "exec", source, "sh", "-ec",
                 'exec pg_dump --format=custom --compress=6 --no-owner --no-privileges '
                 '--snapshot="$1" -U "$POSTGRES_USER" -d "$POSTGRES_DB"', "pauk-dump", rows[0]],
                output=target, timeout=180)
            target.flush()
            os.fsync(target.fileno())
        if path.stat().st_size < 1024:
            raise RuntimeError("PostgreSQL dump is too small")
        return expected
    finally:
        snapshot.close()


def inspect_dump(path, pg_image, pg_uid, pg_gid, expected=None, *, required=None, policy=references.CURRENT):
    """Only a just-created container can receive pg_restore."""
    references.policy(policy)
    if expected is not None:
        references.validate(expected, REQUIRED_TABLES if required is None else required, policy)
    name = "pauk-backup-verify-" + secrets.token_hex(10)
    nonce = secrets.token_hex(24)
    password = secrets.token_urlsafe(32)
    command = ["docker", "create", "--name", name, "--label", "pauk.backup.verify=" + nonce,
         "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
         "--user", f"{pg_uid}:{pg_gid}", "--memory", "1536m", "--cpus", "1", "--pids-limit", "96",
         "--tmpfs", f"/restore:rw,nosuid,nodev,size=1024m,uid={pg_uid},gid={pg_gid},mode=0700",
         "--tmpfs", "/tmp:rw,nosuid,nodev,size=16m,mode=1777",
         "--tmpfs", f"/var/run/postgresql:rw,nosuid,nodev,size=8m,uid={pg_uid},gid={pg_gid},mode=0750",
         "-e", "PGDATA=/restore/pgdata", "-e", "POSTGRES_USER=verifier", "-e", "POSTGRES_DB=verifier",
         "-e", "POSTGRES_PASSWORD=" + password, "-e", "PGPASSWORD=" + password]
    image = json.loads(run(["docker", "image", "inspect", pg_image]))[0]
    for volume in image["Config"].get("Volumes") or {}:
        if not volume.startswith("/var/lib/postgresql") or ".." in Path(volume).parts:
            raise RuntimeError("Unexpected PostgreSQL image volume")
        command += ["--tmpfs", f"{volume}:rw,nosuid,nodev,size=8m,uid={pg_uid},gid={pg_gid},mode=0700"]
    command += [pg_image, "postgres", "-c", "listen_addresses=127.0.0.1", "-c", "shared_buffers=32MB",
                "-c", "max_connections=10", "-c", "max_wal_size=128MB"]
    try:
        run(command)
        run(["docker", "start", name])
        state = inspect(name)
        if (state["Config"]["Labels"].get("pauk.backup.verify") != nonce or
                state["HostConfig"]["NetworkMode"] != "none" or
                any(mount["Type"] != "tmpfs" for mount in state["Mounts"])):
            raise RuntimeError("Restore isolation assertion failed")
        # TCP readiness avoids the entrypoint's temporary initialization server.
        sql = ["docker", "exec", "-i", name, "psql", "-h", "127.0.0.1", "-X", "-qAt",
               "-v", "ON_ERROR_STOP=1", "-U", "verifier", "-d", "verifier"]
        deadline = time.monotonic() + 75
        while True:
            try:
                if run(sql, stdin=b"SELECT 1;", timeout=4).strip() == b"1":
                    break
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("Isolated PostgreSQL failed to start")
            time.sleep(0.5)
        # Input is a root-owned file; the isolated server has no host mounts or network.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            result = subprocess.run(["docker", "exec", "-i", name, "pg_restore", "-h", "127.0.0.1",
                                     "--single-transaction", "--exit-on-error", "--no-owner", "--no-privileges",
                                     "-U", "verifier", "-d", "verifier"], stdin=source,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
        if result.returncode:
            raise RuntimeError("Isolated pg_restore failed")
        actual = decode_tables(run(sql, stdin=references.sql(policy).encode(), timeout=120).decode().splitlines(), required, policy=policy)
        if expected is not None and actual != expected:
            raise RuntimeError("Restored table counts or row fingerprints differ from the source snapshot")
        return {"restored": True, "tables": len(actual), "source_snapshot_matched": expected is not None, "table_reference": actual,
                "network": "none", "host_mounts": 0, "postgres_image": pg_image, "table_reference_policy": policy}
    finally:
        candidate = subprocess.run(["docker", "inspect", name], capture_output=True, timeout=15)
        if candidate.returncode == 0:
            current = json.loads(candidate.stdout)[0]
            if current["Config"]["Labels"].get("pauk.backup.verify") != nonce:
                raise RuntimeError("Refusing to remove an unrelated container")
            run(["docker", "rm", "-f", "-v", name], timeout=30)
