"""Read-only discovery of an existing Compose commerce installation."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import unquote,urlsplit

FAILURE_HANDLER=None


def run(*args, timeout=60, **options):
    result=subprocess.run(args,capture_output=True,timeout=timeout,**options)
    if result.returncode:
        if FAILURE_HANDLER is not None:
            location=FAILURE_HANDLER(Path(args[0]).name,result.returncode,result.stderr)
            hint=f"see the private {location}" if isinstance(location,(str,Path)) else 'private output was not echoed'
            raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode}); {hint}")
        raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode}); private output was not echoed")
    return result.stdout


def inspect(identifier, kind=None):
    return json.loads(run("docker",*([kind] if kind else []),"inspect",identifier))[0]


def environment(obj):
    return dict(value.split("=",1) for value in obj["Config"].get("Env",[]) if "=" in value)


def preserved_environment(container,image):
    # Custom images can bake application credentials into Config.Env. Those
    # remain application settings and must survive a move to a generic image.
    # Only unchanged standard Python/base-image metadata is excluded.
    metadata={'PATH','LANG','GPG_KEY','PYTHON_VERSION','PYTHON_SHA256',
              'PYTHONUNBUFFERED','PYTHONDONTWRITEBYTECODE'}
    defaults=environment(image)
    return {k:v for k,v in environment(container).items()
            if k not in metadata or defaults.get(k)!=v}


def rendered_environment(spec):
    # Compose escapes dollars in config output for safe reuse as Compose input.
    return {k:v.replace('$$','$') if isinstance(v,str) else v
            for k,v in (spec.get('environment') or {}).items()}


def compose_args(context):
    result=["docker","compose","--project-directory",context["workdir"],"-p",context["project"]]
    for path in context["compose_files"]:
        result += ["-f",path]
    return result


def file_record(path,safety):
    raw=safety.read_file(path)
    info=path.stat()
    return {"sha256":hashlib.sha256(raw).hexdigest(),"uid":info.st_uid,"gid":info.st_gid,"mode":info.st_mode&0o777}


def compose_context(container,safety):
    labels=container["Config"].get("Labels") or {}
    project=labels.get("com.docker.compose.project","")
    service=labels.get("com.docker.compose.service","")
    if (not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,99}",project)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}",service)):
        raise RuntimeError("Select a single existing Compose application service")
    work=Path(labels.get("com.docker.compose.project.working_dir",""))
    if not work.is_absolute() or work.resolve()!=work:
        raise RuntimeError("Compose working directory must be a protected absolute path")
    safety.safe_parents(work)
    files=labels.get("com.docker.compose.project.config_files","").split(",")
    if not files or len(files)>64 or len(set(files))!=len(files):
        raise RuntimeError("Invalid Compose overlay chain")
    records={}
    for name in files:
        path=Path(name)
        if not path.is_absolute():raise RuntimeError("Compose source path must be absolute")
        records[name]=file_record(path,safety)
    if (work/".env").exists():records[str(work/".env")]=file_record(work/".env",safety)
    result={"project":project,"service":service,"workdir":str(work),"compose_files":files}
    resolved=json.loads(run(*compose_args(result),"config","--no-env-resolution","--format","json"))
    if service not in resolved.get("services",{}):raise RuntimeError("Compose service is missing")
    for spec in resolved["services"].values():
        for entry in spec.get("env_file",[]):
            path=Path(entry if isinstance(entry,str) else entry["path"])
            if not path.is_absolute():path=work/path
            if path.exists():records[str(path)]=file_record(path,safety)
            elif not isinstance(entry,dict) or entry.get("required",True):raise RuntimeError("Required Compose environment file is missing")
    result["files"]=records
    return result,resolved


def database_context(container,context,explicit=None):
    ids=([explicit] if explicit else run("docker","ps","-q","--filter","label=com.docker.compose.project="+context["project"],
                "--filter","label=com.docker.compose.service=postgres").decode().split())
    if len(ids)!=1:raise RuntimeError("Select exactly one matching PostgreSQL service")
    database=inspect(ids[0]);labels=database["Config"].get("Labels") or {}
    if labels.get("com.docker.compose.project")!=context["project"] or not database["State"]["Running"]:
        raise RuntimeError("PostgreSQL belongs to another project or is stopped")
    app_env,db_env=environment(container),environment(database)
    url=urlsplit(app_env.get("DATABASE_URL",""))
    aliases=set()
    for network in database["NetworkSettings"]["Networks"].values():
        aliases.update(network.get("Aliases") or []);aliases.update(network.get("DNSNames") or [])
        if network.get("IPAddress"):aliases.add(network["IPAddress"])
    credentials={(db_env.get("POSTGRES_USER"),db_env.get("POSTGRES_PASSWORD"))}
    if db_env.get("APP_DB_PASSWORD"):credentials.add(("paukcommerce",db_env["APP_DB_PASSWORD"]))
    if (url.scheme not in {"postgresql+asyncpg","postgresql","postgres"} or url.hostname not in aliases
            or url.port not in {None,5432} or unquote(url.path.lstrip("/"))!=db_env.get("POSTGRES_DB")
            or (unquote(url.username or ""),unquote(url.password or "")) not in credentials):
        raise RuntimeError("Application database does not match this Compose PostgreSQL service")
    return {"container_id":database["Id"],"image_id":database["Image"],"name":db_env["POSTGRES_DB"],
            "environment_sha256":env_digest(db_env),
            "uid":int(run("docker","exec",database["Id"],"id","-u","postgres").strip()),
            "gid":int(run("docker","exec",database["Id"],"id","-g","postgres").strip())}


def app_probe(container):
    script="""import hashlib,json,pathlib,os
from app.core.config import get_settings
config=get_settings();root=pathlib.Path('/app/app/models')
print(json.dumps({'version':pathlib.Path('/app/VERSION').read_text().strip(),
 'uid':os.geteuid(),'gid':os.getegid(),
 'public_origin':config.public_base_url,
 'models':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.glob('*.py')}}))
"""
    return json.loads(run("docker","exec",container["Id"],"python","-c",script))


def volume_context(container,context,volume_module):
    mounts=[v for v in container["Mounts"] if v["Destination"]=="/app/backups"]
    if len(mounts)!=1 or mounts[0]["Type"]!="volume" or not mounts[0]["RW"]:
        raise RuntimeError("The existing backup directory must be one writable named Docker volume")
    mount=mounts[0];record=inspect(mount["Name"],"volume")
    labels=record.get("Labels") or {}
    if labels.get("com.docker.compose.project")!=context["project"]:
        raise RuntimeError("Backup volume belongs to another Compose project")
    docker_root=run("docker","info","--format","{{.DockerRootDir}}").decode().strip()
    root=volume_module.verified_volume(record,Path(docker_root))
    if str(root)!=mount["Source"]:raise RuntimeError("Backup mount and Docker volume disagree")
    return {"name":record["Name"],"root":str(root),"docker_root":docker_root}


def no_other_writers(volume,allowed_container=None):
    ids=run("docker","ps","-q","--filter","volume="+volume["name"]).decode().split()
    for identifier in ids:
        value=inspect(identifier)
        if value["State"]["Running"] and value["Id"]!=allowed_container:
            raise RuntimeError("Another running container uses the backup volume; it was left untouched")


def check_files(records,safety,skip=()):
    for path,record in records.items():
        if path not in skip and file_record(Path(path),safety)!=record:
            raise RuntimeError("An original Compose/environment file changed during the update")


def env_digest(values):
    return hashlib.sha256(json.dumps(values,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def proxy_binding(kind,path):
    """Require the selected file to belong to the running host proxy."""
    pid=run('systemctl','show',kind+'.service','-p','MainPID','--value').decode().strip()
    if not pid.isdecimal() or int(pid)<=1:raise RuntimeError('The host proxy has no active master process')
    if kind=='caddy':
        args=Path('/proc',pid,'cmdline').read_bytes().split(b'\0')
        files=[]
        for i,arg in enumerate(args):
            if arg==b'--config' and i+1<len(args):files.append(Path(os.fsdecode(args[i+1])))
            elif arg.startswith(b'--config='):files.append(Path(os.fsdecode(arg.split(b'=',1)[1])))
        if files!=[path]:raise RuntimeError('The selected Caddyfile is not loaded by the running proxy')
    elif kind=='nginx':
        data=run('nginx','-T').decode()
        names=re.findall(r'^# configuration file (.+):$',data,re.M)
        if not any(Path(name).resolve()==path for name in names):
            raise RuntimeError('The selected Nginx site is not included in the host configuration')
    else:raise RuntimeError('Unknown host proxy')
