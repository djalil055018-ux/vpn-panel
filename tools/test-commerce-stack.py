#!/usr/bin/env python3
"""Test a new, isolated commerce stack. No production data or Telegram calls."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile


def run(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, timeout=kwargs.pop("timeout", 30), **kwargs)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).parents[1]/"distribution/0.12.113/commerce-bot")
    parser.add_argument("--image", default="pauk-commerce-bot:2.1.28")
    args=parser.parse_args()
    if os.geteuid()!=0:parser.error("Run as root on the test Docker host")
    source=args.source.resolve(strict=True)
    if any(p.is_symlink() for p in source.rglob("*")):raise ValueError("Unsafe fixture source")
    image=json.loads(run(["docker","image","inspect",args.image]).stdout)[0]
    if image["Config"]["User"]!="10001:10001":raise ValueError("The application must run without root")
    project="pauk-portable-0113-fixture-"+secrets.token_hex(6)
    assert re.fullmatch(r"pauk-portable-0113-fixture-[a-f0-9]{12}",project)
    secrets_values={k:secrets.token_urlsafe(32) for k in ["POSTGRES_PASSWORD","APP_DB_PASSWORD","REDIS_PASSWORD"]}
    env=secrets_values|{
        "BOT_TOKEN":"123456789:"+"A"*35,"DATABASE_URL":"postgresql+asyncpg://paukcommerce:"+secrets_values["APP_DB_PASSWORD"]+"@fixture-db/paukcommerce",
        "BOT_NAME":'Фикстура $Brand # "магазин"',"WEB_PROXY_SECRET":"p"*48,
        "REDIS_URL":"redis://:"+secrets_values["REDIS_PASSWORD"]+"@redis:6379/0",
        "PUBLIC_BASE_URL":"https://bot.fixture.invalid","SUBSCRIPTION_PUBLIC_URL":"https://sub.fixture.invalid",
        "VPN_PLATFORM_BASE_URL":"https://panel.fixture.invalid","PAUK_STORE_DIRECTORY_KEY":"f"*48,
        "CUSTOMER_PORTAL_BRIDGE_SECRET":"g"*48,"WEB_PORTAL_ALLOWED_ORIGINS":"https://panel.fixture.invalid",
    }
    summary={"project":project,"image":image["Id"],"no_production_database":True,"telegram_network_blocked":True}
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="pauk-commerce-fixture-", dir="/run") as directory:
        work=Path(directory)
        private=work/"fixture.env";private.write_text("".join(k+"="+v+"\n" for k,v in env.items()))
        raw=run(["docker","compose","--env-file",str(private),"-p",project,"-f",str(source/"compose.yml"),"config","--no-env-resolution","--no-interpolate","--format","json"]).stdout
        config=json.loads(raw)
        config["name"]=project
        pg=config["services"]["postgres"]
        pg["networks"]={"private":{"aliases":["fixture-db"]}}
        bot=config["services"]["bot"]
        bot.pop("build",None);bot["image"]=image["Id"]
        bot["env_file"]=[{"path":str(private),"required":True,"format":"raw"}]
        bot["ports"]=[];bot["networks"]={"private":None}
        bot["command"]=["python","-u","/app/test_sellers.py"]
        bot["restart"]="no";bot.pop("healthcheck",None)
        bot["volumes"].append({"type":"bind","source":str(source/"tests/test_sellers.py"),"target":"/app/test_sellers.py","read_only":True})
        for spec in pg["volumes"]:
            if spec["type"]=="bind":spec["source"]=str(source/"init-database.sh")
        # No egress network, published ports or external database is permitted.
        config["networks"]={"private":{"internal":True}}
        for service in config["services"].values():
            assert not service.get("ports")
            service["labels"]={**service.get("labels",{}),"pauk.fixture.commerce":project}
        local=work/"compose.json";local.write_text(json.dumps(config))
        compose=["docker","compose","--env-file",str(private),"-p",project,"-f",str(local)]
        try:
            run(compose+["up","-d","--wait","--wait-timeout","100","postgres","redis"],timeout=130)
            db=run(compose+["ps","-q","postgres"]).stdout.decode().strip()
            inspect=json.loads(run(["docker","inspect",db]).stdout)[0]
            assert inspect["Config"]["Labels"]["pauk.fixture.commerce"]==project
            assert not inspect["HostConfig"]["PortBindings"]
            assert all(m["RW"] is False for m in inspect["Mounts"] if m["Type"]=="bind")
            sql="SELECT rolsuper,rolcreatedb,rolcreaterole FROM pg_roles WHERE rolname='paukcommerce';"
            result=run(["docker","exec","-i",db,"sh","-ec",'exec psql -X -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'],input=sql.encode()).stdout.strip()
            assert result==b"f|f|f", "Application role has unnecessary database privileges"
            summary["application_database_superuser"]=False
            result=subprocess.run(compose+["run","--no-deps","--rm","bot"],capture_output=True,timeout=110)
            text=(result.stdout+result.stderr).decode(errors="replace")
            if result.returncode or "PASS owner access/audit/isolation" not in text:
                for secret in env.values():
                    if secret:text=text.replace(secret,"[fixture value]")
                raise RuntimeError("Commerce fixture failed: "+text[-2400:])
            summary["financial_and_authorization_fixture"]="passed"
            summary["application_uid"]=10001
        finally:
            # Only objects carrying THIS generated project identity may be removed.
            containers=run(["docker","ps","-a","-q","--filter","label=com.docker.compose.project="+project]).stdout.decode().split()
            for identifier in containers:
                obj=json.loads(run(["docker","inspect",identifier]).stdout)[0]
                assert obj["Config"]["Labels"].get("pauk.fixture.commerce")==project
            volumes=run(["docker","volume","ls","-q","--filter","label=com.docker.compose.project="+project]).stdout.decode().split()
            assert all(name.startswith(project+"_") for name in volumes)
            run(compose+["down","--volumes","--remove-orphans"],timeout=40)
    print(json.dumps(summary))


if __name__=="__main__":main()
