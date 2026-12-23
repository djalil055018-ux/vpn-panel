#!/usr/bin/env python3
"""Narrow 26 -> 28 operator command. Always run as root with python3 -I -B.

check performs read-only installation checks and an isolated image probe.
upgrade uses one explicit immutable candidate, compensating if preparation fails.
resume requires the same ticket. Before activation intent it cancels a stranded
preparation; at or after intent it only finishes the chosen direction.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys


def bootstrap():
    if not (sys.platform == "linux" and sys.flags.isolated and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and os.geteuid() == 0):
        raise SystemExit("Required: root, Linux, python3 -I -B")
    os.umask(0o077)
    root = Path(__file__).absolute().parent
    if root != root.resolve(strict=True) or os.path.lexists(root / "__pycache__"):
        raise SystemExit("Use a fresh verified operator bundle")
    for p in (root, *root.parents):
        st = p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise SystemExit("Use a root-controlled directory")
    for name in ("operate", "baseline", "bridge", "ledger", "migrate", "readiness", "schema"):
        path = root / (name+"59.py")
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink!=1 or st.st_mode & 0o022:
            raise SystemExit("Untrusted bundle file")
    sys.path.insert(0,str(root))


def send(result):
    print(json.dumps(result, sort_keys=True), flush=True)


def options():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--kit26", type=Path, required=True)
    ops = p.add_subparsers(dest="action",required=True)
    ops.add_parser("pending",allow_abbrev=False)
    for name in ("check","upgrade"):
        arg = ops.add_parser(name,allow_abbrev=False)
        arg.add_argument("--container",required=True)
        arg.add_argument("--image-id",required=True)
    for name in ("status","resume"):
        arg = ops.add_parser(name,allow_abbrev=False)
        arg.add_argument("--ticket",required=True)
    args = p.parse_args()
    if args.action in ("status","resume"):
        if not re.fullmatch("[0-9a-f]{48}/[0-9a-f]{48}",args.ticket):
            p.error("Expected an adoption/revision identifier")
    elif args.action!="pending" and not (re.fullmatch("[0-9a-zA-Z][0-9a-zA-Z_.-]{0,127}", args.container)
              and re.fullmatch("sha256:[0-9a-f]{64}",args.image_id)):
        p.error("Expected a container name and a full immutable image ID")
    return args


def run(args):
    import migrate59 as m
    import bridge59 as b
    u = b.readers(args.kit26)
    if args.action=="pending":
        with u.safety.lock(m.LOCK):
            if not os.path.lexists(u.PENDING):
                u.no_pending()
                return dict(status="clear")
            value = u.private(u.PENDING)
            path = Path(value["journal"])
            ids = (path.parent.parent.name,value["nonce"])
            b.need(value["operation"]==m.OP, "pending_owner")
            r = m.ticket(u,*ids)
            m.own(u,r)
            return dict(status=r["phase"],ticket="/".join(ids))
    if args.action in ("check","upgrade"):
        with u.safety.lock(m.LOCK):
            current = u.legacy.inspect(args.container)
            labels = current["Config"]["Labels"]
            if b.REV in labels:
                r = m.ticket(u,labels[b.ANCHOR],labels[b.REV])
                b.need(r["phase"]=="active" and current["Id"]==r["selected"]
                       and r["image"]==args.image_id, "check_ticket")
                j = m.receipt(u,r)
                with u.backup_lock(j["backup"]):
                    return m.verify_live(u,j,r,True) | dict(already_updated=True,restart=False)
    if args.action == "check":
        with u.safety.lock(m.LOCK):
            info = u.legacy.inspect(args.container)
            j = b.anchor(u, info["Config"]["Labels"][b.ANCHOR])
            with u.backup_lock(j["backup"]):
                result = m.base.check(u, info["Id"])
                b.image(u, args.image_id)
                m.readiness59.inspect(u, j, info["Id"])
                u.no_pending()
                return result | dict(target=b.NEW, restart=False, database_writes=False)
    if args.action in ("status","resume"):
        ids = args.ticket.split("/")
        if args.action == "status":
            with u.safety.lock(m.LOCK):
                r = m.ticket(u, *ids)
                j = m.receipt(u, r)
                with u.backup_lock(j["backup"]):
                    if r["phase"] in m.DONE.values():
                        return m.verify_live(u, j, r, r["phase"]=="active")
                    if os.path.lexists(u.PENDING):
                        m.own(u,r)
                    return dict(status=r["phase"],terminal=False)
        r = m.ticket(u, *ids)
        new = r["phase"] in ("activating","active")
        return m.finish(u,*ids,activate=new,revalidate=True)
    ids = None
    def observe(phase, r):
        nonlocal ids
        if phase == "online_copy":
            send(dict(status=phase))
            return
        ids = (r["nonce"],r["id"])
        send(dict(status=phase,ticket="/".join(ids)))
    try:
        ids = m.prepare(u, args.container, args.image_id, observe)
        return m.finish(u,*ids,activate=True,observe=observe)
    except (Exception, KeyboardInterrupt):
        if ids is not None:
            current = m.ticket(u, *ids)
            if current["phase"] in m.UNDO:
                status = m.finish(u,*ids,activate=False,revalidate=True)
                send(status)
        raise


def main():
    bootstrap()
    args = options()
    import bridge59 as b
    import baseline59 as base
    try:
        result = run(args)
    except (b.Refused,base.Blocked) as error:
        label = str(error)
        send(dict(status="stopped", check=label if re.fullmatch("[a-z_]{1,60}",label) else "verification"))
        return 2
    except (Exception,KeyboardInterrupt):
        send(dict(status="stopped",check="operation",inspect_ticket=True))
        return 2
    send(result)
    return 0


if __name__=="__main__":
    sys.exit(main())
