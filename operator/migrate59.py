"""Isolated rehearsal of the adopted 2.1.26 -> 2.1.28 transition.

An explicit activation intent is durable before *any* candidate can serve requests.
A later recovery only converges forward. We never restore a dump over a live store.
"""
from __future__ import annotations

from copy import deepcopy
import os
from pathlib import Path
import re
import secrets

import baseline59 as base
import bridge59 as b
from bridge59 import need
import ledger59 as ledger
import schema59
import readiness59

OP = "pauk-adopted-commerce-2.1.28-v1"
LOCK = Path("/run/lock/pauk-commerce-update.lock")
UNDO = {"quiescing", "frozen", "backed_up", "expanded", "replacing", "prepared", "cancelling"}
START = {True: "activating", False: "restoring"}
DONE = {True: "active", False: "cancelled"}


def folder(u, nonce, rid):
    need(all(re.fullmatch("[0-9a-f]{48}", k) for k in (nonce, rid)), "ticket")
    return u.JOURNALS / nonce / ("revision-" + rid)


def marker(u, r):
    path = folder(u, r["nonce"], r["id"]) / "state.json"
    return dict(operation=OP, nonce=r["id"], journal=str(path))


def own(u, r):
    need(u.private(u.PENDING) == marker(u, r), "pending_owner")


def save(u, r, phase):
    path = Path(marker(u, r)["journal"])
    if "phase" in r:
        need(u.private(path)["phase"] == r["phase"], "concurrent_revision")
    else:
        need(not os.path.lexists(path), "existing_ticket")
    r["phase"] = phase
    u.safety.atomic_json(path, r)


def original_plan(u, j, r):
    path = folder(u, r["nonce"], r["id"]) / "original-plan.json"
    need(u.safety.sha(path) == j["boot"]["plan_sha256"], "anchor_plan")
    return u.private(path)


def receipt(u, r):
    path = folder(u, r["nonce"], r["id"]) / "adoption.json"
    need(u.safety.sha(path) == r["journal_sha256"], "historical_journal")
    j = u.private(path)
    need(j["nonce"] == r["nonce"] and j["journal"] == str(path.parent.parent / "journal.json"), "anchor")
    return j


def bound(u, j, r, *, active=False):
    """Validate all non-bot inputs, keeping the proxy migration bound to its old image."""
    actual = b.anchor(u, j["nonce"])
    if r["phase"] in ("restoring", "cancelled"):
        updated = deepcopy(j)
        updated["boot"]["plan_sha256"] = r["next_plan"]
        need(actual == updated or (not active and actual == j), "restored_anchor")
    else:
        need(actual == j and u.safety.sha(Path(j["journal"])) == r["journal_sha256"], "live_anchor")
    u.unchanged(j)
    old = original_plan(u, j, r)
    if not active:
        need(b.dependencies(u, old) == r["dependencies"], "dependency_restart")
    else:
        b.dependencies(u, old)
    for path, expected in old["files"].items():
        need(u.runtime.file_record(Path(path)) == expected, "runtime_files")
    obj, new = b.bot(u, j, r)
    base._backup(u, j, base._proxy(u, j), obj)
    # A failed post-create contract check must still permit cancellation of
    # precisely the stopped candidate we just created. Nothing else qualifies.
    if new and r["phase"] == "cancelling" and r.get("created_record"):
        need(obj["State"]["Status"] == "created"
             and u.runtime.object_record(obj, "container") == r["created_record"], "created_record")
    else:
        need(b.bot_contract(u, obj) == r["contract"], "bot_configuration")
    u.legacy.no_other_writers(j["volume"], obj["Id"])
    need(b.render(u, j, r) == r["render"], "compose_drift")
    return obj, new


def stopped(u, j, r):
    own(u, r)
    obj, new = bound(u, j, r)
    need(obj["State"]["Status"] in ("created", "exited")
         and not obj["State"]["Running"] and not obj["State"]["Restarting"], "quiescence")
    if new:
        need(obj["State"]["Status"] == "created", "candidate_already_started")
    return obj, new


def verify_boot(u, j, r, new):
    # The receipt for 2.1.26 continues to attest its original image and proxy.
    # Only this independent revision can attest a different runtime plan.
    installed = deepcopy(j)
    installed["boot"]["plan_sha256"] = r["next_plan"]
    u.boot_service().verify(installed)
    live = u.private(b.plan_path(j))
    b.same_plan(original_plan(u, j, r), live, j, r, new)
    need(live["services"]["bot"] == r["selected"], "runtime_bot")


def log_plan(u, j, r, new):
    old = original_plan(u, j, r)
    inputs = list(old["files"])
    if new:
        inputs.append(str(b.revision_path(j, r["id"])))
    fresh = u.runtime.capture(j["nonce"], old["project"], sorted(inputs),
                              version=b.NEW if new else b.OLD, ownership="adopted-bot")
    b.same_plan(old, fresh, j, r, new)
    path = folder(u, r["nonce"], r["id"]) / ("plan28.json" if new else "plan26.json")
    if os.path.lexists(path):
        need(u.private(path) == fresh, "staged_plan")
    else:
        u.safety.atomic_json(path, fresh)
    r["next_plan"] = u.safety.sha(path)
    r["selected"] = fresh["services"]["bot"]
    save(u, r, r["phase"])
    return path


def publish_plan(u, j, r, source):
    own(u, r)
    target = b.plan_path(j)
    allowed = {j["boot"]["plan_sha256"], r["next_plan"]}
    if "aborted_plan" in r:
        allowed.add(r["aborted_plan"])
    need(u.safety.sha(target) in allowed and u.safety.sha(source) == r["next_plan"], "owned_plan")
    u.safety.atomic_bytes(target, u.safety.read_file(source))


def change(u, j, r, new):
    obj, was_new = stopped(u, j, r)
    need(was_new != new, "wrong_transition")
    expected = r.get("created_record",{}).get("id", r.get("selected",obj["Id"])) if was_new else r["previous"]
    need(obj["Id"] == expected, "current_bot")
    # --no-start deliberately leaves the new worker unable to poll Telegram.
    b.compose(u, j, r, "up", "--no-start", "--no-deps", "--force-recreate",
              "--no-build", "--pull", "never", "bot", new=new)
    if new:
        obj, current = b.bot(u, j, r)
        need(current and obj["State"]["Status"] == "created" and not obj["State"]["Running"],
             "candidate_must_be_stopped")
        r["created_record"] = u.runtime.object_record(obj, "container")
        save(u, r, r["phase"])
    result, chosen = stopped(u, j, r)
    need(result["Id"] != expected and chosen == new and result["State"]["Status"] == "created"
         and (not new or result["Id"] == r["created_record"]["id"]),
         "stopped_replacement")


def evidence(u, j, r):
    root = folder(u, r["nonce"], r["id"])
    ledger.verify(u, j, root, r["before"], r["backup"])
    now = ledger.snapshot(u, j, allow_channels=True)
    return ledger.compare(r["before"], now)


def prepare(u, container, candidate, observe=lambda *a: None):
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", container), "container")
    with u.safety.lock(LOCK):
        info = u.legacy.inspect(container)
        j = b.anchor(u, info["Config"]["Labels"][b.ANCHOR])
        with u.backup_lock(j["backup"]):
            result = base.check(u, info["Id"])
            need(b.anchor(u, j["nonce"]) == j and u.selected(j)["Id"] == info["Id"], "baseline")
            b.image(u, candidate)
            if j["backup"]:
                need(u.private(u.BACKUP_CONFIG)["bot"].lstrip("/") == info["Name"].lstrip("/"),
                     "backup_requires_stable_bot_name")
            readiness59.inspect(u, j, info["Id"])
            old = u.private(b.plan_path(j))
            nonce, rid = j["nonce"], secrets.token_hex(24)
            root = folder(u, nonce, rid)
            override = b.revision_path(j, rid)
            for p in (root, override.parent):
                u.safety.safe_parents(p)
                p.mkdir(mode=0o700)
                u.safety.fsync_dir(p.parent)
            r = dict(operation=OP, schema=1, nonce=nonce, id=rid, image=candidate, name=info["Name"],
                     previous=info["Id"], contract=b.bot_contract(u, info),
                     journal_sha256=u.safety.sha(Path(j["journal"])), dependencies=b.dependencies(u, old))
            u.safety.atomic_bytes(root / "adoption.json", u.safety.read_file(Path(j["journal"])))
            u.safety.atomic_bytes(root / "original-plan.json", u.safety.read_file(b.plan_path(j)))
            u.safety.atomic_json(override, b.overlay(j, r))
            r["overlay_sha256"] = u.safety.sha(override)
            r["render"] = b.render(u, j, r)
            need(receipt(u, r) == j and original_plan(u, j, r) == old, "checkpoint")
            r["online"] = readiness59.rehearse(u, j, root)
            observe("online_copy", r)
            need(base.check(u, info["Id"]) == result, "preflight_repeat")
            readiness59.idle(u, j)
            save(u, r, "quiescing")
            u.no_pending()
            u.safety.atomic_json(u.PENDING, marker(u, r))
            own(u, r)
            observe("quiescing", r)
            u.run("systemctl", "stop", j["boot"]["unit"], timeout=130)
            need(stopped(u, j, r)[0]["Id"] == info["Id"], "old_stop")
            save(u, r, "frozen")
            observe("frozen", r)
            readiness59.idle(u, j)
            r["before"] = ledger.snapshot(u, j, allow_channels=True)
            r["backup"] = ledger.backup(u, j, root, r["before"])
            save(u, r, "backed_up")
            observe("backed_up", r)
            stopped(u, j, r)
            schema59.ensure(u, j, r)
            r["changes"] = evidence(u, j, r)
            save(u, r, "expanded")
            observe("expanded", r)
            u.boot_service().verify(j)
            save(u, r, "replacing")
            change(u, j, r, True)
            plan = log_plan(u, j, r, True)
            publish_plan(u, j, r, plan)
            verify_boot(u, j, r, True)
            stopped(u, j, r)
            evidence(u, j, r)
            save(u, r, "prepared")
            observe("prepared", r)
            return nonce, rid

def ticket(u, nonce, rid):
    r = u.private(folder(u, nonce, rid) / "state.json")
    need(r["nonce"] == nonce and r["id"] == rid and r["operation"] == OP and r["schema"] == 1, "state")
    return r


def check_old_data(u, j, r):
    if "backup" not in r:
        return
    ledger.verify(u, j, folder(u, r["nonce"], r["id"]), r["before"], r["backup"])
    current = ledger.snapshot(u, j, allow_channels=True)
    if current != r["before"]:
        ledger.compare(r["before"], current)


def cancel(u, j, r):
    own(u, r)
    if r["phase"] == "quiescing":
        # The stop may or may not have completed. Only our exact old bot may be stopped.
        obj, new = bound(u, j, r)
        need(not new and obj["Id"] == r["previous"], "old_stop")
        u.boot_service().verify(j)
        u.run("systemctl", "stop", j["boot"]["unit"], timeout=130)
    if r["phase"] != "cancelling":
        if r.get("next_plan"):
            r["aborted_plan"] = r["next_plan"]
        save(u, r, "cancelling")
    obj, new = stopped(u, j, r)
    if new:
        change(u, j, r, False)
    obj, new = stopped(u, j, r)
    need(not new, "old_selection")
    check_old_data(u, j, r)
    plan = log_plan(u, j, r, False)
    publish_plan(u, j, r, plan)
    verify_boot(u, j, r, False)


def converge(u, j, r, new):
    need(r["phase"] == START[new], "activation_stage")
    guarded = os.path.lexists(u.PENDING)
    if guarded:
        own(u, r)
    obj, chosen = bound(u, j, r, active=not guarded)
    need(chosen == new and obj["Id"] == r["selected"], "activation_target")
    verify_boot(u, j, r, new)
    if not new:
        # Keep the original journal in the private revision directory. Only a
        # recreated 26 container needs its re-bound runtime plan recorded here.
        old = deepcopy(j)
        old["boot"]["plan_sha256"] = r["next_plan"]
        if b.anchor(u, j["nonce"]) != old:
            own(u, r)
            need(b.anchor(u, j["nonce"]) == j, "adoption_changed")
            u.safety.atomic_json(Path(j["journal"]), old)
    if guarded:
        stopped(u, j, r)
        if new:
            evidence(u, j, r)
            # A resume after intent must meet the same gate before releasing
            # the fence. Never re-check a running store after the fence is gone.
            readiness59.idle(u, j)
        else:
            check_old_data(u, j, r)
        own(u, r)
        u.PENDING.unlink()
        u.safety.fsync_dir(u.PENDING.parent)
    u.no_pending()
    # Replaying a lost response after a restart never restarts a healthy service.
    # systemd start is idempotent on an active oneshot with RemainAfterExit.
    u.run("systemctl", "start", j["boot"]["unit"], timeout=455)
    if guarded:
        need(b.dependencies(u, original_plan(u, j, r)) == r["dependencies"], "dependency_restart")
    result = verify_live(u, j, r, new)
    save(u, r, DONE[new])
    return result


def verify_live(u, j, r, new):
    u.no_pending()
    obj, chosen = bound(u, j, r, active=True)
    need(chosen == new and obj["Id"] == r["selected"], "live_target")
    verify_boot(u, j, r, new)
    b.assert_live(u, j, obj, new)
    if not new:
        base.check(u, obj["Id"])
    u.no_pending()
    return dict(status=DONE[new], version=b.NEW if new else b.OLD,
                original_compose_files=len(j["context"]["compose_files"]),
                live_database_restored=False)


def recheck_restart(u, j, r):
    """Explicit continuation after an infrastructure restart with unchanged IDs."""
    own(u, r)
    need(r["phase"] in ("prepared", "activating", "restoring"), "unsealed_restart")
    new = r["phase"] != "restoring"
    verify_boot(u, j, r, new)
    current = b.dependencies(u, original_plan(u, j, r))
    if current == r["dependencies"]:
        return
    obj, selected = b.bot(u, j, r)
    need(selected == new and obj["Id"] == r["selected"]
         and obj["State"]["Status"] in ("created","exited"), "restart_target")
    if new:
        evidence(u, j, r)
    else:
        check_old_data(u, j, r)
    r.setdefault("restart_history", []).append(r["dependencies"])
    r["dependencies"] = current
    save(u, r, r["phase"])


def finish(u, nonce, rid, *, activate, observe=lambda *a: None, revalidate=False):
    need(type(activate) is bool, "direction")
    with u.safety.lock(LOCK):
        r = ticket(u, nonce, rid)
        j = receipt(u, r)
        with u.backup_lock(j["backup"]):
            if revalidate and os.path.lexists(u.PENDING) and r["phase"] in ("prepared", START[activate]):
                recheck_restart(u, j, r)
            if r["phase"] == DONE[activate]:
                return verify_live(u, j, r, activate)
            if r["phase"] != START[activate]:
                if activate:
                    need(r["phase"] == "prepared", "not_prepared")
                    obj, current = stopped(u, j, r)
                    need(current and obj["Id"] == r["selected"], "candidate_stopped")
                    b.image(u, r["image"])
                    verify_boot(u, j, r, True)
                    evidence(u, j, r)
                    readiness59.idle(u, j)
                else:
                    need(r["phase"] in UNDO, "cannot_downgrade")
                    cancel(u, j, r)
                own(u, r)
                save(u, r, START[activate])
                observe(START[activate], r)
            return converge(u, j, r, activate)
