"""Read-only admission checks for M57b. A restore rehearsal never touches live PG."""
import json
from pathlib import Path
import shutil
import stat

from bridge59 import need
import ledger59 as ledger

# Same four queues and selection as the 2.1.26 paid-purchase recovery worker.
# One statement sees campaigns and payments in a single database snapshot.
# Only a fixed reason code crosses the database boundary.
PAYMENT_TABLES = ("orders", "web_orders", "device_purchases", "customer_device_purchases")
PENDING = " UNION ALL ".join(
    f"SELECT 1 FROM public.{name} WHERE paid_at IS NOT NULL AND status IN ('PAID','APPLY_FAILED')"
    for name in PAYMENT_TABLES
)
IDLE = f"""CASE
 WHEN EXISTS (SELECT 1 FROM public.campaign_schedules WHERE status='RUNNING') THEN 'campaign'
 WHEN EXISTS ({PENDING}) THEN 'payment'
 ELSE 'idle' END"""


def require_idle(state):
    need(state != "campaign", "campaign_in_progress")
    need(state != "payment", "paid_orders_pending")
    need(state == "idle", "readiness_result")


CHECK = '''
import asyncio,json
from sqlalchemy import text
from app import models
from app.db.session import engine
from app.db.base import Base

async def main():
 async with engine.connect() as conn:
  await conn.execute(text("SET TRANSACTION READ ONLY"))
  await conn.execute(text("SET LOCAL lock_timeout='3s'"))
  await conn.execute(text("SET LOCAL statement_timeout='20s'"))
  await conn.execute(text("SET LOCAL search_path TO public"))
  cols=await conn.exec_driver_sql("SELECT table_name,column_name FROM information_schema.columns WHERE table_schema='public'")
  expected={(t.name, c.name) for t in Base.metadata.tables.values() for c in t.columns}
  live={(t,c) for t,c in cols}
  flags=(await conn.exec_driver_sql("""
SELECT current_setting('server_version_num')::int >= 150000,
       pg_database_size(current_database()),
       has_schema_privilege('public','CREATE'),
       has_column_privilege('public.reseller_profiles','id','REFERENCES'),
       @IDLE@
""")).one()
  print(json.dumps([len(Base.metadata.tables),len(expected),expected <= live,*flags]))
 await engine.dispose()
asyncio.run(main())
'''.replace("@IDLE@", IDLE)


def inspect(u, j, container):
    check = json.loads(u.run("docker","exec",container,"python","-B","-c",CHECK))
    names, cols, matches, version, size, create, fk, idle = check
    need(names==89 and cols==810 and matches is True, "models_unavailable")
    need(version is True and create is True and fk is True, "schema_access")
    require_idle(idle)
    # Use the actual disk size as a conservative estimate. The real proof
    # follows in the isolated 1 GiB restore appliance while the shop is live.
    need(type(size) is int and size>0 and shutil.disk_usage(u.JOURNALS).free>2*size, "checkpoint_space")
    ledger.snapshot(u, j, allow_channels=True)


def idle(u, j):
    session = u.postgres.Snapshot(j["database"]["container_id"])
    try:
        session.query("BEGIN READ ONLY; SET LOCAL lock_timeout='3s'; SET LOCAL statement_timeout='20s';")
        rows = session.query("SELECT " + IDLE + ";")
        need(len(rows) == 1, "readiness_result")
        require_idle(rows[0])
    finally:
        session.close()


def rehearse(u, j, root):
    # This first PG snapshot can include unrelated live transactions.
    # It must match its own export, never a later snapshot from the stopped shop.
    db = j["database"]
    path = root / "online-preflight.dump"
    refs = u.postgres.database_dump(db["container_id"],path,required=ledger.REQUIRED,policy=ledger.POLICY)
    mode = path.lstat()
    need(stat.S_ISREG(mode.st_mode) and mode.st_nlink==1 and not mode.st_uid and not mode.st_mode&0o077,
         "online_copy")
    pin = u.safety.sha(path)
    ledger._restore(u,db,path,refs)
    need(u.safety.sha(path)==pin, "online_copy_changed")
    u.safety.fsync_dir(root)
    return dict(sha256=pin,tables=len(refs),restored=True)
