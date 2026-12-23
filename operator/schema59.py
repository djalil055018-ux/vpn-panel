"""M62 one-shot additive DDL. Caller owns the maintenance fence and verified dump."""
import bridge59

# No interpolated arguments, app.main, automatic migrations, DML or schema repair.
FIXED_SCRIPT = r'''
import asyncio
from sqlalchemy import inspect
from app.models.store_channels import StoreChannel
from app.db.session import engine

def need(ok):
    if not ok:
        raise RuntimeError("schema")

def old_layout(conn, tables):
    rows = conn.exec_driver_sql("""
      SELECT c.oid, c.relname, a.attnum, a.attname, a.atttypid, a.atttypmod,
             a.attnotnull, pg_get_expr(d.adbin,d.adrelid)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_attribute a ON c.oid=a.attrelid
      LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
      WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p')
      AND a.attnum>0 AND NOT a.attisdropped AND c.relname!='reseller_store_channels'
      ORDER BY c.oid,a.attnum
    """).all()
    cols = {}
    for row in rows:
        cols.setdefault(row[1],set()).add(row[3])
    need(all(set(t.c.keys()) <= cols.get(t.name,set()) for t in tables))
    return rows

def verify(conn, t):
    inspector = inspect(conn)
    cols = inspector.get_columns(t.name,schema="public")
    need(len(cols)==len(t.c)==13)
    for col, field in zip(cols,t.c):
        need(col["name"]==field.name and col["nullable"]==field.nullable)
        need(col["type"].compile(dialect=conn.dialect)==field.type.compile(dialect=conn.dialect))
        need(col["default"]==("now()" if field.name=="updated_at" else None))
    need(inspector.get_pk_constraint(t.name,schema="public")["constrained_columns"]==["profile_id"])
    need([v["column_names"] for v in inspector.get_unique_constraints(t.name,schema="public")]==[["bot_id"]])
    fk, = inspector.get_foreign_keys(t.name,schema="public")
    need(fk["constrained_columns"]==["profile_id"] and fk["referred_columns"]==["id"]
         and fk["referred_table"]=="reseller_profiles" and fk["referred_schema"] in (None,"public")
         and fk["options"].get("ondelete")=="RESTRICT")
    need(conn.exec_driver_sql("""
      SELECT c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity
        AND NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid=c.oid AND
                       (NOT convalidated OR condeferrable OR contype NOT IN ('f','p','u','n')))
        AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid=c.oid AND NOT tgisinternal)
        AND EXISTS (SELECT FROM pg_constraint WHERE conrelid=c.oid AND contype='f'
                    AND confrelid='public.reseller_profiles'::regclass AND confdeltype='r')
      FROM pg_class c WHERE c.oid='public.reseller_store_channels'::regclass
    """).scalar_one() is True)
    idx = conn.exec_driver_sql("""
      SELECT indisprimary, indkey[0], indisunique AND indisvalid AND indisready AND indislive
        AND indimmediate AND indnatts=1 AND indpred IS NULL AND indexprs IS NULL AND NOT indnullsnotdistinct
      FROM pg_index WHERE indrelid='public.reseller_store_channels'::regclass ORDER BY indisprimary DESC
    """).all()
    need([tuple(row) for row in idx]==[(True,1,True),(False,6,True)])
    need(conn.exec_driver_sql("SELECT NOT EXISTS(SELECT FROM public.reseller_store_channels)").scalar_one() is True)

def migrate(conn):
    need(conn.dialect.name=="postgresql" and conn.dialect.server_version_info >= (15,))
    conn.exec_driver_sql("SET LOCAL lock_timeout='3s'")
    conn.exec_driver_sql("SET LOCAL statement_timeout='20s'")
    conn.exec_driver_sql("SET LOCAL search_path TO public")
    need(conn.exec_driver_sql("SELECT current_schema()='public' AND pg_try_advisory_xact_lock(590026,590027)").scalar_one() is True)
    t = StoreChannel.__table__
    tables = [v for v in t.metadata.tables.values() if v is not t]
    need(t.name=="reseller_store_channels" and t.schema is None and len(tables)==89
         and sum(len(v.c) for v in tables)==810)
    before = old_layout(conn,tables)
    if conn.exec_driver_sql("SELECT to_regclass('public.reseller_store_channels') IS NULL").scalar_one():
        t.create(conn,checkfirst=False)
    else:
        conn.exec_driver_sql("LOCK TABLE public.reseller_store_channels IN SHARE MODE NOWAIT")
    verify(conn,t)
    need(old_layout(conn,tables)==before)

async def main():
    try:
        async with engine.begin() as conn:
            await conn.run_sync(migrate)
    finally:
        await engine.dispose()

try:
    asyncio.run(main())
except Exception:
    raise SystemExit(1) from None
print("schema59-ok")
'''


def ensure(u, j, r):
    """Call only after stopping 2.1.26 and verifying its backup, before replacing the bot."""
    try:
        old, current = bridge59.bot(u, j, r)
        if current or old["State"]["Running"] or old["State"]["Status"] != "exited":
            raise ValueError
        bridge59.image(u, r["image"])
        bridge59.render(u, j, r)
        result = bridge59.compose(u, j, r, "run", "--rm", "--no-deps", "-T", "--pull", "never",
                                  "--entrypoint", "python", "bot", "-B", "-c", FIXED_SCRIPT)
        if result.strip() == b"schema59-ok":
            return
    except Exception:
        pass
    raise bridge59.Refused("channel_schema")
