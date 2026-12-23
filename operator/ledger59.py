"""M62 adopted commerce ledger. Internal, never prints or serializes customer rows.

The caller holds the maintenance lock and fences all payment and application
writers before taking the baseline and its backup. This module never starts an
application, imports its environment, or restores into the source database.
The only permitted drift of existing data during cutover is the advancing
heartbeat of control_center_settings. The dump must match its baseline exactly.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat


# All ORM tables of 2.1.26. Keep any additional user-schema tables in the
# comparison as well, but do not disclose their names in the returned ledger.
REQUIRED = frozenset("public." + name for name in """
admin_audit_logs affiliate_commissions affiliate_manual_payouts affiliate_payout_notices
affiliate_settings affiliate_withdrawals app_migrations auto_promo_rules automation_settings
backup_settings branded_subscription_links broadcast_deliveries_v2 broadcasts_v2
campaign_queue_settings campaign_schedules checkout_requests commerce_settings control_center_settings
customer_device_purchases customer_native_orders customer_payment_receipts
customer_subscription_deletions device_purchases device_settings legacy_customers legacy_subscriptions
legacy_transactions manual_payment_proofs marketing_preferences migration_records migration_runs
node_health_state notification_logs notification_settings orders payment_gateways plans
promo_activations promo_codes promo_order_usages referral_codes referral_relations referral_rewards_v2
referral_settings reseller_account_bindings reseller_commissions reseller_management_audits
reseller_order_terms reseller_owner_price_audits reseller_plan_prices reseller_price_audits
reseller_profiles reseller_shopping_contexts sales_campaign_deliveries sales_campaigns sales_settings
seller_login_challenges seller_sessions server_favorites setup_platforms store_action_audits
store_issuances store_policies subscription_reminder_recipients subscription_reminder_runs
support_messages support_settings support_tickets system_settings telegram_order_terms telegram_users
ui_buttons ui_emoji_assets ui_emoji_packs ui_media ui_settings ui_texts vpn_accounts
vpn_sync_exclusions web_checkout_terms web_customer_sessions web_customers web_identities web_orders
web_support_messages web_support_tickets web_telegram_challenges web_vpn_accounts
yoomoney_payment_events
""".split())
CHANNELS = "public.reseller_store_channels"
CONTROL = "public.control_center_settings"
EMPTY = {"count": 0, "rows_md5": "d41d8cd98f00b204e9800998ecf8427e"}
POLICY = 2
HEX = re.compile("[0-9a-f]{64}")
OPERATION = "pauk-commerce-2.1.26-to-2.1.28"

# Same monitor projection as the adopt/refresh rehearsal. Compare only timestamp
# numbers outside the digest to disallow clock reversal and changes back to NULL.
MONITOR = """
SELECT json_build_object(
 'settings', encode(sha256(convert_to((to_jsonb(c)-'last_nodes_check_at'-'updated_at')::text,'UTF8')),'hex'),
 'checked_us', (extract(epoch FROM last_nodes_check_at)*1000000)::bigint,
 'updated_us', (extract(epoch FROM updated_at)*1000000)::bigint)
FROM public.control_center_settings c ORDER BY id LIMIT 2;
"""

# An empty table has the same row fingerprint after a column change. Independently
# bind all existing table definitions, including defaults and local constraints.
DEFINITIONS = """
WITH rel AS (
 SELECT c.oid, format('%I.%I',s.schemaname,s.tablename) AS key
 FROM pg_catalog.pg_tables s JOIN pg_namespace n ON n.nspname=s.schemaname
 JOIN pg_class c ON c.relnamespace=n.oid AND c.relname=s.tablename
 WHERE s.schemaname !~ '^pg_' AND s.schemaname <> 'information_schema'
 AND (s.schemaname,s.tablename) <> ('public','reseller_store_channels')
), shapes AS (
 SELECT key,
   (SELECT jsonb_agg(jsonb_build_array(a.attname,format_type(a.atttypid,a.atttypmod),
            a.attnotnull,a.attidentity,a.attgenerated,pg_get_expr(d.adbin,d.adrelid)) ORDER BY a.attnum)
      FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
      WHERE a.attrelid=rel.oid AND a.attnum>0 AND NOT a.attisdropped) AS cols,
   (SELECT jsonb_agg(jsonb_build_array(k.conname,pg_get_constraintdef(k.oid)) ORDER BY k.conname)
      FROM pg_constraint k WHERE k.conrelid=rel.oid) AS constraints
 FROM rel
)
SELECT encode(sha256(convert_to(jsonb_agg(to_jsonb(shapes) ORDER BY key COLLATE "C")::text,'UTF8')),'hex')
FROM shapes;
"""

# Verify the new table before accepting an empty fingerprint. Nothing in this
# query selects the contents of the channel configuration or the token.
CHANNEL_SHAPE = """
WITH attrs AS (
 SELECT attname, attnum, format_type(atttypid, atttypmod) AS typ, attnotnull
 FROM pg_attribute WHERE attrelid='public.reseller_store_channels'::regclass
 AND attnum>0 AND NOT attisdropped
), rules AS (
 SELECT * FROM pg_constraint WHERE conrelid='public.reseller_store_channels'::regclass
)
SELECT (
 (SELECT array_agg(attname::text||':'||typ||':'||attnotnull::text ORDER BY attnum) FROM attrs) =
 ARRAY['profile_id:integer:true','brand_name:character varying(64):true',
       'description:character varying(240):true','accent:character varying(7):true',
       'site_enabled:boolean:true','bot_id:bigint:false','bot_username:character varying(32):false',
       'bot_status:character varying(16):true','bot_ciphertext:character varying(512):false',
       'bot_reviewed_by:character varying(36):false','bot_reviewed_at:timestamp with time zone:false',
       'version:integer:true','updated_at:timestamp with time zone:true']
 AND EXISTS(SELECT 1 FROM rules WHERE contype='p' AND conkey=ARRAY[1]::smallint[])
 AND EXISTS(SELECT 1 FROM rules WHERE contype='u' AND conkey=ARRAY[6]::smallint[])
 AND EXISTS(SELECT 1 FROM rules WHERE contype='f' AND conkey=ARRAY[1]::smallint[]
            AND confrelid='public.reseller_profiles'::regclass AND confdeltype='r' AND convalidated
            AND confkey=ARRAY[(SELECT attnum FROM pg_attribute
                      WHERE attrelid='public.reseller_profiles'::regclass AND attname='id')])
)::integer;
"""


class LedgerError(RuntimeError):
    """Fixed diagnostic only. Never include captured subprocess output."""


def _check(condition, reason):
    if not condition:
        raise LedgerError(reason)


def _sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _hex(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def _source(u, journal):
    db = journal["database"]
    project = journal["context"]["project"]
    _check(_hex(db["container_id"]) and re.fullmatch("sha256:[0-9a-f]{64}", db["image_id"])
           and _hex(db["environment_sha256"]) and type(project) is str and project
           and all(type(db[k]) is int and 0 < db[k] < 2**31 for k in ("uid","gid")),
           "invalid database identity")
    current = u.legacy.inspect(db["container_id"])
    labels = current["Config"].get("Labels") or {}
    settings = u.legacy.environment(current)
    _check(current["Id"] == db["container_id"] and current["Image"] == db["image_id"]
           and current["State"]["Running"] is True and settings.get("POSTGRES_DB") == db["name"]
           and u.legacy.env_digest(settings) == db["environment_sha256"]
           and labels.get("com.docker.compose.project") == project, "database identity changed")
    return _sha([project, db["container_id"], db["image_id"], db["name"],
                 db["environment_sha256"], db["uid"], db["gid"]])


def _normalized(u, refs):
    u.postgres.references.validate(refs, REQUIRED, POLICY)
    result = {}
    for key, row in refs.items():
        name = key if key in REQUIRED or key == CHANNELS else "other:" + _sha(key)
        _check(name not in result, "duplicate table identity")
        result[name] = dict(row)
    return result


def _validated(record):
    _check(type(record) is dict and set(record) == {"operation","source","tables","monitor","schema_sha256","sha256"}
           and record["operation"] == OPERATION and _hex(record["source"]) and _hex(record["schema_sha256"])
           and record["sha256"] == _sha({k:v for k,v in record.items() if k != "sha256"}),
           "invalid ledger")
    refs = record["tables"]
    _check(type(refs) is dict and REQUIRED <= refs.keys() and len(refs) <= 4096, "incomplete table inventory")
    for name, row in refs.items():
        _check(name in REQUIRED or name == CHANNELS or re.fullmatch("other:[0-9a-f]{64}", name),
               "invalid table identity")
        _check(type(row) is dict and set(row) == {"count","rows_md5"} and type(row["count"]) is int
               and 0 <= row["count"] < 2**63 and type(row["rows_md5"]) is str
               and re.fullmatch("[0-9a-f]{32}", row["rows_md5"])
               and (row["count"] > 0 or row == EMPTY), "invalid reference")
    _check(CHANNELS not in refs or refs[CHANNELS] == EMPTY, "channel settings already in use")
    monitor = record["monitor"]
    _check(refs[CONTROL]["count"] == 1 and type(monitor) is dict and set(monitor) == {"settings","checked_us","updated_us"}
           and _hex(monitor["settings"]) and type(monitor["updated_us"]) is int
           and (monitor["checked_us"] is None or type(monitor["checked_us"]) is int), "invalid monitor projection")
    return refs


def snapshot(u, journal, *, allow_channels=False):
    """Capture a single read-only PostgreSQL view. Never return table contents."""
    try:
        _check(type(allow_channels) is bool, "invalid mode")
        source = _source(u, journal)
        pg = u.postgres
        session = pg.Snapshot(journal["database"]["container_id"])
        try:
            session.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;")
            refs = _normalized(u, pg.decode_tables(session.query(pg.references.sql(POLICY)), REQUIRED, policy=POLICY))
            if CHANNELS in refs:
                _check(allow_channels and session.query(CHANNEL_SHAPE) == ["1"], "unexpected channel table")
            settings, = session.query(MONITOR)
            shape, = session.query(DEFINITIONS)
            result = dict(operation=OPERATION, source=source, tables=refs, schema_sha256=shape,
                          monitor=json.loads(settings,object_pairs_hook=pg.references.unique))
        finally:
            session.close()
        _check(_source(u, journal) == source, "source changed during snapshot")
        result["sha256"] = _sha(result)
        _validated(result)
        return result
    except LedgerError:
        raise
    except Exception:
        raise LedgerError("commerce snapshot failed") from None


def compare(before, after):
    """Require the additive migration and preserve all pre-existing table rows."""
    try:
        old, new = _validated(before), _validated(after)
        _check(before["source"] == after["source"], "different database")
        _check(before["schema_sha256"] == after["schema_sha256"], "existing column or constraint changed")
        _check(new.keys() == old.keys() | {CHANNELS}, "unexpected table inventory")
        _check(all(old[k] == new[k] for k in old if k != CONTROL), "existing table data changed")
        left, right = before["monitor"], after["monitor"]
        _check(left["settings"] == right["settings"], "monitor configuration changed")
        for field in ("checked_us","updated_us"):
            _check(left[field] is None or right[field] is not None and right[field] >= left[field],
                   "monitor time went backwards")
        _check((old[CONTROL] == new[CONTROL]) == (left == right), "inconsistent monitor projection")
        return {"old_tables": len(old), "new_tables": len(new), "monitor_changed": left != right,
                "channels_added": CHANNELS not in old, "channels_empty": True}
    except LedgerError:
        raise
    except Exception:
        raise LedgerError("invalid ledger comparison") from None


def _paths(u, folder):
    base = Path(folder)
    _check(base.is_absolute() and base.resolve(strict=True) == base, "invalid checkpoint path")
    u.safety.safe_parents(base)
    info = base.lstat()
    _check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
           "private checkpoint directory required")
    return base/"database.dump", base/"database-verification.json"


def _file_sha(u, path):
    info = path.lstat()
    _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0 and not info.st_mode & 0o077,
           "invalid private checkpoint file")
    digest = u.safety.sha(path)
    _check(_hex(digest), "invalid file hash")
    return digest


def _restore(u, db, dump, expected):
    restored = u.postgres.inspect_dump(dump, db["image_id"], db["uid"], db["gid"],
                                       expected, required=REQUIRED, policy=POLICY)
    _check(restored["restored"] is True and restored["source_snapshot_matched"] is True
           and restored["network"] == "none" and type(restored["host_mounts"]) is int
           and restored["host_mounts"] == 0 and restored["postgres_image"] == db["image_id"]
           and type(restored["tables"]) is int and restored["tables"] == len(expected)
           and type(restored["table_reference_policy"]) is int and restored["table_reference_policy"] == POLICY
           and _normalized(u, restored["table_reference"]) == _normalized(u, expected),
           "isolated restore evidence mismatch")


def _receipt(before, dump_sha):
    refs = _validated(before)
    return dict(operation=OPERATION, source=before["source"], snapshot_sha256=before["sha256"],
                database_dump_sha256=dump_sha, table_reference_policy=POLICY,
                table_reference_sha256=_sha(refs), tables=len(refs), restored=True,
                source_snapshot_matched=True, network="none", host_mounts=0)


def backup(u, journal, folder, before):
    """Make an exclusive checkpoint and verify it by restoring into native tmpfs."""
    try:
        refs = _validated(before)
        _check(_source(u, journal) == before["source"], "incorrect checkpoint database")
        dump, report = _paths(u, folder)
        _check(not os.path.lexists(dump) and not os.path.lexists(report), "use a fresh checkpoint directory")
        db = journal["database"]
        expected = u.postgres.database_dump(db["container_id"], dump, required=REQUIRED, policy=POLICY)
        _check(_normalized(u, expected) == refs, "source changed before checkpoint")
        digest = _file_sha(u, dump)
        _restore(u, db, dump, expected)
        _check(_file_sha(u, dump) == digest and _source(u, journal) == before["source"],
               "database or checkpoint changed during restore")
        _check(not os.path.lexists(report), "checkpoint evidence already exists")
        receipt = _receipt(before, digest)
        u.safety.atomic_json(report, receipt)
        evidence = dict(receipt, database_verification_sha256=_file_sha(u, report))
        verify(u, journal, folder, before, evidence)
        return evidence
    except LedgerError:
        raise
    except Exception:
        raise LedgerError("commerce checkpoint failed") from None


def verify(u, journal, folder, before, evidence, *, restore=False):
    """Revalidate a checkpoint against trusted evidence. No writes to the source.

    restore=True runs another isolated pg_restore. Resolve auxiliary table
    identities from the snapshot of the *same* database, without persisting
    their names. Only rows of the saved baseline are expected in the dump.
    """
    try:
        refs = _validated(before)
        _check(type(restore) is bool and _source(u, journal) == before["source"], "incorrect checkpoint source")
        dump, report = _paths(u, folder)
        digest, report_digest = _file_sha(u, dump), _file_sha(u, report)
        receipt = _receipt(before, digest)
        expected = dict(receipt, database_verification_sha256=report_digest)
        _check(_sha(evidence) == _sha(expected), "checkpoint evidence changed")
        raw = u.safety.read_file(report, limit=16384)
        _check(hashlib.sha256(raw).hexdigest() == report_digest
               and _sha(json.loads(raw, object_pairs_hook=u.postgres.references.unique)) == _sha(receipt),
               "checkpoint receipt changed")
        if restore:
            original = refs
            if any(k.startswith("other:") for k in refs):
                session = u.postgres.Snapshot(journal["database"]["container_id"])
                try:
                    session.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;")
                    names = session.query(r"""
SELECT json_build_object('table',format('%I.%I',schemaname,tablename),'count',0,
                         'rows_md5','d41d8cd98f00b204e9800998ecf8427e')
FROM pg_tables WHERE schemaname !~ '^pg_' AND schemaname <> 'information_schema';
""")
                    current = u.postgres.decode_tables(names, REQUIRED, policy=POLICY)
                    lookup = {"other:"+_sha(key): key for key in current if key not in REQUIRED and key != CHANNELS}
                    original = {(lookup[k] if k.startswith("other:") else k):v for k,v in refs.items()}
                finally:
                    session.close()
            _restore(u, journal["database"], dump, original)
            _check(_file_sha(u, dump) == digest and _file_sha(u, report) == report_digest
                   and _source(u, journal) == before["source"], "checkpoint changed during validation")
        return expected
    except LedgerError:
        raise
    except Exception:
        raise LedgerError("checkpoint validation failed") from None
