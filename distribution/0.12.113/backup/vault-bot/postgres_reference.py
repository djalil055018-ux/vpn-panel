"""Versioned row references for PostgreSQL dump verification.

Policy 1 is the historical public-only comparison. Policy 2 covers every user
schema and quotes qualified names so dots/quotes cannot collapse two tables.
The policy is selected from authenticated metadata, never inferred from rows.
"""
from __future__ import annotations
import json
import re

LEGACY_PUBLIC = 1
ALL_USER_SCHEMAS = 2
CURRENT = ALL_USER_SCHEMAS
MAX_TABLES = 4096
MAX_METADATA = 2 * 1024 * 1024
_IDENT = r'(?:[a-z_][a-z0-9_$]*|"(?:[^"\x00]|"")+")'
_QUALIFIED = re.compile(r'(' + _IDENT + r')\.(' + _IDENT + r')\Z')
_MD5 = re.compile(r'[a-f0-9]{32}\Z')


def policy(value):
    if type(value) is not int or value not in (LEGACY_PUBLIC, ALL_USER_SCHEMAS):
        raise ValueError('Unsupported PostgreSQL reference policy')
    return value


def manifest_policy(value):
    """Legacy v1 has no policy field; v2 must explicitly bind policy 2."""
    if not isinstance(value, dict) or type(value.get('schema_version')) is not int:
        raise ValueError('Invalid reference manifest version')
    version = value['schema_version']
    selected = policy(value.get('table_reference_policy', LEGACY_PUBLIC))
    if (version, selected) not in ((1, LEGACY_PUBLIC), (2, ALL_USER_SCHEMAS)):
        raise ValueError('Reference manifest and policy disagree')
    return selected


def sql(selected=CURRENT):
    selected = policy(selected)
    # This is a fixed enum, never a caller-provided SQL clause or identifier.
    where = ("schemaname='public'" if selected == LEGACY_PUBLIC else
             "schemaname !~ '^pg_' AND schemaname <> 'information_schema'")
    name = ("schemaname||'.'||tablename" if selected == LEGACY_PUBLIC else
            "format('%I.%I',schemaname,tablename)")
    return r"""
SET timezone='UTC'; SET datestyle='ISO, YMD'; SET intervalstyle='postgres';
SET statement_timeout='60s';
SELECT format(
 'SELECT json_build_object(''table'',%L,''count'',count(*),''rows_md5'',md5(coalesce(string_agg(md5(row_to_json(t)::text),'''' ORDER BY md5(row_to_json(t)::text)),''''))) FROM %I.%I AS t;',
 """ + name + r""",schemaname,tablename)
FROM pg_tables WHERE """ + where + r""" ORDER BY schemaname,tablename
\gexec
"""


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate reference JSON key')
        result[key] = value
    return result


def _name(name, selected):
    if not isinstance(name, str) or not name or len(name.encode('utf-8')) > 520 or '\x00' in name:
        raise ValueError('Invalid table identity')
    if selected == LEGACY_PUBLIC:
        if not name.startswith('public.') or len(name) <= len('public.'):
            raise ValueError('Legacy reference contains a non-public table')
        return
    match = _QUALIFIED.fullmatch(name)
    if match is None:
        raise ValueError('Invalid qualified table identity')
    schema = match[1]
    if schema.startswith('"'):
        schema = schema[1:-1].replace('""', '"')
    if schema.startswith('pg_') or schema == 'information_schema':
        raise ValueError('System schema in user-table reference')


def validate(tables, required, selected=CURRENT):
    selected = policy(selected)
    if not isinstance(tables, dict) or not 1 <= len(tables) <= MAX_TABLES:
        raise ValueError('Invalid table reference collection')
    if not set(required).issubset(tables):
        raise ValueError('Required database tables are missing')
    for name, row in tables.items():
        _name(name, selected)
        if (not isinstance(row, dict) or set(row) != {'count', 'rows_md5'} or
                type(row['count']) is not int or not 0 <= row['count'] <= 2**63 - 1 or
                not isinstance(row['rows_md5'], str) or not _MD5.fullmatch(row['rows_md5'])):
            raise ValueError('Invalid database table reference')
    return tables


def decode(lines, required, selected=CURRENT):
    selected = policy(selected)
    result, total = {}, 0
    for line in lines:
        total += len(line.encode('utf-8'))
        if total > MAX_METADATA or len(result) >= MAX_TABLES:
            raise ValueError('Table references exceed metadata limit')
        value = json.loads(line, object_pairs_hook=unique)
        if not isinstance(value, dict) or set(value) != {'table', 'count', 'rows_md5'}:
            raise ValueError('Invalid reference row')
        name = value['table']
        _name(name, selected)
        if name in result:
            raise ValueError('Duplicate table identity')
        result[name] = {'count': value['count'], 'rows_md5': value['rows_md5']}
    return validate(result, required, selected)
