#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('reference_tested',ROOT/'distribution/0.12.113/support/postgres_reference.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


class ReferenceTests(unittest.TestCase):
    def row(self,name='public.orders',count=1,digest='a'*32):
        return json.dumps({'table':name,'count':count,'rows_md5':digest})

    def test_authenticated_version_selects_scope_without_guessing(self):
        self.assertEqual(m.manifest_policy({'schema_version':1}),1)
        self.assertEqual(m.manifest_policy({'schema_version':2,'table_reference_policy':2}),2)
        for value in [{'schema_version':True},{'schema_version':2},
                      {'schema_version':1,'table_reference_policy':2},
                      {'schema_version':2,'table_reference_policy':1},
                      {'schema_version':2,'table_reference_policy':True},
                      {'schema_version':3,'table_reference_policy':2}]:
            with self.subTest(value=value),self.assertRaises(ValueError):m.manifest_policy(value)

    def test_legacy_cannot_claim_auxiliary_schemas(self):
        m.decode([self.row()],{'public.orders'},1)
        with self.assertRaises(ValueError):m.decode([self.row('billing.orders')],set(),1)

    def test_quoted_dots_and_quotes_keep_distinct_table_identities(self):
        names=['public.orders','"a.b".c','a."b.c"','"Upper"."Ta""ble"','"схема"."таблица"']
        actual=m.decode([self.row(n) for n in names],{'public.orders'})
        self.assertEqual(set(actual),set(names))

    def test_duplicate_table_or_json_key_is_rejected(self):
        for lines in [[self.row(),self.row()],
                      ['{"table":"public.orders","count":1,"count":2,"rows_md5":"'+'a'*32+'"}']]:
            with self.assertRaises(ValueError):m.decode(lines,{'public.orders'})

    def test_invalid_counts_and_row_hashes_are_rejected(self):
        for count in [True,-1,1.5,2**63]:
            with self.subTest(count=count),self.assertRaises(ValueError):m.decode([self.row(count=count)],set())
        for digest in ['x'*32,'a'*31,'A'*32,None]:
            with self.subTest(digest=digest),self.assertRaises(ValueError):m.decode([self.row(digest=digest)],set())

    def test_missing_required_tables_is_rejected(self):
        with self.assertRaises(ValueError):m.decode([self.row('public.other')],{'public.orders'})

    def test_system_schemas_and_malformed_qualified_names_are_rejected(self):
        for name in ['pg_catalog.pg_class','"pg_toast".t','information_schema.tables',
                     'public','a.b.c','a."unfinished','public.','public.t\x00x']:
            with self.subTest(name=name),self.assertRaises(ValueError):m.decode([self.row(name)],set())

    def test_reference_collection_is_bounded(self):
        previous=m.MAX_TABLES
        try:
            m.MAX_TABLES=2
            with self.assertRaises(ValueError):m.decode([self.row('a.a'),self.row('a.b'),self.row('a.c')],set())
        finally:m.MAX_TABLES=previous

    def test_unknown_row_fields_and_empty_collections_are_rejected(self):
        with self.assertRaises(ValueError):m.decode([],set())
        value=json.loads(self.row());value['ignored']='untrusted'
        with self.assertRaises(ValueError):m.decode([json.dumps(value)],set())


if __name__=='__main__':unittest.main(verbosity=2)
