#!/usr/bin/env python3
"""Preservation rules for adoption of an older custom bot image."""
import importlib.util
from pathlib import Path
import unittest

path=Path(__file__).parents[1]/'distribution/0.12.113/support/commerce_legacy.py'
spec=importlib.util.spec_from_file_location('legacy',path)
legacy=importlib.util.module_from_spec(spec);spec.loader.exec_module(legacy)


def obj(values):return {'Config':{'Env':[k+'='+v for k,v in values.items()]}}


class PreservationTests(unittest.TestCase):
    def test_credentials_baked_into_old_image_are_preserved(self):
        values={'BOT_TOKEN':'fixture:private','DATABASE_URL':'postgresql://fixture',
                'PAUK_STORE_DIRECTORY_KEY':'fixture-key','BOT_NAME':'Магазин $ #',
                'PATH':'/usr/local/bin','PYTHON_VERSION':'3.14.9'}
        actual=legacy.preserved_environment(obj(values),obj(values))
        self.assertEqual(set(actual),set(values)-{'PATH','PYTHON_VERSION'})

    def test_explicit_base_image_overrides_are_preserved(self):
        self.assertEqual(legacy.preserved_environment(obj({'PATH':'/custom/bin','LANG':'ru_RU.UTF-8'}),
            obj({'PATH':'/usr/bin','LANG':'C.UTF-8'})),{'PATH':'/custom/bin','LANG':'ru_RU.UTF-8'})

    def test_config_dollar_escaping_is_decoded_once(self):
        self.assertEqual(legacy.rendered_environment({'environment':{'name':'Мой $$ магазин $$$$ # "цена"','empty':'','unset':None}}),
                         {'name':'Мой $ магазин $$ # "цена"','empty':'','unset':None})

    def test_environment_values_preserve_equal_signs(self):
        self.assertEqual(legacy.environment(obj({'KEY':'one=two=='})),{'KEY':'one=two=='})


if __name__=='__main__':unittest.main(verbosity=2)
