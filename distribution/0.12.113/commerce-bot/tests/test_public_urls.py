from pathlib import Path
import importlib.util
from types import SimpleNamespace
import unittest

spec=importlib.util.spec_from_file_location("public_urls",Path(__file__).parents[1]/"app/services/public_urls.py")
urls=importlib.util.module_from_spec(spec);spec.loader.exec_module(urls)


def settings(**overrides):
    return SimpleNamespace(**{"bot_name":"Example VPN","seller_cabinet_public_url":"",
        "vpn_platform_base_url":"https://panel.example.invalid","subscription_public_url":"https://sub.example.invalid",
        "public_base_url":"https://shop.example.invalid",**overrides})


class PublicURLs(unittest.TestCase):
    def test_seller_login_uses_panel_when_subscriptions_have_a_separate_server(self):
        self.assertEqual(urls.seller_origin(settings()),"https://panel.example.invalid")
        self.assertEqual(urls.seller_origin(settings(seller_cabinet_public_url="https://cabinet.example.invalid:8443/")),"https://cabinet.example.invalid:8443")

    def test_invalid_explicit_origin_does_not_silently_select_another_site(self):
        for value in ["http://site.invalid","https://user:pass@site.invalid","https://@site.invalid","https://site.invalid/path","https://site.invalid/?token=secret","https://site.invalid/#fragment","https://site.invalid:0","https://site.invalid:70000","https://site.invalid\n","https://site.invalid:bad"]:
            with self.subTest(value=value),self.assertRaises(ValueError):urls.seller_origin(settings(seller_cabinet_public_url=value))

    def test_legacy_remnawave_configuration_keeps_its_configured_public_url(self):
        self.assertEqual(urls.seller_origin(settings(vpn_platform_base_url="")),"https://sub.example.invalid")
        self.assertEqual(urls.seller_origin(settings(vpn_platform_base_url="",subscription_public_url="")),"https://shop.example.invalid")

    def test_reminder_follows_current_subscription_address_and_brand(self):
        message=urls.subscription_reminder_text(settings())
        self.assertIn("Example VPN",message);self.assertIn("sub.example.invalid",message)
        self.assertNotIn("panel.example.invalid",message);self.assertNotIn("shop.example.invalid",message)
        changed=urls.subscription_reminder_text(settings(subscription_public_url="https://new.example.invalid:8443"))
        self.assertIn("new.example.invalid:8443",changed);self.assertNotIn("sub.example.invalid",changed)

    def test_missing_subscription_origin_keeps_useful_text_without_a_vendor_address(self):
        message=urls.subscription_reminder_text(settings(subscription_public_url="",vpn_platform_base_url=""))
        self.assertIn("с актуальным адресом",message);self.assertNotIn(".click",message)


if __name__=="__main__":unittest.main()
