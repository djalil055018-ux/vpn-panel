"""No web framework, network, Telegram or database required."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest

source = Path(__file__).resolve().parents[1] / "app/services/request_identity.py"
spec = importlib.util.spec_from_file_location("identity", source)
identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(identity)


def request(headers=None, peer="192.0.2.7"):
    return SimpleNamespace(headers=headers or {}, client=SimpleNamespace(host=peer) if peer else None)


class IdentityTests(unittest.TestCase):
    def test_spoofed_forwarded_headers_cannot_change_rate_limit_identity(self):
        for value in ["203.0.113.9", "1.1.1.1, 203.0.113.9", "arbitrary"]:
            req = request({"x-forwarded-for":value,"cf-connecting-ip":value,"x-real-ip":value,
                           "x-pauk-client-ip":value,"x-pauk-proxy-secret":"wrong","x-pauk-bridge":"wrong","x-pauk-client":"f"*64})
            self.assertEqual(identity.rate_limit_identity(req,"login",bridge_secret="b"*48,proxy_secret="p"*48), "login:192.0.2.7")

    def test_authenticated_proxy_keeps_clients_separate(self):
        for address in ["203.0.113.9", "2001:db8::9"]:
            req=request({"x-pauk-client-ip":address,"x-pauk-proxy-secret":"p"*48})
            self.assertEqual(identity.rate_limit_identity(req,"order",proxy_secret="p"*48),"order:"+address)

    def test_authenticated_bridge_has_priority(self):
        req=request({"x-pauk-client":"f"*64,"x-pauk-bridge":"b"*48,"x-pauk-proxy-secret":"p"*48,"x-pauk-client-ip":"203.0.113.9"})
        self.assertEqual(identity.rate_limit_identity(req,"session",bridge_secret="b"*48,proxy_secret="p"*48),"session:pauk:"+"f"*64)

    def test_bad_signed_ip_or_short_secret_falls_back_to_peer(self):
        for address in ["203.0.113.9, 1.1.1.1", "fe80::1%eth0", " 1.1.1.1", "x"*100, ""]:
            req=request({"x-pauk-client-ip":address,"x-pauk-proxy-secret":"p"*48})
            self.assertEqual(identity.rate_limit_identity(req,"login",proxy_secret="p"*48),"login:192.0.2.7")
        req=request({"x-pauk-client-ip":"1.1.1.1","x-pauk-proxy-secret":"short"})
        self.assertEqual(identity.rate_limit_identity(req,"login",proxy_secret="short"),"login:192.0.2.7")
        req=request({"x-pauk-client-ip":"1.1.1.1","x-pauk-proxy-secret":"é"*48,"x-pauk-bridge":"é"*48})
        self.assertEqual(identity.rate_limit_identity(req,"login",proxy_secret="p"*48,bridge_secret="b"*48),"login:192.0.2.7")

    def test_unknown_peer_and_mapped_ipv4_are_bounded(self):
        self.assertEqual(identity.rate_limit_identity(request(peer=None),"login"),"login:unknown")
        self.assertEqual(identity.rate_limit_identity(request(peer="::ffff:192.0.2.7"),"login"),"login:192.0.2.7")


if __name__ == "__main__":
    unittest.main(verbosity=2)
