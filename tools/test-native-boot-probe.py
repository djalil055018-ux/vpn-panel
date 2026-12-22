#!/usr/bin/env python3
"""Offline tests for the native boot grace. No sockets or real signals."""
from contextlib import redirect_stderr, redirect_stdout
import http.client
import importlib.util
import io
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

SOURCE = Path(__file__).resolve().parents[1] / "distribution/0.12.113/support/native_boot_probe.py"
spec = importlib.util.spec_from_file_location("native_boot_probe", SOURCE)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

HEALTH = b'{"version":"0.1.178","status":"ok"}'


def reply(body=HEALTH, *, status=200, headers=b""):
    """Drive the real HTTP parser with an in-memory stream."""
    stream = io.BytesIO(b"HTTP/1.1 %d Test\r\n" % status + headers + b"\r\n" + body)
    response = http.client.HTTPResponse(SimpleNamespace(makefile=lambda _: stream))
    response.begin()
    return response


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.sleeps = []
        self.alarm = Mock(SIGALRM=14, ITIMER_REAL=0)
        self.old = object()
        self.alarm.signal.return_value = self.old
        self.http = Mock()
        self.conn = self.http.return_value
        self.conn.getresponse.side_effect = reply
        clock = SimpleNamespace(monotonic=lambda: self.now, sleep=self.sleep)
        for stub in (patch.object(probe, "time", clock), patch.object(probe, "signal", self.alarm),
                     patch.object(probe.http.client, "HTTPConnection", self.http)):
            stub.start()
            self.addCleanup(stub.stop)

    def sleep(self, seconds):
        self.assertGreater(seconds, 0)
        self.assertLessEqual(seconds, min(0.5, 120.0 - self.now))
        self.sleeps.append(seconds)
        self.now += seconds

    def run_probe(self, expected):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(probe.main(), expected)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "" if expected == 0 else
                         "Native controller startup grace expired after 20s. Scheduled jobs will run.\n")
        self.assertEqual(self.alarm.signal.call_args_list, [call(14, probe.expire), call(14, self.old)])
        self.assertEqual(self.alarm.setitimer.call_args_list, [call(0, 20.0), call(0, 0)])
        self.assertEqual(self.conn.close.call_count, self.http.call_count)

    def test_fixed_local_get_ignores_proxy_and_secret_environment(self):
        with patch.dict(os.environ, {"HTTP_PROXY": "http://proxy.invalid", "DATABASE_URL": "not-for-http",
                                     "ADMIN_TOKEN": "private", "LISTEN_ADDR": "example.invalid:9999"}):
            self.run_probe(0)
        self.http.assert_called_once_with("127.0.0.1", 8080, timeout=1.0)
        self.conn.request.assert_called_once_with("GET", "/healthz")
        self.assertEqual(self.sleeps, [])

    def test_redirect_is_never_followed_then_healthy(self):
        self.conn.getresponse.side_effect = [reply(status=302, headers=b"Location: http://other.invalid/\r\n"),
                                             reply()]
        self.run_probe(0)
        self.assertEqual(self.http.call_args_list, [call("127.0.0.1", 8080, timeout=1.0)] * 2)
        self.assertEqual(self.conn.request.call_args_list, [call("GET", "/healthz")] * 2)

    def test_malformed_or_unexpected_responses_are_retried(self):
        bad = [b"", b"invalid", b"\xff", b"null", b"[]", b'{"version":178}', b'{"version":"0.1.178"}', b'{"version":"0.1.178","status":"failed"}', b'{"version":"0.1.150"}',
               b'{"version":false,"version":"0.1.178"}', b'{"version":"0.1.178","x":NaN}',
               b"[" * 1500 + b"]" * 1500]
        self.conn.getresponse.side_effect = [reply(b) for b in bad] + [reply(status=503), reply()]
        self.run_probe(0)
        self.assertEqual(len(self.sleeps), len(bad) + 1)

    def test_connection_and_protocol_errors_recover_without_logging_payloads(self):
        self.conn.getresponse.side_effect = [ConnectionRefusedError("private"), TimeoutError("private"),
                                             http.client.BadStatusLine("private"), reply()]
        self.run_probe(0)
        self.assertEqual(len(self.sleeps), 3)

    def test_exact_limit_accepted_oversize_or_truncated_body_rejected(self):
        exact = HEALTH.ljust(4096, b" ")
        too_long = reply(exact + b" ")
        too_long.read = Mock(wraps=too_long.read)
        declared = reply(headers=b"Content-Length: 4097\r\n")
        declared.read = Mock(wraps=declared.read)
        short = reply(headers=b"Content-Length: 4096\r\n")
        self.conn.getresponse.side_effect = [too_long, declared, short, reply(exact, headers=b"Content-Length: 4096\r\n")]
        self.run_probe(0)
        too_long.read.assert_called_once_with(4097)
        declared.read.assert_not_called()
        self.assertEqual(len(self.sleeps), 3)

    def test_expiry_returns_75_without_disclosing_reply(self):
        self.conn.getresponse.side_effect = lambda: reply(b'{"version":"private"}')
        self.run_probe(75)
        self.assertEqual(self.now, 120.0)
        self.assertEqual(self.http.call_count, 40)

    def test_final_socket_timeout_and_sleep_fit_remaining_budget(self):
        def slow():
            if self.http.call_count == 1:
                self.now = 119.25
            return reply(status=503)
        self.conn.getresponse.side_effect = slow
        self.run_probe(75)
        self.assertEqual(self.http.call_args_list[-1], call("127.0.0.1", 8080, timeout=0.25))
        self.assertEqual(self.sleeps, [0.5, 0.25])
        self.assertEqual(self.now, 120.0)

    def test_late_healthy_result_does_not_count_as_ready(self):
        def late():
            self.now = 120.0
            return reply()
        self.conn.getresponse.side_effect = late
        self.run_probe(75)
        self.assertEqual(self.sleeps, [])

    def test_alarm_expires_inside_stalled_stream_and_closes_response(self):
        def blocked(_limit):
            self.now = 120.0
            handler = self.alarm.signal.call_args.args[1]
            handler(14, None)
        response = reply()
        response.read = blocked
        self.conn.getresponse.side_effect = [response]
        self.run_probe(75)
        self.assertTrue(response.closed)
        self.assertEqual(self.sleeps, [])

    def test_unexpected_fault_is_not_relabelled_as_normal_expiry(self):
        self.conn.getresponse.side_effect = RuntimeError("internal fault")
        with self.assertRaises(RuntimeError):
            probe.main()
        self.conn.close.assert_called_once_with()
        self.alarm.setitimer.assert_called_with(0, 0)
        self.alarm.signal.assert_called_with(14, self.old)


if __name__ == "__main__":
    unittest.main(verbosity=2)
