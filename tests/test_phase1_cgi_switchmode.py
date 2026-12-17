import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase1"))

import probe_cgi_switchmode  # noqa: E402


class CgiSwitchModeSafetyTests(unittest.TestCase):
    def test_switch_mode_xml_matches_documented_payload(self):
        xml = probe_cgi_switchmode.SWITCH_MODE_ENABLE_XML
        self.assertIsInstance(xml, bytes)
        self.assertIn(b"<function>switchMode</function>", xml)
        self.assertIn(b"<switchType>1</switchType>", xml)
        self.assertIn(b"<request>", xml)
        self.assertIn(b"</api>", xml)

    def test_cgi_post_targets_only_cgi_without_following_redirects(self):
        class FakeResp:
            status_code = 200
            headers = {"Content-Type": "text/xml"}
            content = b"<api version='1.0'><header><function>switchMode</function></header><body><errcode>0</errcode></body></api>"

        class FakeSession:
            def __init__(self):
                self.calls = []

            def post(self, url, **kwargs):
                self.calls.append((url, kwargs))
                return FakeResp()

        session = FakeSession()
        with tempfile.TemporaryDirectory() as tmp:
            result = probe_cgi_switchmode.cgi_post(
                session,
                "http://192.168.8.1",
                probe_cgi_switchmode.SWITCH_MODE_ENABLE_XML,
                "switchmode-enable",
                Path(tmp),
            )
            raw = Path(tmp) / "switchmode-enable-CGI.bin"
            self.assertTrue(raw.exists())
        url, kwargs = session.calls[0]
        self.assertEqual(url, "http://192.168.8.1/CGI")
        self.assertEqual(kwargs["data"], probe_cgi_switchmode.SWITCH_MODE_ENABLE_XML)
        self.assertIs(kwargs["allow_redirects"], False)
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(result["endpoint"], "CGI")
        self.assertEqual(result["errcode"], "0")
        self.assertEqual(result["method"], "POST")

    def test_port_states_connect_only(self):
        class FakeSocket:
            def __init__(self, family, type_):
                self.port = None

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def settimeout(self, timeout):
                pass

            def connect_ex(self, addr):
                self.port = addr[1]
                return 0 if addr[1] == 23 else 111

        def make_sock(family, type_):
            return FakeSocket(family, type_)

        with mock.patch.object(probe_cgi_switchmode.socket, "socket", side_effect=make_sock):
            states = probe_cgi_switchmode.port_states("192.168.8.1", [23, 8023, 5555, 22])
        self.assertEqual(states, {"23": True, "8023": False, "5555": False, "22": False})

    def test_http_reachable_uses_unauthenticated_get(self):
        class FakeResp:
            status_code = 200
            headers = {}
            content = b"<response><SesInfo>x</SesInfo><TokInfo>y</TokInfo></response>"

        class FakeSession:
            def __init__(self):
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append((url, kwargs))
                return FakeResp()

        session = FakeSession()
        self.assertTrue(probe_cgi_switchmode.http_reachable(session, "http://192.168.8.1", timeout=1))
        self.assertEqual(session.calls[0][0], "http://192.168.8.1/api/webserver/SesTokInfo")
        self.assertIs(session.calls[0][1]["allow_redirects"], False)


if __name__ == "__main__":
    unittest.main()
