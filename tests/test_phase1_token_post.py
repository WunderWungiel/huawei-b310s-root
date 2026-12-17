import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase1"))

import probe_token_post  # noqa: E402


class TokenPostSafetyTests(unittest.TestCase):
    def test_only_device_mode_is_allowlisted(self):
        self.assertEqual(probe_token_post.TARGET_ENDPOINTS, ("api/device/mode",))
        self.assertEqual(probe_token_post.MODE_ENABLE_BODY, b"<request><mode>2</mode></request>")
        self.assertEqual(probe_token_post.MODE_DISABLE_BODY, b"<request><mode>0</mode></request>")

    def test_post_rejects_non_allowlisted_endpoint_before_request(self):
        class FakeSession:
            def post(self, *args, **kwargs):
                raise AssertionError("post must not be called")

            headers = {"Cookie": "SessionID=x", "__RequestVerificationToken": "tok"}

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                probe_token_post.post_token_only(
                    FakeSession(),
                    "http://192.168.8.1",
                    "api/device/reboot",
                    probe_token_post.MODE_ENABLE_BODY,
                    "mode-enable",
                    Path(tmp),
                )

    def test_post_requires_session_cookie_and_token(self):
        class FakeSession:
            headers = {}

            def post(self, *args, **kwargs):
                raise AssertionError("post must not be called")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                probe_token_post.post_token_only(
                    FakeSession(),
                    "http://192.168.8.1",
                    "api/device/mode",
                    probe_token_post.MODE_ENABLE_BODY,
                    "mode-enable",
                    Path(tmp),
                )

    def test_post_does_not_follow_redirects_and_classifies_error(self):
        class FakeResp:
            status_code = 200
            headers = {}
            content = b'<?xml version="1.0"?><error><code>100002</code></error>'

        class FakeSession:
            headers = {"Cookie": "SessionID=x", "__RequestVerificationToken": "tok"}

            def __init__(self):
                self.calls = []

            def post(self, url, **kwargs):
                self.calls.append((url, kwargs))
                return FakeResp()

        session = FakeSession()
        with tempfile.TemporaryDirectory() as tmp:
            result = probe_token_post.post_token_only(
                session,
                "http://192.168.8.1",
                "api/device/mode",
                probe_token_post.MODE_ENABLE_BODY,
                "mode-enable",
                Path(tmp),
            )
            raw = Path(tmp) / "mode-enable-api_device_mode.bin"
            self.assertTrue(raw.exists())
        url, kwargs = session.calls[0]
        self.assertEqual(url, "http://192.168.8.1/api/device/mode")
        self.assertEqual(kwargs["data"], probe_token_post.MODE_ENABLE_BODY)
        self.assertIs(kwargs["allow_redirects"], False)
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/xml")
        self.assertEqual(result["api_error"], "100002")
        self.assertEqual(result["method"], "POST")

    def test_rollback_decision_covers_port_and_accepted_post(self):
        self.assertTrue(
            probe_token_post.should_rollback(
                {"status": 200, "response_shape": "xml", "api_error": "100002"},
                port_open=True,
            )
        )
        self.assertTrue(
            probe_token_post.should_rollback(
                {"status": 200, "response_shape": "xml", "api_error": ""},
                port_open=False,
            )
        )
        self.assertFalse(
            probe_token_post.should_rollback(
                {"status": 200, "response_shape": "xml", "api_error": "100002"},
                port_open=False,
            )
        )
        self.assertFalse(
            probe_token_post.should_rollback(
                {"status": 302, "response_shape": "html_stub", "api_error": ""},
                port_open=False,
            )
        )

    def test_port_probe_only_connects_without_sending_data(self):
        class FakeSocket:
            def __init__(self, family, type_):
                self.calls = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def settimeout(self, timeout):
                self.calls.append(("settimeout", timeout))

            def connect_ex(self, addr):
                self.calls.append(("connect_ex", addr))
                return 0

            def send(self, *args):
                raise AssertionError("must not send data")

            def recv(self, *args):
                raise AssertionError("must not recv data")

        sock = FakeSocket(0, 0)
        with mock.patch.object(probe_token_post.socket, "socket", return_value=sock):
            self.assertTrue(probe_token_post.port_open("192.168.8.1", 23, timeout=1.0))
        self.assertIn(("connect_ex", ("192.168.8.1", 23)), sock.calls)

    def test_extract_tokens(self):
        text = "<response><SesInfo>SessionID=abc</SesInfo><TokInfo>xyz</TokInfo></response>"
        self.assertEqual(probe_token_post.extract_tokens(text), ("abc", "xyz"))


if __name__ == "__main__":
    unittest.main()
