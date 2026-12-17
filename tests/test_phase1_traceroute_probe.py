import contextlib
import io
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase1"))

import probe_traceroute as probe  # noqa: E402


class TracerouteProbeSafetyTests(unittest.TestCase):
    def test_targets_and_endpoint_are_allowlisted(self):
        self.assertEqual(probe.TARGET_ENDPOINT, "api/diagnosis/traceroute")
        self.assertEqual(probe.TARGET_ENDPOINTS, ("api/diagnosis/traceroute",))
        self.assertEqual(probe.BENIGN_TARGET, "127.0.0.1")
        self.assertEqual(probe.CANARY_TARGET, "127.0.0.1;id")
        self.assertIn(";", probe.CANARY_TARGET)
        self.assertNotIn(probe.CANARY_TARGET, (probe.BENIGN_TARGET,))
        self.assertLessEqual(len(probe.BENIGN_TARGET), 63)
        self.assertLessEqual(len(probe.CANARY_TARGET), 63)

    def test_build_request_xml_has_expected_fields(self):
        body = probe.build_request_xml("127.0.0.1", maxhops=1, timeout=2)
        root = ET.fromstring(body)
        self.assertEqual(root.tag, "request")
        self.assertEqual(root.findtext("target"), "127.0.0.1")
        self.assertEqual(root.findtext("maxhops"), "1")
        self.assertEqual(root.findtext("timeout"), "2")

    def test_post_raw_rejects_non_allowlisted_endpoint_before_request(self):
        class FakeSession:
            def post(self, *args, **kwargs):
                raise AssertionError("post must not be called")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                probe.post_raw(
                    FakeSession(),
                    "http://192.168.8.1",
                    "api/device/reboot",
                    b"<request/>",
                    "tok",
                    "bad",
                    Path(tmp),
                )

    def test_post_raw_requires_token(self):
        class FakeSession:
            def post(self, *args, **kwargs):
                raise AssertionError("post must not be called")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                probe.post_raw(
                    FakeSession(),
                    "http://192.168.8.1",
                    probe.TARGET_ENDPOINT,
                    probe.build_request_xml(probe.BENIGN_TARGET),
                    "",
                    "benign-127.0.0.1",
                    Path(tmp),
                )

    def test_post_raw_uses_xml_and_token_without_redirects(self):
        class FakeResp:
            status_code = 200
            headers = {"Content-Type": "application/xml"}
            content = b'<?xml version="1.0"?><error><code>100003</code></error>'

        class FakeSession:
            def __init__(self):
                self.calls = []

            def post(self, url, **kwargs):
                self.calls.append((url, kwargs))
                return FakeResp()

        session = FakeSession()
        body = probe.build_request_xml(probe.BENIGN_TARGET)
        with tempfile.TemporaryDirectory() as tmp:
            result = probe.post_raw(
                session,
                "http://192.168.8.1",
                probe.TARGET_ENDPOINT,
                body,
                "tok",
                "benign-127.0.0.1",
                Path(tmp),
            )
            raw = Path(tmp) / "benign-127.0.0.1.bin"
            self.assertTrue(raw.exists())
            self.assertEqual(raw.read_bytes(), FakeResp.content)
        url, kwargs = session.calls[0]
        self.assertEqual(url, "http://192.168.8.1/api/diagnosis/traceroute")
        self.assertEqual(kwargs["data"], body)
        self.assertEqual(kwargs["headers"]["Content-Type"], "application/xml")
        self.assertEqual(kwargs["headers"]["__RequestVerificationToken"], "tok")
        self.assertIs(kwargs["allow_redirects"], False)
        self.assertEqual(result["method"], "POST")
        self.assertEqual(result["api_error"], "100003")
        self.assertEqual(result["response_shape"], "xml")
        self.assertNotIn("tok", json.dumps(result))

    def test_post_raw_rotates_token_from_headers_without_recording_it(self):
        class FakeResp:
            status_code = 200
            headers = {
                "Content-Type": "application/xml",
                "__RequestVerificationTokenone": "next1",
                "__RequestVerificationTokentwo": "next2",
            }
            content = b"<response>OK</response>"

        class FakeSession:
            def post(self, url, **kwargs):
                return FakeResp()

        sink = []
        with tempfile.TemporaryDirectory() as tmp:
            result = probe.post_raw(
                FakeSession(),
                "http://192.168.8.1",
                probe.TARGET_ENDPOINT,
                probe.build_request_xml(probe.BENIGN_TARGET),
                "old-token",
                "benign-127.0.0.1",
                Path(tmp),
                token_sink=sink,
            )
        self.assertEqual(sink, ["next1", "next2"])
        self.assertNotIn("next1", json.dumps(result))
        self.assertNotIn("old-token", json.dumps(result))

    def test_response_accepted_requires_200_without_api_error(self):
        self.assertTrue(
            probe.response_accepted({"status": 200, "response_shape": "xml", "api_error": "", "error": ""})
        )
        self.assertTrue(
            probe.response_accepted({"status": 200, "response_shape": "empty", "api_error": "", "error": ""})
        )
        self.assertFalse(
            probe.response_accepted({"status": 200, "response_shape": "xml", "api_error": "100003", "error": ""})
        )
        self.assertFalse(
            probe.response_accepted({"status": 404, "response_shape": "empty", "api_error": "", "error": ""})
        )
        self.assertFalse(
            probe.response_accepted({"status": 0, "response_shape": "empty", "api_error": "", "error": "timeout"})
        )

    def test_wait_for_result_stops_when_result_is_not_searching(self):
        class FakeConn:
            def __init__(self, results):
                self.results = list(results)

            def get(self, path):
                self.assert_path = path
                return self.results.pop(0)

        conn = FakeConn([{"result": "2", "resultdetail": ""}, {"result": "1", "resultdetail": "ok"}])
        out = probe.wait_for_result(conn, max_checks=3, sleep=lambda _: None)
        self.assertTrue(out["finished"])
        self.assertEqual(out["attempts"], 2)
        self.assertEqual(out["final"]["result"], "1")

    def test_wait_for_result_reports_timeout(self):
        class FakeConn:
            def get(self, path):
                return {"result": "2", "resultdetail": ""}

        out = probe.wait_for_result(FakeConn(), max_checks=2, sleep=lambda _: None)
        self.assertFalse(out["finished"])
        self.assertEqual(out["attempts"], 2)

    def _run_main_with_post_responses(self, post_responses):
        calls = []

        class FakeHttp:
            pass

        class FakeConnection:
            request_verification_tokens = ["tok"]

            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

        def fake_post(session, base, path, body, token, label, raw_dir, token_sink=None):
            calls.append((path, label, body, token))
            if label == "benign-127.0.0.1" and token_sink is not None:
                token_sink.append("rotated-tok")
            return post_responses[label]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with (
                mock.patch.object(
                    probe,
                    "load_env",
                    return_value={
                        "ROUTER_URL": "http://192.168.8.1",
                        "ROUTER_USER": "user",
                        "ROUTER_PASSWORD": "pass",
                    },
                ),
                mock.patch.object(probe, "OUT_DIR", tmp_path),
                mock.patch.object(probe, "RAW_DIR", tmp_path / "raw"),
                mock.patch.object(probe, "http_reachable", return_value=True),
                mock.patch.object(probe.requests, "Session", return_value=FakeHttp()),
                mock.patch.object(probe, "Connection", FakeConnection),
                mock.patch.object(probe, "read_result", return_value={"ok": True, "result": "2", "resultdetail": ""}),
                mock.patch.object(
                    probe,
                    "wait_for_result",
                    return_value={"attempts": 1, "final": {"ok": True, "result": "1"}, "finished": True},
                ),
                mock.patch.object(probe, "post_raw", side_effect=fake_post),
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = probe.main()
            result = json.loads((tmp_path / "traceroute.json").read_text())
        return rc, calls, result

    def test_main_skips_canary_when_benign_rejected(self):
        rejected = {
            "status": 404,
            "response_shape": "empty",
            "api_error": "",
            "error": "",
        }
        rc, calls, result = self._run_main_with_post_responses({"benign-127.0.0.1": rejected})
        self.assertEqual(rc, 0)
        self.assertEqual([c[1] for c in calls], ["benign-127.0.0.1"])
        self.assertFalse(result["canary_sent"])
        self.assertFalse(result["benign_accepted"])

    def test_main_sends_at_most_one_canary_when_benign_accepted(self):
        accepted = {"status": 200, "response_shape": "xml", "api_error": "", "error": ""}
        canary_result = {"status": 200, "response_shape": "xml", "api_error": "100003", "error": ""}
        rc, calls, result = self._run_main_with_post_responses(
            {
                "benign-127.0.0.1": accepted,
                "canary-injection": canary_result,
            }
        )
        self.assertEqual(rc, 0)
        self.assertEqual([c[1] for c in calls], ["benign-127.0.0.1", "canary-injection"])
        self.assertTrue(result["benign_accepted"])
        self.assertTrue(result["canary_sent"])
        self.assertEqual(
            [c[0] for c in calls], [probe.TARGET_ENDPOINT, probe.TARGET_ENDPOINT]
        )
        self.assertIn(b"<target>127.0.0.1;id</target>", calls[1][2])
        self.assertEqual(calls[1][3], "rotated-tok")


if __name__ == "__main__":
    unittest.main()
