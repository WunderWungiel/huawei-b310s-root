import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase1"))

import diagd_protocol  # noqa: E402
import probe_diagd_test as probe  # noqa: E402
from probe_diagd_unlock import CHECK_PORTS  # noqa: E402


class DiagdTestProbeSafetyTests(unittest.TestCase):
    def test_probe_frame_is_only_type_45_test_no_unlock_payload(self):
        self.assertEqual(probe.REQUEST_TYPE, 0x45)
        self.assertNotIn(probe.REQUEST_TYPE, (0x40, 0x47))
        frame = probe.build_probe_frame()
        self.assertEqual(frame[0], diagd_protocol.HDLC_FLAG)
        self.assertEqual(frame[-1], diagd_protocol.HDLC_FLAG)
        payload = diagd_protocol.decode_frame(frame)
        self.assertEqual(payload, b"\x45")

    def test_decode_response_parses_hdlc_test(self):
        payload = bytes([0x45]) + b"\x00" * 10 + b"TEST\x00"
        payload = payload.ljust(0x20, b"\x00")
        parsed = probe.decode_response(diagd_protocol.encode_frame(payload))
        self.assertTrue(parsed["decoded"])
        self.assertEqual(parsed["request_type"], "0x45")
        self.assertEqual(parsed["status"], "TEST")
        self.assertEqual(parsed["payload_len"], 0x20)

    def test_main_sends_exactly_one_type_45_datagram(self):
        sent_frames = []

        def fake_send(host, port, frame, timeout=probe.RECV_TIMEOUT):
            sent_frames.append((host, port, frame))
            return {
                "sent_once": True,
                "sent_len": len(frame),
                "source": "",
                "error": "timeout",
            }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with (
                mock.patch.object(
                    probe,
                    "load_env",
                    return_value={"ROUTER_URL": "http://192.168.8.1"},
                ),
                mock.patch.object(probe, "OUT_DIR", tmp_path),
                mock.patch.object(probe, "RAW_DIR", tmp_path / "raw"),
                mock.patch.object(probe, "http_reachable", return_value=True),
                mock.patch.object(
                    probe,
                    "port_states",
                    return_value={str(p): False for p in CHECK_PORTS},
                ),
                mock.patch.object(probe, "send_single_udp", side_effect=fake_send),
                mock.patch.object(probe.time, "sleep", return_value=None),
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = probe.main()
            self.assertEqual(rc, 0)
            self.assertTrue((tmp_path / "diagd-test.json").exists())

        self.assertEqual(len(sent_frames), 1)
        host, port, frame = sent_frames[0]
        self.assertEqual(host, "192.168.8.1")
        self.assertEqual(port, 1280)
        self.assertEqual(diagd_protocol.decode_frame(frame), b"\x45")


if __name__ == "__main__":
    unittest.main()
