import contextlib
import errno
import io
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase1"))

import diagd_protocol  # noqa: E402
import probe_diagd_reachability as probe  # noqa: E402
from probe_diagd_unlock import CHECK_PORTS  # noqa: E402


class _FakeConnectedSocket:
    def __init__(self, recv_result=None):
        self.recv_result = recv_result
        self.connected = None
        self.sent = []
        self.recv_calls = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def settimeout(self, timeout):
        self.timeout = timeout

    def connect(self, address):
        self.connected = address

    def send(self, frame):
        self.sent.append(frame)
        return len(frame)

    def recv(self, size):
        self.recv_calls += 1
        if isinstance(self.recv_result, BaseException):
            raise self.recv_result
        return self.recv_result


class DiagdReachabilityProbeSafetyTests(unittest.TestCase):
    def test_probe_frame_is_only_type_45_test_no_unlock_payload(self):
        frame = probe.build_probe_frame()
        self.assertEqual(frame[0], diagd_protocol.HDLC_FLAG)
        self.assertEqual(frame[-1], diagd_protocol.HDLC_FLAG)
        self.assertEqual(diagd_protocol.decode_frame(frame), b"\x45")

    def test_send_connected_udp_reports_icmp_port_unreachable_after_one_send(self):
        fake = _FakeConnectedSocket(recv_result=ConnectionRefusedError(errno.ECONNREFUSED, "refused"))
        with mock.patch.object(probe.socket, "socket", return_value=fake):
            udp = probe.send_connected_udp("192.168.8.1", 1280, b"\x7e\x45\x00\x00\x7e")
        self.assertEqual(fake.connected, ("192.168.8.1", 1280))
        self.assertEqual(fake.sent, [b"\x7e\x45\x00\x00\x7e"])
        self.assertEqual(fake.recv_calls, 1)
        self.assertEqual(udp["outcome"], "icmp_port_unreachable")
        self.assertTrue(udp["sent_once"])
        self.assertEqual(udp["response"], b"")

    def test_send_connected_udp_reports_timeout_after_one_send(self):
        fake = _FakeConnectedSocket(recv_result=socket.timeout())
        with mock.patch.object(probe.socket, "socket", return_value=fake):
            udp = probe.send_connected_udp("192.168.8.1", 1280, b"\x7e\x45\x00\x00\x7e")
        self.assertEqual(len(fake.sent), 1)
        self.assertEqual(udp["outcome"], "timeout")
        self.assertEqual(udp["error"], "timeout")

    def test_send_connected_udp_reports_reply(self):
        reply = b"\x7e\x45\x00\x00\x7e"
        fake = _FakeConnectedSocket(recv_result=reply)
        with mock.patch.object(probe.socket, "socket", return_value=fake):
            udp = probe.send_connected_udp("192.168.8.1", 1280, b"\x7e\x45\x00\x00\x7e")
        self.assertEqual(udp["outcome"], "response")
        self.assertEqual(udp["response"], reply)
        self.assertEqual(udp["error"], "")

    def _run_main(self, pre_ports, http_ok=True, send_result=None):
        sent_frames = []

        def fake_send(host, port, frame, timeout=probe.RECV_TIMEOUT):
            sent_frames.append((host, port, frame))
            return send_result or {
                "sent_once": True,
                "sent_len": len(frame),
                "response": b"",
                "outcome": "icmp_port_unreachable",
                "error": "connection_refused",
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
                mock.patch.object(probe, "http_reachable", return_value=http_ok),
                mock.patch.object(probe, "port_states", return_value=pre_ports),
                mock.patch.object(probe, "send_connected_udp", side_effect=fake_send),
                mock.patch.object(probe.time, "sleep", return_value=None),
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = probe.main()
            out_exists = (tmp_path / "diagd-reachability.json").exists()
            result = json.loads((tmp_path / "diagd-reachability.json").read_text()) if out_exists else None
        return rc, sent_frames, result

    def test_main_sends_exactly_one_type_45_connected_datagram(self):
        closed = {str(p): False for p in CHECK_PORTS}
        rc, sent_frames, result = self._run_main(closed)
        self.assertEqual(rc, 0)
        self.assertEqual(len(sent_frames), 1)
        host, port, frame = sent_frames[0]
        self.assertEqual(host, "192.168.8.1")
        self.assertEqual(port, 1280)
        self.assertEqual(diagd_protocol.decode_frame(frame), b"\x45")
        self.assertEqual(result["udp"]["outcome"], "icmp_port_unreachable")
        self.assertEqual(result["request_type"], "0x45")

    def test_main_aborts_before_send_when_preflight_fails(self):
        closed = {str(p): False for p in CHECK_PORTS}
        rc, sent_frames, result = self._run_main(closed, http_ok=False)
        self.assertEqual(rc, 2)
        self.assertEqual(sent_frames, [])
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
