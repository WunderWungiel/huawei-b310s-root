import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase1"))

import diagd_protocol  # noqa: E402
import probe_diagd_unlock as probe  # noqa: E402


class DiagdUnlockProbeSafetyTests(unittest.TestCase):
    def test_probe_frame_is_type_40_invalid_placeholder_not_nv_path(self):
        frame = probe.build_probe_frame()
        payload = diagd_protocol.decode_frame(frame)
        self.assertEqual(len(payload), 20)
        self.assertEqual(payload[0], 0x40)
        self.assertNotEqual(payload[0], 0x47)
        self.assertNotEqual(payload[1], 1)
        self.assertFalse(probe.DUMMY_PASSWORD.isdigit())
        self.assertEqual(len(probe.DUMMY_PASSWORD), 8)
        self.assertEqual(payload[11:19], probe.DUMMY_PASSWORD.encode())

    def test_send_single_udp_sends_once_to_1280_and_does_not_retry(self):
        class FakeSocket:
            def __init__(self, family, type_):
                self.sent = []
                self.recv_calls = 0

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def settimeout(self, timeout):
                self.timeout = timeout

            def sendto(self, data, addr):
                self.sent.append((data, addr))
                return len(data)

            def recvfrom(self, size):
                self.recv_calls += 1
                raise TimeoutError()

        sockets = []

        def make_socket(family, type_):
            sock = FakeSocket(family, type_)
            sockets.append(sock)
            return sock

        frame = b"frame"
        with mock.patch.object(probe.socket, "socket", side_effect=make_socket):
            result = probe.send_single_udp("192.168.8.1", 1280, frame)
        self.assertEqual(result["error"], "timeout")
        self.assertTrue(result["sent_once"])
        self.assertEqual(len(sockets[0].sent), 1)
        self.assertEqual(sockets[0].sent[0][1], ("192.168.8.1", 1280))
        self.assertEqual(sockets[0].recv_calls, 1)

    def test_send_single_udp_returns_response(self):
        class FakeSocket:
            def __init__(self, family, type_):
                self.sent = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def settimeout(self, timeout):
                pass

            def sendto(self, data, addr):
                self.sent.append((data, addr))
                return len(data)

            def recvfrom(self, size):
                return (b"resp", ("192.168.8.1", 1280))

        with mock.patch.object(probe.socket, "socket", side_effect=lambda f, t: FakeSocket(f, t)):
            result = probe.send_single_udp("192.168.8.1", 1280, b"req")
        self.assertEqual(result["sent_len"], 3)
        self.assertEqual(result["response"], b"resp")
        self.assertEqual(result["source"], "192.168.8.1:1280")
        self.assertEqual(result["error"], "")

    def test_decode_response_parses_hdlc_fail(self):
        payload = bytes([0x40]) + b"\x00" * 10 + b"Fail\x00"
        payload = payload.ljust(0x20, b"\x00")
        parsed = probe.decode_response(diagd_protocol.encode_frame(payload))
        self.assertTrue(parsed["decoded"])
        self.assertEqual(parsed["request_type"], "0x40")
        self.assertEqual(parsed["status"], "Fail")

    def test_preflight_aborts_if_8023_open_or_http_down(self):
        closed = {"22": False, "23": False, "5555": False, "8023": False}
        self.assertTrue(probe.preflight_ok(closed, True))
        self.assertFalse(probe.preflight_ok(closed, False))
        self.assertFalse(probe.preflight_ok({**closed, "8023": True}, True))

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

        with mock.patch.object(
            probe.socket, "socket", side_effect=lambda f, t: FakeSocket(f, t)
        ):
            states = probe.port_states("192.168.8.1", [23, 8023, 5555, 22])
        self.assertEqual(states, {"23": True, "8023": False, "5555": False, "22": False})


if __name__ == "__main__":
    unittest.main()
