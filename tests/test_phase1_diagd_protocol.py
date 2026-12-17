import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase1"))

import diagd_protocol as dp  # noqa: E402

DIAGD_BIN = ROOT / "firmware" / "unpacked" / "app" / "bin" / "diagd"


class FcsTests(unittest.TestCase):
    def test_standard_ppp_fcs_check_value(self):
        # CRC-16/X-25 check value for ASCII "123456789".
        self.assertEqual(dp.fcs16(b"123456789"), 0x906E)

    def test_fcs_residue_property(self):
        payload = b"hello diagd"
        fcs = dp.fcs16(payload)
        body = payload + struct.pack("<H", fcs)
        self.assertEqual(dp.fcs_update(dp.PPP_FCS_INIT, body), dp.PPP_FCS_GOOD)

    @unittest.skipUnless(DIAGD_BIN.exists(), "firmware/unpacked not present")
    def test_fcs_table_matches_unpacked_diagd(self):
        data = DIAGD_BIN.read_bytes()
        # .data at vaddr 0x4000 maps to file offset 0x3000; CRC table starts
        # at vaddr 0x40e4 (512 bytes, 256 little-endian halfwords).
        raw = data[0x30E4 : 0x30E4 + 512]
        self.assertEqual(struct.unpack("<256H", raw), dp.FCS_TABLE)


class FrameTests(unittest.TestCase):
    def test_roundtrip_with_escaped_bytes(self):
        payload = b"\x7e\x7d\x00abc\x7e\x7d"
        frame = dp.encode_frame(payload)
        self.assertEqual(frame[0], 0x7E)
        self.assertEqual(frame[-1], 0x7E)
        self.assertEqual(frame.count(0x7E), 2)
        self.assertEqual(dp.decode_frame(frame), payload)

    def test_roundtrip_unlock_request(self):
        payload = dp.build_unlock_request(0x40, 0, "12345678")
        self.assertEqual(dp.decode_frame(dp.encode_frame(payload)), payload)

    def test_decode_rejects_bad_fcs(self):
        frame = bytearray(dp.encode_frame(b"test-payload"))
        frame[-2] ^= 0x01
        with self.assertRaises(ValueError):
            dp.decode_frame(bytes(frame))

    def test_decode_rejects_missing_flags(self):
        frame = dp.encode_frame(b"test-payload")
        with self.assertRaises(ValueError):
            dp.decode_frame(frame[1:])

    def test_decode_rejects_raw_flag_inside_frame(self):
        payload = b"\x7e"
        fcs = dp.fcs16(payload)
        bad = bytes([0x7E]) + payload + struct.pack("<H", fcs) + bytes([0x7E])
        with self.assertRaises(ValueError):
            dp.decode_frame(bad)


class TestPayloadTests(unittest.TestCase):
    def test_test_request_is_single_0x45_byte(self):
        self.assertEqual(dp.TEST_REQUEST_TYPE, 0x45)
        self.assertEqual(dp.build_test_request(), b"\x45")


class UnlockPayloadTests(unittest.TestCase):
    def test_unlock_request_layout(self):
        payload = dp.build_unlock_request(0x40, 0, "ABCDEFGH")
        self.assertEqual(len(payload), 20)
        self.assertEqual(payload[0], 0x40)
        self.assertEqual(payload[1], 0)
        self.assertEqual(payload[2:11], b"\x00" * 9)
        self.assertEqual(payload[11:19], b"ABCDEFGH")
        self.assertEqual(payload[19], 0)

    def test_unlock_request_rejects_bad_inputs(self):
        with self.assertRaises(ValueError):
            dp.build_unlock_request(0x41, 0, "12345678")
        with self.assertRaises(ValueError):
            dp.build_unlock_request(0x40, 0, "1234567")
        with self.assertRaises(ValueError):
            dp.build_unlock_request(0x40, 0, "1234\x00567")
        with self.assertRaises(ValueError):
            dp.build_unlock_request(0x47, 256, "12345678")

    def test_parse_unlock_response_status(self):
        for status in ("OK", "Fail", "Wait"):
            payload = bytes([0x40]) + b"\x00" * 10 + status.encode() + b"\x00"
            payload = payload.ljust(dp.RESPONSE_LEN, b"\x00")
            self.assertEqual(dp.parse_unlock_response(payload), (0x40, status))
        with self.assertRaises(ValueError):
            dp.parse_unlock_response(b"\x40" * 31)


if __name__ == "__main__":
    unittest.main()
