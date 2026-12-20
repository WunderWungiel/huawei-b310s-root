import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase2"))

import firmware_image as fi  # noqa: E402

STOCK_BIN = (
    ROOT
    / "firmware"
    / "stock_extracted"
    / "Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA"
    / "Firmware"
    / "B310s-22_UPDATE_21.333.01.00.00.BIN"
)
TARGET_VERSION = ":BV7R11C:21.333.01.00.264"
STOCK_VERSION = ":BV7R11C:21.333.01.00.00"
KEY_HASH = "778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697"
WRONG_KEY_HASH = "00" * 32


def _pack_partition(code, pimage, *, version=STOCK_VERSION, blocksize=4096):
    nblocks = (len(pimage) + blocksize - 1) // blocksize
    crcs = tuple(
        fi.crc16(pimage[i * blocksize : (i + 1) * blocksize])
        for i in range(nblocks)
    )
    hdsize = fi.HEADER_SIZE + 2 * len(crcs)
    header_no_crc = struct.pack(
        "<III8sII16s16s32sHI",
        0xA55AAA55,
        hdsize,
        1,
        b"HWEW11.1",
        code,
        len(pimage),
        b"2018.08.21",
        b"04:04:45",
        version.encode("ascii").ljust(32, b"\0"),
        0,
        blocksize,
    )
    header = struct.pack(
        "<III8sII16s16s32sHI",
        0xA55AAA55,
        hdsize,
        1,
        b"HWEW11.1",
        code,
        len(pimage),
        b"2018.08.21",
        b"04:04:45",
        version.encode("ascii").ljust(32, b"\0"),
        fi.crc16(header_no_crc),
        blocksize,
    )
    raw = header + struct.pack(f"<{len(crcs)}H", *crcs) + pimage
    pad = (-len(raw)) % 4
    return raw + b"\0" * pad


def _bin_from_parts(parts, prefix=b"\x0d" + b"\0" * 91):
    out = bytearray(prefix)
    for code, pimage in parts:
        out.extend(_pack_partition(code, pimage))
    return bytes(out)


def _signed(pimage, key_hash=KEY_HASH, sign_length=64):
    sig = bytearray(sign_length)
    sig[0] = 0x9B
    sig[6:38] = bytes.fromhex(key_hash)
    struct.pack_into("<I", sig, sign_length - 12, sign_length)
    struct.pack_into("<I", sig, sign_length - 4, fi.SIGNATURE_MARKER)
    return pimage + bytes(sig)


def _valid_eleven_parts(pid=0, *, version=TARGET_VERSION, sign_key=KEY_HASH):
    parts = []
    for code in fi.ALLOWED_CODES:
        body = f"partition-{pid}-{code:08x}".encode()
        if code == fi.ALLOWED_CODES[0] and sign_key is not None:
            body = _signed(body, key_hash=sign_key)
        parts.append((code, body))
    if version != TARGET_VERSION:
        return [(code, body) for code, body in parts]  # caller builds separately
    return parts


class Crc16Tests(unittest.TestCase):
    def test_crc16_known_vector(self):
        # CRC-16/X-25 check value used by Balong (init 0xffff, final xor 0xffff).
        self.assertEqual(fi.crc16(b"123456789"), 0x906E)

    @unittest.skipUnless(STOCK_BIN.exists(), "stock BIN not present")
    def test_crc16_matches_real_stock_partition_crc_values(self):
        data = STOCK_BIN.read_bytes()
        fmt = "<III8sII16s16s32sHI"
        hdr_size = struct.calcsize(fmt)
        offset = 0x5C
        cases = [
            (0x110000, 0x4808),
            (0x200000, 0x3D04),
            (0x10000, 0x9BD5),
        ]
        for expected_code, expected_crc in cases:
            _, hdsize, _, _, code, psize, _, _, _, _, blocksize = struct.unpack_from(
                fmt, data, offset
            )
            self.assertEqual(code, expected_code)
            stored_first_crc = struct.unpack_from("<H", data, offset + hdr_size)[0]
            self.assertEqual(stored_first_crc, expected_crc)
            body_offset = offset + hdsize
            self.assertEqual(
                fi.crc16(data[body_offset : body_offset + min(psize, blocksize)]),
                expected_crc,
            )
            offset = (body_offset + psize + 3) & ~3


class ParseSerializeTests(unittest.TestCase):
    def test_roundtrip_synthetic_two_partition_firmware(self):
        raw = _bin_from_parts(
            [
                (0x590000, b"system-payload" * 5),
                (0x5A0000, b"app-payload" * 3),
            ]
        )
        image = fi.parse_firmware(raw)
        self.assertEqual(image.prefix, raw[:0x5C])
        self.assertEqual([p.header.code for p in image.partitions], [0x590000, 0x5A0000])
        self.assertEqual(image.partitions[0].header.version.rstrip(b"\0"), STOCK_VERSION.encode())
        self.assertEqual(image.partitions[0].pimage, b"system-payload" * 5)
        self.assertEqual(fi.serialize_firmware(image), raw)

    def test_parse_rejects_missing_magic(self):
        with self.assertRaises(ValueError):
            fi.parse_firmware(b"not a firmware image")


class ReplacePartitionTests(unittest.TestCase):
    def setUp(self):
        self.raw = _bin_from_parts(
            [
                (0x590000, b"old-system"),
                (0x5A0000, b"old-app"),
                (0x5B0000, b"old-webui"),
            ]
        )
        self.image = fi.parse_firmware(self.raw)

    def test_replace_partition_rejects_non_target_code(self):
        with self.assertRaises(ValueError):
            fi.replace_partition(self.image, 0x110000, b"fastboot")
        with self.assertRaises(ValueError):
            fi.replace_partition(self.image, 0x999999, b"unknown")

    def test_replace_partition_recomputes_psize_csum_and_header_crc(self):
        new_body = b"new-system-image" * 700  # spans multiple 4096 blocks
        updated = fi.replace_partition(self.image, 0x590000, new_body)
        self.assertEqual(updated.partitions[0].header.code, 0x590000)
        self.assertEqual(self.image.partitions[0].pimage, b"old-system")
        self.assertEqual(updated.partitions[0].pimage, new_body)
        header = updated.partitions[0].header
        self.assertEqual(header.psize, len(new_body))
        nblocks = (len(new_body) + header.blocksize - 1) // header.blocksize
        self.assertEqual(header.hdsize, fi.HEADER_SIZE + 2 * nblocks)
        self.assertEqual(len(updated.partitions[0].block_crcs), nblocks)
        self.assertEqual(
            updated.partitions[0].block_crcs,
            tuple(
                fi.crc16(new_body[i * header.blocksize : (i + 1) * header.blocksize])
                for i in range(nblocks)
            ),
        )
        # Serialized/re-parsed image must pass CRC checks in validate_image.
        reparsed = fi.parse_firmware(fi.serialize_firmware(updated))
        self._assert_all_crcs_valid(reparsed)

    def _assert_all_crcs_valid(self, image):
        for part in image.partitions:
            header = part.header
            raw_header = struct.pack(
                "<III8sII16s16s32sHI",
                header.magic,
                header.hdsize,
                header.hdversion,
                header.unlock,
                header.code,
                header.psize,
                header.date,
                header.time,
                header.version,
                0,
                header.blocksize,
            )
            self.assertEqual(fi.crc16(raw_header), header.crc)
            self.assertEqual(
                part.block_crcs,
                tuple(
                    fi.crc16(
                        part.pimage[i * header.blocksize : (i + 1) * header.blocksize]
                    )
                    for i in range(
                        (len(part.pimage) + header.blocksize - 1) // header.blocksize
                    )
                ),
            )


class SetVersionTests(unittest.TestCase):
    def setUp(self):
        self.raw = _bin_from_parts(
            [
                (0x590000, b"system"),
                (0x5A0000, b"app"),
            ]
        )
        self.image = fi.parse_firmware(self.raw)

    def test_set_firmware_version_updates_all_headers(self):
        updated = fi.set_firmware_version(self.image, TARGET_VERSION)
        for part in updated.partitions:
            self.assertEqual(part.header.version.rstrip(b"\0"), TARGET_VERSION.encode())
        self.assertEqual(
            self.image.partitions[0].header.version.rstrip(b"\0"),
            STOCK_VERSION.encode(),
        )
        reparsed = fi.parse_firmware(fi.serialize_firmware(updated))
        self.assertEqual(
            {p.header.version.rstrip(b"\0") for p in reparsed.partitions},
            {TARGET_VERSION.encode()},
        )
        # Header CRCs must be recomputed after version change.
        for part in reparsed.partitions:
            header = part.header
            raw_header = struct.pack(
                "<III8sII16s16s32sHI",
                header.magic,
                header.hdsize,
                header.hdversion,
                header.unlock,
                header.code,
                header.psize,
                header.date,
                header.time,
                header.version,
                0,
                header.blocksize,
            )
            self.assertEqual(fi.crc16(raw_header), header.crc)

    def test_set_firmware_version_rejects_overlong_string(self):
        with self.assertRaises(ValueError):
            fi.set_firmware_version(self.image, "x" * 33)


class SignatureTests(unittest.TestCase):
    def test_signature_info_and_strip(self):
        base = b"partition-body"
        signed = _signed(base, sign_length=80)
        info = fi.signature_info(signed)
        self.assertIsNotNone(info)
        self.assertEqual(info["sign_length"], 80)
        self.assertEqual(info["key_hash"], KEY_HASH)
        self.assertEqual(fi.strip_signature_pimage(signed), base)

    def test_strip_signature_removes_v13_wrapper_header(self):
        base = b"partition-body"
        sig = _signed(base, sign_length=80)[len(base) :]
        wrapper = bytearray(904)
        wrapper[-4:] = bytes.fromhex("a0abacae")
        wrapped = base + bytes(wrapper) + sig
        info = fi.signature_info(wrapped)
        self.assertEqual(info["sign_length"], 80)
        self.assertEqual(fi.strip_signature_pimage(wrapped), base)

    def test_unsigned_pimage_has_no_signature(self):
        base = b"partition-body"
        self.assertIsNone(fi.signature_info(base))
        self.assertEqual(fi.strip_signature_pimage(base), base)


class ValidateImageTests(unittest.TestCase):
    def _parse_valid(self, parts=None, *, version=TARGET_VERSION):
        if parts is None:
            parts = _valid_eleven_parts()
        raw = bytearray()
        prefix = b"\x0d" + b"\0" * 91
        raw.extend(prefix)
        for code, body in parts:
            raw.extend(_pack_partition(code, body, version=version))
        return fi.parse_firmware(bytes(raw))

    def test_valid_signed_eleven_partition_image_passes(self):
        image = self._parse_valid()
        fi.validate_image(image, TARGET_VERSION, KEY_HASH, signed=True)

    def test_validate_rejects_wrong_partition_set(self):
        parts = _valid_eleven_parts()
        image = self._parse_valid(parts[:-1])
        with self.assertRaises(ValueError):
            fi.validate_image(image, TARGET_VERSION, KEY_HASH)

        bad_parts = list(parts)
        bad_parts[0] = (0x999999, bad_parts[0][1])
        image = self._parse_valid(bad_parts)
        with self.assertRaises(ValueError):
            fi.validate_image(image, TARGET_VERSION, KEY_HASH)

    def test_validate_rejects_wrong_version(self):
        image = self._parse_valid(version=STOCK_VERSION)
        with self.assertRaises(ValueError):
            fi.validate_image(image, TARGET_VERSION, KEY_HASH)
        # Mixed versions also rejected.
        parts = _valid_eleven_parts()
        raw = bytearray(b"\x0d" + b"\0" * 91)
        for i, (code, body) in enumerate(parts):
            ver = STOCK_VERSION if i == 3 else TARGET_VERSION
            raw.extend(_pack_partition(code, body, version=ver))
        image = fi.parse_firmware(bytes(raw))
        with self.assertRaises(ValueError):
            fi.validate_image(image, TARGET_VERSION, KEY_HASH)

    def test_validate_rejects_missing_signature(self):
        image = self._parse_valid(_valid_eleven_parts(sign_key=None))
        with self.assertRaises(ValueError):
            fi.validate_image(image, TARGET_VERSION, KEY_HASH, signed=True)

    def test_validate_rejects_wrong_key_signature(self):
        image = self._parse_valid(_valid_eleven_parts(sign_key=WRONG_KEY_HASH))
        with self.assertRaises(ValueError):
            fi.validate_image(image, TARGET_VERSION, KEY_HASH, signed=True)

    def test_validate_rejects_oversize_target_partition(self):
        image = self._parse_valid()
        with mock.patch.dict(fi.B310_MAX_SIZES, {0x590000: 4}):
            with self.assertRaises(ValueError):
                fi.validate_image(image, TARGET_VERSION, KEY_HASH)

    def test_validate_rejects_corrupted_block_crc(self):
        image = self._parse_valid()
        part = image.partitions[-1]
        corrupt = bytearray(fi.serialize_firmware(image))
        # Flip a byte in the last partition's body (after header+crcs).
        offset = len(corrupt) - len(part.pimage) - 1
        corrupt[offset] ^= 0xFF
        with self.assertRaises(ValueError):
            fi.validate_image(fi.parse_firmware(bytes(corrupt)), TARGET_VERSION, KEY_HASH)

    def test_b310_size_limits(self):
        self.assertEqual(
            fi.B310_MAX_SIZES,
            {
                0x590000: 100 * 1024 * 1024,
                0x5A0000: 25 * 1024 * 1024,
                0x5B0000: 48 * 1024 * 1024,
            },
        )


@unittest.skipUnless(STOCK_BIN.exists(), "stock BIN not present")
class RealStockImageTests(unittest.TestCase):
    def test_real_stock_parse_and_validation(self):
        data = STOCK_BIN.read_bytes()
        image = fi.parse_firmware(data)
        self.assertEqual([p.header.code for p in image.partitions], list(fi.ALLOWED_CODES))
        self.assertEqual(
            fi.serialize_firmware(image), data, "stock parse/serialize not byte-exact"
        )
        fi.validate_image(image, STOCK_VERSION, fi.EXPECTED_KEY_HASH, signed=True)


if __name__ == "__main__":
    unittest.main()
