import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase2"))

import build_firmware as bf  # noqa: E402
import firmware_image as fi  # noqa: E402

VERSION_XML = """<?xml version="1.0" encoding="UTF-8"?>
<config>
<webui>17.100.09.00.03</webui>
</config>
"""


def _valid_manifest():
    partitions = []
    for index, code in enumerate(fi.ALLOWED_CODES):
        partitions.append(
            {
                "index": index,
                "code": f"0x{code:06x}",
                "name": fi.PART_NAMES[code],
                "size": 100 + index,
            }
        )
    return {
        "schema": 1,
        "output": "B310s-22_UPDATE_21.333.01.00.264_MOD.BIN",
        "sha256": "ab" * 32,
        "size": 123456,
        "version": "21.333.01.00.264",
        "version_header": ":BV7R11C:21.333.01.00.264",
        "webui_version": "17.100.09.00.03",
        "webui_sign_version": "WEBUI_17.100.09.00.03_MRE5",
        "key_hash": fi.EXPECTED_KEY_HASH,
        "dload_id": "d",
        "dload_name": "FW_WEBUI",
        "balongflash_log": "B310s-22_UPDATE_21.333.01.00.264_MOD.balongflash.txt",
        "partitions": partitions,
    }


class WebuiVersionTests(unittest.TestCase):
    def test_parse_webui_version_from_xml(self):
        self.assertEqual(bf.parse_webui_version(VERSION_XML), "17.100.09.00.03")

    def test_parse_webui_version_rejects_missing_or_malformed(self):
        with self.assertRaises(ValueError):
            bf.parse_webui_version("<config></config>")
        with self.assertRaises(ValueError):
            bf.parse_webui_version("<config><webui></webui></config>")
        with self.assertRaises(ValueError):
            bf.parse_webui_version("<config><webui>bad version</webui></config>")


class SigningArgumentTests(unittest.TestCase):
    def test_webui_sign_version_format(self):
        self.assertEqual(
            bf.webui_sign_version("17.100.09.00.03"),
            "WEBUI_17.100.09.00.03_MRE5",
        )
        with self.assertRaises(ValueError):
            bf.webui_sign_version("not-a-version")

    def test_sign_args_use_v13_and_webui_mre5_info(self):
        args = bf.signing_args(
            Path("unsigned.BIN"),
            Path("signed.BIN"),
            Path("private.key"),
            Path("public.key"),
            "17.100.09.00.03",
        )
        self.assertEqual(
            args,
            [
                "-s",
                "unsigned.BIN",
                "signed.BIN",
                "private.key",
                "public.key",
                "-sv",
                "1.3",
                "-i",
                "WEBUI:WEBUI_17.100.09.00.03_MRE5",
            ],
        )


class ManifestValidationTests(unittest.TestCase):
    def test_valid_manifest_passes(self):
        bf.validate_manifest(_valid_manifest())

    def test_manifest_rejects_wrong_key_hash(self):
        manifest = _valid_manifest()
        manifest["key_hash"] = "00" * 32
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)

    def test_manifest_rejects_wrong_version_and_webui_sign_version(self):
        manifest = _valid_manifest()
        manifest["version"] = "21.333.01.00.00"
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)

        manifest = _valid_manifest()
        manifest["version_header"] = ":BV7R11C:21.333.01.00.00"
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)

        manifest = _valid_manifest()
        manifest["webui_sign_version"] = "WEBUI_17.100.09.00.03"
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)

    def test_manifest_rejects_bad_partition_set(self):
        manifest = _valid_manifest()
        manifest["partitions"] = manifest["partitions"][:-1]
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)

        manifest = _valid_manifest()
        manifest["partitions"][0]["code"] = "0x999999"
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)

        manifest = _valid_manifest()
        manifest["partitions"][0]["name"] = "Wrong"
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)

    def test_manifest_rejects_bad_hash_or_dload_code(self):
        manifest = _valid_manifest()
        manifest["sha256"] = "xyz"
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)

        manifest = _valid_manifest()
        manifest["dload_id"] = "7"
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)

        manifest = _valid_manifest()
        manifest["dload_name"] = "ONLY_FW"
        with self.assertRaises(ValueError):
            bf.validate_manifest(manifest)


def _part(code, pimage):
    header = fi.PartitionHeader(
        magic=fi.PARTITION_MAGIC,
        hdsize=fi.HEADER_SIZE,
        hdversion=1,
        unlock=b"HWEW11.1",
        code=code,
        psize=len(pimage),
        date=b"2018.08.21",
        time=b"04:04:45",
        version=b":BV7R11C:21.333.01.00.264".ljust(32, b"\0"),
        crc=0,
        blocksize=4096,
    )
    return fi.Partition(header=header, block_crcs=(), pimage=pimage)


class NonTargetPreservationTests(unittest.TestCase):
    def _signed(self, body):
        sig = bytearray(64)
        sig[6:38] = bytes.fromhex(fi.EXPECTED_KEY_HASH)
        sig[-12:-8] = (64).to_bytes(4, "little")
        sig[-4:] = fi.SIGNATURE_MARKER.to_bytes(4, "little")
        return body + bytes(sig)

    def test_identical_after_stripping_signatures_passes(self):
        stock = fi.FirmwareImage(
            prefix=b"\r",
            partitions=[_part(0x110000, self._signed(b"fastboot")), _part(0x590000, b"old")],
        )
        final = fi.FirmwareImage(
            prefix=b"\r",
            partitions=[_part(0x110000, self._signed(b"fastboot")), _part(0x590000, b"new")],
        )
        bf.verify_non_target_unchanged(stock, final)

    def test_changed_non_target_partition_rejected(self):
        stock = fi.FirmwareImage(
            prefix=b"\r",
            partitions=[_part(0x110000, self._signed(b"fastboot")), _part(0x590000, b"old")],
        )
        final = fi.FirmwareImage(
            prefix=b"\r",
            partitions=[_part(0x110000, self._signed(b"other")), _part(0x590000, b"new")],
        )
        with self.assertRaises(ValueError):
            bf.verify_non_target_unchanged(stock, final)


def _newc_archive(members):
    out = bytearray()

    def add(name, data):
        name_bytes = name.encode() + b"\0"
        values = [
            0,
            0o100755,
            0,
            0,
            1,
            0,
            len(data),
            0,
            0,
            0,
            0,
            len(name_bytes),
            0,
        ]
        header = b"070701" + b"".join(f"{value:08x}".encode() for value in values)
        out.extend(header)
        out.extend(name_bytes)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))

    for name, data in members:
        add(name, data)
    add("TRAILER!!!", b"")
    return bytes(out)


class AppCpioVerificationTests(unittest.TestCase):
    def test_restored_stock_led_present_and_hijack_absent(self):
        archive = _newc_archive(
            [("bin/led", b"stock-led"), ("bin/other", b"other")]
        )
        bf.verify_app_cpio(archive, b"stock-led")

    def test_rejects_wrong_led_or_leftover_hijack(self):
        wrong = _newc_archive([("bin/led", b"e-series-led")])
        with self.assertRaises(ValueError):
            bf.verify_app_cpio(wrong, b"stock-led")

        hijack = _newc_archive(
            [
                ("bin/led", b"stock-led"),
                ("bin/led_hijack/net_updown.so", b"so"),
            ]
        )
        with self.assertRaises(ValueError):
            bf.verify_app_cpio(hijack, b"stock-led")

        orig = _newc_archive(
            [("bin/led", b"stock-led"), ("bin/led.orig", b"stock-led")]
        )
        with self.assertRaises(ValueError):
            bf.verify_app_cpio(orig, b"stock-led")


if __name__ == "__main__":
    unittest.main()
