import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "phase2"))
sys.path.insert(0, str(ROOT / "scripts" / "phase3"))

import firmware_image as fi  # noqa: E402
import stage_rollback as sc  # noqa: E402

STOCK_VERSION = ":BV7R11C:21.333.01.00.00"
ROLLBACK_VERSION = ":BV7R11C:21.333.01.00.264"
KEY_HASH = "778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697"
STOCK_SHA256 = "e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299"
CUSTOM_SHA256 = "132d7768e1891499a5639d16c1c45e22a191f0e8fd58fa344f9baad731f358cb"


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
    raw += b"\0" * (-len(raw) % 4)
    return raw


def _signed(pimage, *, key_hash=KEY_HASH, sign_length=64):
    sig = bytearray(sign_length)
    sig[0] = 0x9B
    sig[6:38] = bytes.fromhex(key_hash)
    struct.pack_into("<I", sig, sign_length - 12, sign_length)
    struct.pack_into("<I", sig, sign_length - 4, fi.SIGNATURE_MARKER)
    return pimage + bytes(sig)


def _image(
    version,
    *,
    sign_length=64,
    overrides=None,
    omit=(),
):
    out = bytearray(b"\x0d" + b"\0" * 91)
    overrides = overrides or {}
    for code in fi.ALLOWED_CODES:
        if code in omit:
            continue
        body = f"partition-{code:08x}".encode()
        body = overrides.get(code, body)
        if code == fi.ALLOWED_CODES[0]:
            body = _signed(body, sign_length=sign_length)
        out.extend(_pack_partition(code, body, version=version))
    return fi.parse_firmware(bytes(out))


def _manifest():
    partitions = [
        {
            "index": index,
            "code": f"0x{code:06x}",
            "name": fi.PART_NAMES[code],
            "size": 100 + index,
        }
        for index, code in enumerate(fi.ALLOWED_CODES)
    ]
    return {
        "schema": 1,
        "date": "2026-12-20",
        "key_hash": KEY_HASH,
        "custom_flash": {
            "path": "firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN",
            "sha256": CUSTOM_SHA256,
            "size": 75614500,
            "version": "21.333.01.00.264",
            "version_header": ROLLBACK_VERSION,
        },
        "stock_original": {
            "filename": "B310s-22_UPDATE_21.333.01.00.00.BIN",
            "sha256": STOCK_SHA256,
            "size": 70731220,
            "version": "21.333.01.00.00",
            "version_header": STOCK_VERSION,
            "balongflash_log": "B310s-22_UPDATE_21.333.01.00.00.balongflash.txt",
        },
        "rollback_264": {
            "filename": "B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN",
            "sha256": "11" * 32,
            "size": 70732200,
            "version": "21.333.01.00.264",
            "version_header": ROLLBACK_VERSION,
            "balongflash_log": (
                "B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.balongflash.txt"
            ),
        },
        "partitions": partitions,
    }


class RollbackPayloadTests(unittest.TestCase):
    def test_accepts_same_payloads_with_different_version_and_signature(self):
        stock = _image(STOCK_VERSION, sign_length=64)
        rollback = _image(ROLLBACK_VERSION, sign_length=80)
        sc.verify_rollback_payloads(stock, rollback)

    def test_rejects_changed_partition_payload(self):
        stock = _image(STOCK_VERSION)
        rollback = _image(
            ROLLBACK_VERSION, overrides={0x590000: b"tampered-system-payload"}
        )
        with self.assertRaises(ValueError):
            sc.verify_rollback_payloads(stock, rollback)

    def test_rejects_missing_partition(self):
        stock = _image(STOCK_VERSION)
        rollback = _image(ROLLBACK_VERSION, omit=(0x5B0000,))
        with self.assertRaises(ValueError):
            sc.verify_rollback_payloads(stock, rollback)


class StageManifestValidationTests(unittest.TestCase):
    def test_accepts_valid_manifest(self):
        sc.validate_stage_manifest(_manifest())

    def test_rejects_wrong_schema(self):
        manifest = _manifest()
        manifest["schema"] = 2
        with self.assertRaises(ValueError):
            sc.validate_stage_manifest(manifest)

    def test_rejects_wrong_hashes(self):
        cases = [
            lambda m: m["stock_original"].__setitem__("sha256", "00" * 32),
            lambda m: m["rollback_264"].__setitem__("sha256", "not-a-hash"),
            lambda m: m["custom_flash"].__setitem__("sha256", "00" * 32),
            lambda m: m.__setitem__("key_hash", "00" * 32),
        ]
        for index, mutate in enumerate(cases):
            with self.subTest(case=index):
                manifest = _manifest()
                mutate(manifest)
                with self.assertRaises(ValueError):
                    sc.validate_stage_manifest(manifest)

    def test_rejects_wrong_versions(self):
        cases = [
            lambda m: m["stock_original"].__setitem__("version", "21.333.01.00.264"),
            lambda m: m["stock_original"].__setitem__(
                "version_header", ROLLBACK_VERSION
            ),
            lambda m: m["rollback_264"].__setitem__("version", "21.333.01.00.00"),
            lambda m: m["rollback_264"].__setitem__("version_header", STOCK_VERSION),
            lambda m: m["custom_flash"].__setitem__("version", "21.333.01.00.00"),
            lambda m: m["custom_flash"].__setitem__("version_header", STOCK_VERSION),
        ]
        for index, mutate in enumerate(cases):
            with self.subTest(case=index):
                manifest = _manifest()
                mutate(manifest)
                with self.assertRaises(ValueError):
                    sc.validate_stage_manifest(manifest)

    def test_rejects_missing_custom_entry(self):
        manifest = _manifest()
        del manifest["custom_flash"]
        with self.assertRaises(ValueError):
            sc.validate_stage_manifest(manifest)

    def test_rejects_custom_path_escaping_firmware(self):
        for bad_path in (
            "secrets/private.key",
            "firmware/../secrets/private.key",
            "/firmware/privileged.BIN",
        ):
            with self.subTest(path=bad_path):
                manifest = _manifest()
                manifest["custom_flash"]["path"] = bad_path
                with self.assertRaises(ValueError):
                    sc.validate_stage_manifest(manifest)

    def test_rejects_staged_filename_containing_slash_or_dotdot(self):
        cases = [
            lambda m: m["stock_original"].__setitem__(
                "filename", "../escape.BIN"
            ),
            lambda m: m["rollback_264"].__setitem__(
                "filename", "subdir/rollback.BIN"
            ),
            lambda m: m["rollback_264"].__setitem__(
                "balongflash_log", "../escape.log"
            ),
        ]
        for index, mutate in enumerate(cases):
            with self.subTest(case=index):
                manifest = _manifest()
                mutate(manifest)
                with self.assertRaises(ValueError):
                    sc.validate_stage_manifest(manifest)


class SourceSafetyTests(unittest.TestCase):
    def test_stage_module_has_no_network_imports(self):
        source = (ROOT / "scripts" / "phase3" / "stage_rollback.py").read_text()
        for token in (
            "requests",
            "socket",
            "huawei_lte_api",
            "urllib.request",
            "http.client",
        ):
            with self.subTest(token=token):
                self.assertNotIn(token, source)


REAL_INPUTS = (
    sc.STOCK_BIN.exists()
    and sc.CUSTOM_BIN.exists()
    and sc.CUSTOM_MANIFEST.exists()
    and sc.SIGN_BIN.exists()
    and sc.PRIVATE_KEY.exists()
    and sc.PUBLIC_KEY.exists()
    and sc.BALONG_FLASH.exists()
    and (
        ROOT
        / "firmware"
        / "unpacked"
        / "webui"
        / "WebApp"
        / "common"
        / "config"
        / "version.xml"
    ).exists()
)


@unittest.skipUnless(REAL_INPUTS, "real Phase 3 staging inputs not present")
class RealStagingTests(unittest.TestCase):
    def test_stage_and_verify_real_rollback(self):
        with tempfile.TemporaryDirectory() as tempdir:
            stage_dir = Path(tempdir)
            manifest = sc.stage_rollback(stage_dir)

            stock_copy = stage_dir / sc.STOCK_COPY_FILENAME
            rollback_path = stage_dir / sc.ROLLBACK_FILENAME
            self.assertEqual(
                hashlib.sha256(stock_copy.read_bytes()).hexdigest(),
                "e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299",
            )
            rollback_data = rollback_path.read_bytes()
            rollback_image = fi.parse_firmware(rollback_data)
            fi.validate_image(
                rollback_image,
                sc.ROLLBACK_VERSION_HEADER,
                fi.EXPECTED_KEY_HASH,
                signed=True,
            )
            stock_image = fi.parse_firmware(stock_copy.read_bytes())
            sc.verify_rollback_payloads(stock_image, rollback_image)
            sc.validate_stage_manifest(manifest)
            self.assertEqual(
                manifest["custom_flash"]["sha256"],
                "132d7768e1891499a5639d16c1c45e22a191f0e8fd58fa344f9baad731f358cb",
            )
            self.assertEqual(
                manifest["rollback_264"]["sha256"],
                hashlib.sha256(rollback_data).hexdigest(),
            )
            self.assertFalse(
                [
                    path.name
                    for path in stage_dir.iterdir()
                    if path.name.startswith(".tmp")
                ]
            )
            self.assertTrue((stage_dir / sc.MANIFEST_FILENAME).is_file())
            sc.verify_stage(stage_dir)
            self.assertEqual(sc.main(["--verify", "--stage-dir", str(stage_dir)]), 0)


if __name__ == "__main__":
    unittest.main()
