"""Phase 2 B310s-22 custom firmware build orchestration (offline only)."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import firmware_image as fi

ROOT = Path(__file__).resolve().parents[2]

OVERLAY_NAME = "b310s-22_21.333.01.00.00"
OVERLAY_SRC = ROOT / "scripts" / "phase2" / "overlay" / OVERLAY_NAME
KITCHEN = ROOT / "firmware" / "tooling" / "huawei_balong_modfw_kitchen"
STOCK_UNPACKED = ROOT / "firmware" / "unpacked"
STOCK_BIN = (
    ROOT
    / "firmware"
    / "stock_extracted"
    / "Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA"
    / "Firmware"
    / "B310s-22_UPDATE_21.333.01.00.00.BIN"
)
SIGN_DIR = ROOT / "firmware" / "tooling" / "make_pkg_secure_v1_3"
SIGN_BIN = SIGN_DIR / "sign"
PRIVATE_KEY = SIGN_DIR / "private.key"
PUBLIC_KEY = SIGN_DIR / "public.key"
BALONG_FLASH = ROOT / "firmware" / "tooling" / "balongflash" / "balong_flash"
BUILD_DIR = ROOT / "firmware" / "build" / "phase2"

TARGET_VERSION_SHORT = "21.333.01.00.264"
TARGET_VERSION_HEADER = ":BV7R11C:21.333.01.00.264"
FINAL_FILENAME = "B310s-22_UPDATE_21.333.01.00.264_MOD.BIN"
UNSIGNED_FILENAME = "B310s-22_UPDATE_21.333.01.00.264_MOD_unsigned.BIN"
BALONGFLASH_LOG_NAME = "B310s-22_UPDATE_21.333.01.00.264_MOD.balongflash.txt"
WEBUI_VERSION_RE = re.compile(r"\d+(?:\.\d+){4}")


def parse_webui_version(xml_text: str) -> str:
    try:
        root = ET.fromstring(xml_text.lstrip("\ufeff"))
    except ET.ParseError as exc:
        raise ValueError("invalid version.xml") from exc
    node = root.find("webui")
    if node is None or not (node.text or "").strip():
        raise ValueError("version.xml has no <webui> version")
    version = node.text.strip()
    if not WEBUI_VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid WebUI version: {version!r}")
    return version


def webui_sign_version(version: str) -> str:
    if not WEBUI_VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid WebUI version: {version!r}")
    return f"WEBUI_{version}_MRE5"


def signing_args(
    source: Path,
    dest: Path,
    private_key: Path,
    public_key: Path,
    webui_version: str,
) -> list[str]:
    return [
        "-s",
        str(source),
        str(dest),
        str(private_key),
        str(public_key),
        "-sv",
        "1.3",
        "-i",
        f"WEBUI:{webui_sign_version(webui_version)}",
    ]


def verify_non_target_unchanged(stock: fi.FirmwareImage, final: fi.FirmwareImage) -> None:
    stock_non_target = {
        p.header.code: p
        for p in stock.partitions
        if p.header.code not in fi.TARGET_CODES
    }
    final_non_target = {
        p.header.code: p
        for p in final.partitions
        if p.header.code not in fi.TARGET_CODES
    }
    if set(stock_non_target) != set(final_non_target):
        raise ValueError("non-target partition set changed")
    for code, stock_part in stock_non_target.items():
        name = fi.PART_NAMES.get(code, f"{code:#08x}")
        final_part = final_non_target[code]
        if fi.strip_signature_pimage(stock_part.pimage) != fi.strip_signature_pimage(
            final_part.pimage
        ):
            raise ValueError(f"non-target partition {name} changed")


def _cpio_newc_members(data: bytes) -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    offset = 0
    while offset < len(data):
        if data[offset : offset + 6] != b"070701":
            raise ValueError(f"unsupported cpio header at offset {offset:#x}")
        if offset + 110 > len(data):
            raise ValueError("truncated cpio header")
        fields_hex = data[offset + 6 : offset + 110]
        try:
            fields = [
                int(fields_hex[i : i + 8], 16) for i in range(0, 104, 8)
            ]
        except ValueError as exc:
            raise ValueError("invalid cpio header fields") from exc
        filesize = fields[6]
        namesize = fields[11]
        name_start = offset + 110
        name_end = name_start + namesize
        if namesize <= 0 or name_end > len(data):
            raise ValueError("truncated cpio filename")
        name = data[name_start:name_end].rstrip(b"\0").decode(
            "utf-8", errors="replace"
        )
        data_start = (name_end + 3) & ~3
        data_end = data_start + filesize
        if data_end > len(data):
            raise ValueError(f"truncated cpio payload for {name!r}")
        if name == "TRAILER!!!":
            break
        if name.startswith("./"):
            name = name[2:]
        if name not in (".", ""):
            members[name] = data[data_start:data_end]
        offset = (data_end + 3) & ~3
    else:
        raise ValueError("cpio archive missing TRAILER!!!")
    return members


def verify_app_cpio(app_cpio: bytes, stock_led: bytes) -> None:
    members = _cpio_newc_members(app_cpio)
    if members.get("bin/led") != stock_led:
        raise ValueError("built APP cpio does not contain restored stock B310 led")
    forbidden = [
        name
        for name in members
        if name == "bin/led.orig" or name.startswith("bin/led_hijack")
    ]
    if forbidden:
        raise ValueError(f"built APP cpio retains E-series led files: {forbidden}")


def validate_manifest(manifest: dict) -> None:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    required = {
        "schema",
        "output",
        "sha256",
        "size",
        "version",
        "version_header",
        "webui_version",
        "webui_sign_version",
        "key_hash",
        "dload_id",
        "dload_name",
        "balongflash_log",
        "partitions",
    }
    missing = sorted(required - set(manifest))
    if missing:
        raise ValueError(f"manifest missing keys: {missing}")
    if manifest["schema"] != 1:
        raise ValueError("unsupported manifest schema")
    if manifest["output"] != FINAL_FILENAME:
        raise ValueError("manifest output filename mismatch")
    sha256 = manifest["sha256"]
    if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("manifest sha256 is invalid")
    if not isinstance(manifest["size"], int) or manifest["size"] <= 0:
        raise ValueError("manifest size is invalid")
    if manifest["version"] != TARGET_VERSION_SHORT:
        raise ValueError("manifest version mismatch")
    if manifest["version_header"] != TARGET_VERSION_HEADER:
        raise ValueError("manifest version header mismatch")
    try:
        expected_webui_sign = webui_sign_version(manifest["webui_version"])
    except (TypeError, ValueError) as exc:
        raise ValueError("manifest WebUI version is invalid") from exc
    if manifest["webui_sign_version"] != expected_webui_sign:
        raise ValueError("manifest WebUI sign version mismatch")
    if str(manifest["key_hash"]).lower() != fi.EXPECTED_KEY_HASH:
        raise ValueError("manifest key hash mismatch")
    if manifest["dload_id"] != "d" or manifest["dload_name"] != "FW_WEBUI":
        raise ValueError("manifest dload facts mismatch")
    if not isinstance(manifest["balongflash_log"], str) or not manifest["balongflash_log"]:
        raise ValueError("manifest balongflash log name is invalid")

    partitions = manifest["partitions"]
    if not isinstance(partitions, list) or len(partitions) != len(fi.ALLOWED_CODES):
        raise ValueError("manifest partition list has wrong length")
    for index, (entry, code) in enumerate(zip(partitions, fi.ALLOWED_CODES)):
        if not isinstance(entry, dict):
            raise ValueError("manifest partition entry is invalid")
        if entry.get("index") != index:
            raise ValueError(f"manifest partition index mismatch at {index}")
        try:
            entry_code = int(entry["code"], 16)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"manifest partition code invalid at {index}") from exc
        if entry_code != code:
            raise ValueError(f"manifest partition code mismatch at {index}")
        if entry.get("name") != fi.PART_NAMES[code]:
            raise ValueError(f"manifest partition name mismatch at {index}")
        if not isinstance(entry.get("size"), int) or entry["size"] < 0:
            raise ValueError(f"manifest partition size invalid at {index}")


def _run(args: list, *, cwd: Path | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [str(arg) for arg in args],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    if proc.returncode != 0:
        command = " ".join(str(arg) for arg in args)
        raise RuntimeError(
            f"command failed ({proc.returncode}): {command}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def _require_inputs() -> None:
    required = [
        OVERLAY_SRC,
        KITCHEN / "build.sh",
        STOCK_UNPACKED / "system",
        STOCK_UNPACKED / "app",
        STOCK_UNPACKED / "webui",
        STOCK_BIN,
        SIGN_BIN,
        PRIVATE_KEY,
        PUBLIC_KEY,
        BALONG_FLASH,
    ]
    missing = [str(path) for path in required if not path.exists()]
    if missing:
        raise RuntimeError(f"missing build inputs: {missing}")


def _install_overlay() -> None:
    dest = KITCHEN / "device_overlay" / OVERLAY_NAME
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(OVERLAY_SRC, dest)


def _run_kitchen() -> dict[int, bytes]:
    _run(["./build.sh", "v7r11", OVERLAY_NAME, str(STOCK_UNPACKED)], cwd=KITCHEN)
    workdir = KITCHEN / "workdir"
    cpios = {}
    for name, code in (
        ("system", 0x590000),
        ("app", 0x5A0000),
        ("webui", 0x5B0000),
    ):
        src = workdir / f"{name}.cpio"
        if not src.is_file():
            raise RuntimeError(f"kitchen did not produce {src}")
        dst = BUILD_DIR / f"{name}.cpio"
        shutil.copy2(src, dst)
        cpios[code] = dst.read_bytes()

    stock_led = (STOCK_UNPACKED / "app" / "bin" / "led").read_bytes()
    verify_app_cpio(cpios[0x5A0000], stock_led)
    built_led = workdir / "app" / "bin" / "led"
    if not built_led.is_file() or built_led.read_bytes() != stock_led:
        raise RuntimeError("built APP does not contain restored stock B310 led")
    if (workdir / "app" / "bin" / "led_hijack").exists():
        raise RuntimeError("built APP still contains led_hijack")
    if (workdir / "app" / "bin" / "led.orig").exists():
        raise RuntimeError("built APP still contains led.orig")
    return cpios


def _verify_balongflash_log(log_bytes: bytes) -> None:
    text = log_bytes.decode("utf-8", errors="replace")
    if "FW_WEBUI" not in text:
        raise ValueError("balong_flash output missing FW_WEBUI")
    if TARGET_VERSION_SHORT not in text:
        raise ValueError("balong_flash output missing target version")
    if fi.EXPECTED_KEY_HASH.upper() not in text.upper():
        raise ValueError("balong_flash output missing expected key hash")
    partition_lines = re.findall(r"(?m)^\s*(\d{2})\s+[0-9a-f]{8}\s+", text)
    if len(partition_lines) != len(fi.ALLOWED_CODES):
        raise ValueError(
            f"balong_flash output lists {len(partition_lines)} partitions, "
            f"expected {len(fi.ALLOWED_CODES)}"
        )


def build_firmware() -> dict:
    _require_inputs()
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    final_path = BUILD_DIR / FINAL_FILENAME
    unsigned_path = BUILD_DIR / UNSIGNED_FILENAME
    log_path = BUILD_DIR / BALONGFLASH_LOG_NAME
    manifest_path = BUILD_DIR / "manifest.json"
    for stale in (final_path, unsigned_path, log_path, manifest_path):
        if stale.exists():
            stale.unlink()

    try:
        print("[1/6] installing B310s-22 overlay into kitchen")
        _install_overlay()

        print("[2/6] building system/APP/WEBUI cpio images")
        cpios = _run_kitchen()

        version_xml = (
            STOCK_UNPACKED
            / "webui"
            / "WebApp"
            / "common"
            / "config"
            / "version.xml"
        ).read_text()
        webui_version = parse_webui_version(version_xml)

        print("[3/6] stripping stock signature")
        unsigned_stock_path = BUILD_DIR / "stock_unsigned.BIN"
        if unsigned_stock_path.exists():
            unsigned_stock_path.unlink()
        _run([SIGN_BIN, "-r", STOCK_BIN, unsigned_stock_path])
        stock_data = STOCK_BIN.read_bytes()
        stock_image = fi.parse_firmware(stock_data)
        unsigned_stock = fi.parse_firmware(unsigned_stock_path.read_bytes())

        print("[4/6] replacing target partitions and spoofing version")
        modified = unsigned_stock
        for code in (0x590000, 0x5A0000, 0x5B0000):
            modified = fi.replace_partition(modified, code, cpios[code])
        modified = fi.set_firmware_version(modified, TARGET_VERSION_HEADER)
        fi.validate_image(
            modified, TARGET_VERSION_HEADER, fi.EXPECTED_KEY_HASH, signed=False
        )
        verify_non_target_unchanged(stock_image, modified)
        unsigned_path.write_bytes(fi.serialize_firmware(modified))

        print("[5/6] signing image with leaked keypair")
        _run(
            [SIGN_BIN]
            + signing_args(
                unsigned_path,
                final_path,
                PRIVATE_KEY,
                PUBLIC_KEY,
                webui_version,
            )
        )

        print("[6/6] validating final image offline")
        final_data = final_path.read_bytes()
        final_image = fi.parse_firmware(final_data)
        fi.validate_image(
            final_image, TARGET_VERSION_HEADER, fi.EXPECTED_KEY_HASH, signed=True
        )
        verify_non_target_unchanged(stock_image, final_image)
        final_by_code = {p.header.code: p for p in final_image.partitions}
        for code, expected_pimage in cpios.items():
            if final_by_code[code].pimage != expected_pimage:
                raise ValueError(
                    f"final partition {fi.PART_NAMES[code]} does not match built cpio"
                )

        flash_proc = subprocess.run(
            [str(BALONG_FLASH), "-m", str(final_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if flash_proc.returncode != 0:
            raise RuntimeError(
                f"balong_flash -m failed ({flash_proc.returncode}): "
                f"{flash_proc.stderr.decode('utf-8', errors='replace')}"
            )
        log_bytes = flash_proc.stdout + flash_proc.stderr
        _verify_balongflash_log(log_bytes)
        log_path.write_bytes(log_bytes)

        manifest = {
            "schema": 1,
            "output": FINAL_FILENAME,
            "sha256": hashlib.sha256(final_data).hexdigest(),
            "size": len(final_data),
            "version": TARGET_VERSION_SHORT,
            "version_header": TARGET_VERSION_HEADER,
            "webui_version": webui_version,
            "webui_sign_version": webui_sign_version(webui_version),
            "key_hash": fi.EXPECTED_KEY_HASH,
            "dload_id": "d",
            "dload_name": "FW_WEBUI",
            "balongflash_log": BALONGFLASH_LOG_NAME,
            "partitions": [
                {
                    "index": index,
                    "code": f"0x{part.header.code:06x}",
                    "name": fi.PART_NAMES[part.header.code],
                    "size": part.header.psize,
                }
                for index, part in enumerate(final_image.partitions)
            ],
        }
        validate_manifest(manifest)
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        print(f"built: {final_path}")
        print(f"sha256: {manifest['sha256']}")
        print(f"manifest: {manifest_path}")
        print(f"balong_flash map: {log_path}")
        return manifest
    except Exception:
        if final_path.exists():
            final_path.unlink()
        raise


if __name__ == "__main__":
    try:
        build_firmware()
    except Exception as exc:
        print(f"BUILD FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
