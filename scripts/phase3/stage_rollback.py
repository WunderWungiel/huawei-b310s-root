"""Phase 3 offline rollback staging for the B310s-22 (no live actions)."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PHASE2_DIR = ROOT / "scripts" / "phase2"
if str(PHASE2_DIR) not in sys.path:
    sys.path.insert(0, str(PHASE2_DIR))

import build_firmware as bf  # noqa: E402
import firmware_image as fi  # noqa: E402

STAGE_DIR = ROOT / "firmware" / "rollback" / "phase3"
STOCK_BIN = bf.STOCK_BIN
CUSTOM_BIN = bf.BUILD_DIR / bf.FINAL_FILENAME
CUSTOM_MANIFEST = bf.BUILD_DIR / "manifest.json"
SIGN_BIN = bf.SIGN_BIN
PRIVATE_KEY = bf.PRIVATE_KEY
PUBLIC_KEY = bf.PUBLIC_KEY
BALONG_FLASH = bf.BALONG_FLASH
WEBUI_VERSION_XML = (
    ROOT
    / "firmware"
    / "unpacked"
    / "webui"
    / "WebApp"
    / "common"
    / "config"
    / "version.xml"
)

EXPECTED_STOCK_SHA256 = (
    "e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299"
)
EXPECTED_CUSTOM_SHA256 = (
    "132d7768e1891499a5639d16c1c45e22a191f0e8fd58fa344f9baad731f358cb"
)
STOCK_VERSION_SHORT = "21.333.01.00.00"
STOCK_VERSION_HEADER = ":BV7R11C:21.333.01.00.00"
ROLLBACK_VERSION_SHORT = "21.333.01.00.264"
ROLLBACK_VERSION_HEADER = ":BV7R11C:21.333.01.00.264"
STOCK_COPY_FILENAME = "B310s-22_UPDATE_21.333.01.00.00.BIN"
ROLLBACK_FILENAME = "B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN"
STOCK_LOG_FILENAME = "B310s-22_UPDATE_21.333.01.00.00.balongflash.txt"
ROLLBACK_LOG_FILENAME = (
    "B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.balongflash.txt"
)
MANIFEST_FILENAME = "manifest.json"

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_LOG_PARTITION_RE = re.compile(
    r"(?m)^\s*(\d{2})\s+[0-9a-f]{8}\s+(\d+)\s+(\S+)\s*$"
)


def _partition_metadata(image: fi.FirmwareImage) -> list[dict]:
    return [
        {
            "index": index,
            "code": f"0x{part.header.code:06x}",
            "name": fi.PART_NAMES[part.header.code],
            "size": part.header.psize,
        }
        for index, part in enumerate(image.partitions)
    ]


def _run(args: list) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [str(arg) for arg in args],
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


def _verify_balong_log(
    log_bytes: bytes,
    expected_version: str,
    expected_partitions: list[dict] | None = None,
) -> None:
    text = log_bytes.decode("utf-8", errors="replace")
    if "FW_WEBUI" not in text:
        raise ValueError("balong_flash output missing FW_WEBUI")
    if expected_version not in text:
        raise ValueError(
            f"balong_flash output missing expected version {expected_version!r}"
        )
    if fi.EXPECTED_KEY_HASH.upper() not in text.upper():
        raise ValueError("balong_flash output missing expected key hash")
    partition_lines = _LOG_PARTITION_RE.findall(text)
    if len(partition_lines) != len(fi.ALLOWED_CODES):
        raise ValueError(
            f"balong_flash output lists {len(partition_lines)} partitions, "
            f"expected {len(fi.ALLOWED_CODES)}"
        )
    if expected_partitions is not None:
        expected = [
            (f"{entry['index']:02d}", str(entry["size"]), entry["name"])
            for entry in expected_partitions
        ]
        actual = [(match[0], match[1], match[2]) for match in partition_lines]
        if actual != expected:
            raise ValueError(
                "balong_flash output partition metadata does not match image"
            )


def run_balong_map(bin_path: Path, expected_version: str) -> bytes:
    proc = subprocess.run(
        [str(BALONG_FLASH), "-m", str(bin_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"balong_flash -m failed ({proc.returncode}) for {bin_path}: "
            f"{proc.stderr.decode('utf-8', errors='replace')}"
        )
    log_bytes = proc.stdout + proc.stderr
    _verify_balong_log(log_bytes, expected_version)
    return log_bytes


def verify_rollback_payloads(
    stock: fi.FirmwareImage, rollback: fi.FirmwareImage
) -> None:
    stock_codes = {part.header.code for part in stock.partitions}
    rollback_codes = {part.header.code for part in rollback.partitions}
    if stock_codes != rollback_codes:
        raise ValueError(
            "rollback partition set differs from stock: "
            f"{sorted(hex(code) for code in rollback_codes)} != "
            f"{sorted(hex(code) for code in stock_codes)}"
        )
    stock_by_code = {part.header.code: part for part in stock.partitions}
    for part in rollback.partitions:
        code = part.header.code
        name = fi.PART_NAMES.get(code, f"{code:#08x}")
        if fi.strip_signature_pimage(
            stock_by_code[code].pimage
        ) != fi.strip_signature_pimage(part.pimage):
            raise ValueError(f"rollback partition {name} payload changed")


def _require_entry(manifest: dict, key: str) -> dict:
    entry = manifest.get(key)
    if not isinstance(entry, dict):
        raise ValueError(f"manifest entry {key} is missing or invalid")
    return entry


def _validate_sha256(value: object, label: str) -> None:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{label} sha256 is invalid")


def _validate_size(value: object, label: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{label} size is invalid")


def _validate_plain_filename(value: object, label: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value == "."
        or "/" in value
        or "\\" in value
        or ".." in value
    ):
        raise ValueError(f"{label} filename must be a plain filename")


def _validate_custom_path(value: object) -> None:
    if not isinstance(value, str) or not value:
        raise ValueError("manifest custom_flash path is invalid")
    if value.startswith("/") or "\\" in value:
        raise ValueError("manifest custom_flash path must be repo-relative")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("manifest custom_flash path contains unsafe components")
    if len(parts) < 2 or parts[0] != "firmware":
        raise ValueError("manifest custom_flash path must be under firmware/")


def validate_stage_manifest(manifest: dict) -> None:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    required = {
        "schema",
        "date",
        "key_hash",
        "custom_flash",
        "stock_original",
        "rollback_264",
        "partitions",
    }
    missing = sorted(required - set(manifest))
    if missing:
        raise ValueError(f"manifest missing keys: {missing}")
    if manifest["schema"] != 1:
        raise ValueError("unsupported manifest schema")
    if not isinstance(manifest["date"], str) or not manifest["date"]:
        raise ValueError("manifest date is invalid")
    if (
        not isinstance(manifest["key_hash"], str)
        or manifest["key_hash"].lower() != fi.EXPECTED_KEY_HASH
    ):
        raise ValueError("manifest key hash mismatch")

    custom = _require_entry(manifest, "custom_flash")
    _validate_custom_path(custom.get("path"))
    _validate_sha256(custom.get("sha256"), "custom_flash")
    if custom["sha256"] != EXPECTED_CUSTOM_SHA256:
        raise ValueError("manifest custom_flash sha256 mismatch")
    _validate_size(custom.get("size"), "custom_flash")
    if custom.get("version") != ROLLBACK_VERSION_SHORT:
        raise ValueError("manifest custom_flash version mismatch")
    if custom.get("version_header") != ROLLBACK_VERSION_HEADER:
        raise ValueError("manifest custom_flash version header mismatch")

    stock = _require_entry(manifest, "stock_original")
    _validate_plain_filename(stock.get("filename"), "stock_original")
    _validate_sha256(stock.get("sha256"), "stock_original")
    if stock["sha256"] != EXPECTED_STOCK_SHA256:
        raise ValueError("manifest stock_original sha256 mismatch")
    _validate_size(stock.get("size"), "stock_original")
    if stock.get("version") != STOCK_VERSION_SHORT:
        raise ValueError("manifest stock_original version mismatch")
    if stock.get("version_header") != STOCK_VERSION_HEADER:
        raise ValueError("manifest stock_original version header mismatch")
    _validate_plain_filename(
        stock.get("balongflash_log"), "stock_original balongflash_log"
    )

    rollback = _require_entry(manifest, "rollback_264")
    _validate_plain_filename(rollback.get("filename"), "rollback_264")
    _validate_sha256(rollback.get("sha256"), "rollback_264")
    _validate_size(rollback.get("size"), "rollback_264")
    if rollback.get("version") != ROLLBACK_VERSION_SHORT:
        raise ValueError("manifest rollback_264 version mismatch")
    if rollback.get("version_header") != ROLLBACK_VERSION_HEADER:
        raise ValueError("manifest rollback_264 version header mismatch")
    _validate_plain_filename(
        rollback.get("balongflash_log"), "rollback_264 balongflash_log"
    )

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
        if (
            not isinstance(entry.get("size"), int)
            or isinstance(entry["size"], bool)
            or entry["size"] < 0
        ):
            raise ValueError(f"manifest partition size invalid at {index}")


def _require_inputs() -> None:
    required = [
        STOCK_BIN,
        CUSTOM_BIN,
        CUSTOM_MANIFEST,
        SIGN_BIN,
        PRIVATE_KEY,
        PUBLIC_KEY,
        BALONG_FLASH,
        WEBUI_VERSION_XML,
    ]
    missing = [str(path) for path in required if not path.exists()]
    if missing:
        raise RuntimeError(f"missing staging inputs: {missing}")


def _sha256_file(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def _publish_stage(work_dir: Path, stage_dir: Path) -> None:
    parent = stage_dir.parent
    backup_dir = None
    if stage_dir.exists():
        backup_dir = Path(
            tempfile.mkdtemp(prefix=f".{stage_dir.name}.old-", dir=parent)
        )
        backup_dir.rmdir()
        os.replace(stage_dir, backup_dir)
    try:
        os.replace(work_dir, stage_dir)
    except Exception:
        if (
            backup_dir is not None
            and backup_dir.exists()
            and not stage_dir.exists()
        ):
            os.replace(backup_dir, stage_dir)
        raise
    if backup_dir is not None and backup_dir.exists():
        shutil.rmtree(backup_dir)


def stage_rollback(stage_dir: Path = STAGE_DIR) -> dict:
    stage_dir = Path(stage_dir)
    _require_inputs()

    phase2_manifest = json.loads(CUSTOM_MANIFEST.read_text())
    bf.validate_manifest(phase2_manifest)
    custom_data = CUSTOM_BIN.read_bytes()
    custom_sha256 = hashlib.sha256(custom_data).hexdigest()
    if custom_sha256 != phase2_manifest["sha256"]:
        raise ValueError("custom BIN sha256 does not match Phase 2 manifest")
    if len(custom_data) != phase2_manifest["size"]:
        raise ValueError("custom BIN size does not match Phase 2 manifest")
    if custom_sha256 != EXPECTED_CUSTOM_SHA256:
        raise ValueError("custom BIN sha256 does not match expected Phase 2 hash")
    custom_image = fi.parse_firmware(custom_data)
    fi.validate_image(
        custom_image,
        ROLLBACK_VERSION_HEADER,
        fi.EXPECTED_KEY_HASH,
        signed=True,
    )

    stock_data = STOCK_BIN.read_bytes()
    stock_sha256 = hashlib.sha256(stock_data).hexdigest()
    if stock_sha256 != EXPECTED_STOCK_SHA256:
        raise ValueError("stock BIN sha256 does not match expected stock hash")
    stock_image = fi.parse_firmware(stock_data)
    fi.validate_image(
        stock_image, STOCK_VERSION_HEADER, fi.EXPECTED_KEY_HASH, signed=True
    )

    stage_dir.parent.mkdir(parents=True, exist_ok=True)
    work_dir = Path(
        tempfile.mkdtemp(prefix=f".{stage_dir.name}.tmp-", dir=stage_dir.parent)
    )
    try:
        stock_copy_path = work_dir / STOCK_COPY_FILENAME
        rollback_path = work_dir / ROLLBACK_FILENAME
        manifest_path = work_dir / MANIFEST_FILENAME
        stock_log_path = work_dir / STOCK_LOG_FILENAME
        rollback_log_path = work_dir / ROLLBACK_LOG_FILENAME
        stock_copy_path.write_bytes(stock_data)

        unsigned_stock_path = work_dir / ".tmp_stock_unsigned.BIN"
        unsigned_rollback_path = work_dir / ".tmp_rollback_unsigned.BIN"
        try:
            _run([SIGN_BIN, "-r", STOCK_BIN, unsigned_stock_path])
            unsigned_stock = fi.parse_firmware(unsigned_stock_path.read_bytes())
            fi.validate_image(
                unsigned_stock,
                STOCK_VERSION_HEADER,
                fi.EXPECTED_KEY_HASH,
                signed=False,
            )

            modified = fi.set_firmware_version(
                unsigned_stock, ROLLBACK_VERSION_HEADER
            )
            fi.validate_image(
                modified,
                ROLLBACK_VERSION_HEADER,
                fi.EXPECTED_KEY_HASH,
                signed=False,
            )
            unsigned_rollback_path.write_bytes(fi.serialize_firmware(modified))

            webui_version = bf.parse_webui_version(WEBUI_VERSION_XML.read_text())
            _run(
                [SIGN_BIN]
                + bf.signing_args(
                    unsigned_rollback_path,
                    rollback_path,
                    PRIVATE_KEY,
                    PUBLIC_KEY,
                    webui_version,
                )
            )
        finally:
            for temp_path in (unsigned_stock_path, unsigned_rollback_path):
                if temp_path.exists():
                    temp_path.unlink()

        rollback_data = rollback_path.read_bytes()
        rollback_image = fi.parse_firmware(rollback_data)
        fi.validate_image(
            rollback_image,
            ROLLBACK_VERSION_HEADER,
            fi.EXPECTED_KEY_HASH,
            signed=True,
        )
        verify_rollback_payloads(stock_image, rollback_image)

        stock_log = run_balong_map(stock_copy_path, STOCK_VERSION_SHORT)
        rollback_log = run_balong_map(rollback_path, ROLLBACK_VERSION_SHORT)
        _verify_balong_log(
            stock_log,
            STOCK_VERSION_SHORT,
            _partition_metadata(stock_image),
        )
        _verify_balong_log(
            rollback_log,
            ROLLBACK_VERSION_SHORT,
            _partition_metadata(rollback_image),
        )
        stock_log_path.write_bytes(stock_log)
        rollback_log_path.write_bytes(rollback_log)

        manifest = {
            "schema": 1,
            "date": datetime.date.today().isoformat(),
            "key_hash": fi.EXPECTED_KEY_HASH,
            "custom_flash": {
                "path": CUSTOM_BIN.relative_to(ROOT).as_posix(),
                "sha256": custom_sha256,
                "size": len(custom_data),
                "version": ROLLBACK_VERSION_SHORT,
                "version_header": ROLLBACK_VERSION_HEADER,
            },
            "stock_original": {
                "filename": STOCK_COPY_FILENAME,
                "sha256": stock_sha256,
                "size": len(stock_data),
                "version": STOCK_VERSION_SHORT,
                "version_header": STOCK_VERSION_HEADER,
                "balongflash_log": STOCK_LOG_FILENAME,
            },
            "rollback_264": {
                "filename": ROLLBACK_FILENAME,
                "sha256": hashlib.sha256(rollback_data).hexdigest(),
                "size": len(rollback_data),
                "version": ROLLBACK_VERSION_SHORT,
                "version_header": ROLLBACK_VERSION_HEADER,
                "balongflash_log": ROLLBACK_LOG_FILENAME,
            },
            "partitions": _partition_metadata(rollback_image),
        }
        validate_stage_manifest(manifest)
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        _publish_stage(work_dir, stage_dir)
        work_dir = None
        return manifest
    finally:
        if work_dir is not None and work_dir.exists():
            shutil.rmtree(work_dir)


def _read_staged_image(
    path: Path, label: str, expected_sha256: str, expected_size: int
) -> fi.FirmwareImage:
    if not path.is_file():
        raise ValueError(f"{label} file is missing: {path}")
    data = path.read_bytes()
    actual_sha256 = hashlib.sha256(data).hexdigest()
    if actual_sha256 != expected_sha256:
        raise ValueError(f"{label} sha256 mismatch")
    if len(data) != expected_size:
        raise ValueError(f"{label} size mismatch")
    return fi.parse_firmware(data)


def verify_stage(stage_dir: Path = STAGE_DIR) -> None:
    stage_dir = Path(stage_dir)
    manifest_path = stage_dir / MANIFEST_FILENAME
    if not manifest_path.is_file():
        raise ValueError(f"manifest is missing: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text())
    except json.JSONDecodeError as exc:
        raise ValueError("manifest is not valid JSON") from exc
    validate_stage_manifest(manifest)

    custom = manifest["custom_flash"]
    custom_path = ROOT / custom["path"]
    custom_image = _read_staged_image(
        custom_path,
        "custom_flash",
        custom["sha256"],
        custom["size"],
    )
    fi.validate_image(
        custom_image,
        ROLLBACK_VERSION_HEADER,
        fi.EXPECTED_KEY_HASH,
        signed=True,
    )

    stock_entry = manifest["stock_original"]
    stock_path = stage_dir / stock_entry["filename"]
    stock_image = _read_staged_image(
        stock_path,
        "stock_original",
        stock_entry["sha256"],
        stock_entry["size"],
    )
    fi.validate_image(
        stock_image,
        STOCK_VERSION_HEADER,
        fi.EXPECTED_KEY_HASH,
        signed=True,
    )

    rollback_entry = manifest["rollback_264"]
    rollback_path = stage_dir / rollback_entry["filename"]
    rollback_image = _read_staged_image(
        rollback_path,
        "rollback_264",
        rollback_entry["sha256"],
        rollback_entry["size"],
    )
    fi.validate_image(
        rollback_image,
        ROLLBACK_VERSION_HEADER,
        fi.EXPECTED_KEY_HASH,
        signed=True,
    )
    verify_rollback_payloads(stock_image, rollback_image)
    rollback_partitions = _partition_metadata(rollback_image)
    if manifest["partitions"] != rollback_partitions:
        raise ValueError("manifest partition metadata does not match image")

    for entry, expected_version, expected_partitions in (
        (
            stock_entry,
            STOCK_VERSION_SHORT,
            _partition_metadata(stock_image),
        ),
        (
            rollback_entry,
            ROLLBACK_VERSION_SHORT,
            rollback_partitions,
        ),
    ):
        log_path = stage_dir / entry["balongflash_log"]
        if not log_path.is_file():
            raise ValueError(f"balong_flash log is missing: {log_path}")
        _verify_balong_log(
            log_path.read_bytes(), expected_version, expected_partitions
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage or verify Phase 3 rollback artifacts (offline only)."
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="re-validate staged manifest, files, payloads, and logs",
    )
    parser.add_argument(
        "--stage-dir",
        type=Path,
        default=None,
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args(argv)
    stage_dir = args.stage_dir if args.stage_dir is not None else STAGE_DIR
    if args.verify:
        verify_stage(stage_dir)
        print(f"verify: PASS ({stage_dir})")
        return 0
    manifest = stage_rollback(stage_dir)
    print(f"staged: {stage_dir / manifest['rollback_264']['filename']}")
    print(f"rollback sha256: {manifest['rollback_264']['sha256']}")
    print(f"manifest: {stage_dir / MANIFEST_FILENAME}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"PHASE 3 STAGING FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
