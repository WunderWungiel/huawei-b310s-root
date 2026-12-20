# Huawei B310s-22 Phase 2 (Custom Image Build) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build, version-spoof to `21.333.01.00.264`, sign, and offline-validate a custom B310s-22 firmware image from the generic `.00` stock base, with no NVRAM/boot/modem partition changes.

**Architecture:** A tracked B310s-22 overlay is applied through the gitignored `huawei_balong_modfw_kitchen` to produce `system`/`app`/`webui` cpio images. A pure-Python firmware module rewrites only `System`, `APP`, and `WEBUI` in the stock BIN, updates header versions and CRCs, strips the old signature, then the leaked-key `sign` binary re-signs the image. Offline validation checks partition set, CRC/signature metadata, sizes, version, and byte-identical untouched partitions.

**Tech Stack:** Python 3.14 stdlib (`struct`, `hashlib`, `subprocess`, `unittest`), bash, `huawei_balong_modfw_kitchen`, `balongflash`, `sign` from `make_pkg_secure_v1_3` (gitignored under `firmware/`).

**Spec:** `docs/superpowers/specs/2026-12-17-huawei-b310s-custom-firmware-design.md`

## Global Constraints

- Never commit secrets, private keys, firmware binaries, or device identifiers. Keys/tooling stay under gitignored `firmware/` / `secrets/`; tracked notes are sanitized.
- Only modify `System` (`0x590000`), `APP` (`0x5a0000`), and `WEBUI` (`0x5b0000`). Never modify `Fastboot` body, `M3Boot_R11`, `M3Boot-ptable`, `Kernel_R11`, `VxWorks_R11`, `M3Image_R11`, `DSP_R11`, or `Nvdload_R11`.
- Never write/modify NVRAM, IMEI, or RF calibration. Do not run `imei` or add NVRAM-write actions.
- Target version header string is exactly `:BV7R11C:21.333.01.00.264` (the installed firmware version).
- No live device requests, uploads, or flashes in Phase 2; all work is offline.
- Use generic EU `21.333.01.00.00` stock BIN as base because exact `.264` image is unavailable; staged rollback will be that stock BIN in Phase 3.
- Signing must use the leaked keypair whose `public.key` SHA-256 is `778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697`.
- B310s partition limits: System 100 MiB, APP 25 MiB, WEBUI 48 MiB.

## Review Focus

- A modified image accidentally changes `Nvdload_R11` or any boot/modem partition even though only three partitions should be replaced; validate byte-for-byte against stock after stripping signatures.
- Version spoof only reaches the first partition header instead of all headers; validate all header version fields equal the target and header CRCs are valid.
- Signing metadata uses the wrong WebUI version format (`sign` rejects 4-part or missing-suffix forms); validate the final BIN with `balong_flash -m` and the expected key hash.
- Kitchen base's `led` wrapper/`led_hijack` is E-series-oriented; restore stock B310 `led` in the overlay and verify it is present in the built APP cpio.
- Private key contents or firmware binaries could leak into tracked paths or test output; verify `git status`/`git check-ignore` and never print key material.

---

### Task 1: B310s-22 device overlay + unit tests

**Files:**
- Create: `scripts/phase2/overlay/b310s-22_21.333.01.00.00/README.md`
- Create: `scripts/phase2/overlay/b310s-22_21.333.01.00.00/after_copy.sh`
- Create: `scripts/phase2/overlay/b310s-22_21.333.01.00.00/root/system/etc/sysctl.conf`
- Create: `scripts/phase2/overlay/b310s-22_21.333.01.00.00/root/system/etc/patchblocked_device.sh`
- Test: `tests/test_phase2_overlay.py`

**Interfaces:**
- Produces: non-empty kitchen overlay `device_overlay/b310s-22_21.333.01.00.00` with hostname `huawei-b310`, no-op `patchblocked_device.sh`, and `after_copy.sh` restoring `$WORKDIR/app/bin/led.orig` to `led` and deleting `led_hijack`.

- [ ] **Step 1:** Write failing test asserting overlay files exist, `sysctl.conf` contains `kernel.hostname=huawei-b310`, overlay scripts contain no `AT^PHYNUM`/`imei`/`nv_write` actions, and `after_copy.sh` restores `led.orig`.
- [ ] **Step 2:** Run `.venv/bin/python -m unittest tests.test_phase2_overlay -v`; expect failure.
- [ ] **Step 3:** Create the four overlay files (chmod +x `after_copy.sh` and `patchblocked_device.sh`).
- [ ] **Step 4:** Re-run test; expect PASS. Commit overlay + test.

### Task 2: Firmware image rewrite/validate module + unit tests

**Files:**
- Create: `scripts/phase2/firmware_image.py`
- Test: `tests/test_phase2_firmware_image.py`

**Interfaces:**
- Produces:
  - `crc16(data: bytes) -> int`
  - `parse_firmware(data: bytes) -> FirmwareImage` with `prefix: bytes` and `partitions: list[Partition]`
  - `serialize_firmware(image: FirmwareImage) -> bytes`
  - `replace_partition(image: FirmwareImage, code: int, pimage: bytes) -> FirmwareImage`
  - `set_firmware_version(image: FirmwareImage, version: str) -> FirmwareImage`
  - `signature_info(pimage: bytes) -> dict | None` with `sign_length`, `key_hash`
  - `strip_signature_pimage(pimage: bytes) -> bytes`
  - `validate_image(image: FirmwareImage, version: str, expected_key_hash: str, signed: bool = True) -> None`
  - constants `PART_NAMES`, `ALLOWED_CODES`, `TARGET_CODES`, `B310_MAX_SIZES`, `SIGNATURE_MARKER`, `EXPECTED_KEY_HASH`.

- [ ] **Step 1:** Write failing tests: CRC16 matches the real stock partition CRC values; parse/serialize round-trips a synthetic 2-partition firmware; `replace_partition` rejects non-target codes and recomputes psize/csum/header CRC; `set_firmware_version` updates all headers and rejects overlong strings; `validate_image` rejects wrong partition set, wrong version, missing/wrong-key signature, and oversize target partition; real stock parse (skip if BIN absent) yields the 11 expected codes and valid CRCs.
- [ ] **Step 2:** Run `.venv/bin/python -m unittest tests.test_phase2_firmware_image -v`; expect failure (module missing).
- [ ] **Step 3:** Implement `scripts/phase2/firmware_image.py` using `<III8sII16s16s32sHI` header (98 bytes), header CRC over header with CRC field zeroed, block CRC list per `blocksize`, 4-byte partition alignment, and `0xffaaaffa` signature tail parsing.
- [ ] **Step 4:** Re-run tests; expect PASS; also run full suite.
- [ ] **Step 5:** Commit module + tests.

### Task 3: Signing tooling verification + build orchestration

**Files:**
- Create: `scripts/phase2/build_firmware.py`
- Create: `recon/phase2-acquisition.md` (sanitized provenance/checksums only)
- Create (gitignored): `firmware/build/phase2/` outputs
- Test: `tests/test_phase2_build.py`

**Interfaces:**
- Consumes: `scripts/phase2/firmware_image.py`; gitignored `firmware/tooling/huawei_balong_modfw_kitchen`, `firmware/tooling/make_pkg_secure_v1_3/sign`, keys; stock BIN at `firmware/stock_extracted/Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA/Firmware/B310s-22_UPDATE_21.333.01.00.00.BIN`.
- Produces: `.venv/bin/python scripts/phase2/build_firmware.py` creates `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN` and validation report.

- [ ] **Step 1:** Write provenance `recon/phase2-acquisition.md`: 4pda source URL, archive SHA-256, public-key hash match, private key path redacted, note that `sign` is static i386 ELF and `sign -r`/`-s` were tested offline, exact `.264` not found so `.00` fallback chosen, qhuaweiflash build status. No key contents.
- [ ] **Step 2:** Write `tests/test_phase2_build.py` for build helpers: WebUI version parsing from `version.xml`, signing argument construction (`WEBUI_<ver>_MRE5`), and manifest validation; run and expect fail.
- [ ] **Step 3:** Implement `scripts/phase2/build_firmware.py`: install overlay into kitchen, run `build.sh v7r11 b310s-22_21.333.01.00.00 <stock unpacked root>`, copy cpios into `firmware/build/phase2/`, run `sign -r` on stock BIN (stdin DEVNULL), replace `System`/`APP`/`WEBUI` with cpios, set version `21.333.01.00.264`, run `sign -s ... -sv 1.3 -i WEBUI:WEBUI_<ver>_MRE5`, validate final image (signature key hash, exactly 11 expected codes, all CRCs, target sizes, version, non-target partition pimages byte-identical after signature stripping), run `balong_flash -m` and save log/manifest; fail loudly on any check.
- [ ] **Step 4:** Run build script; verify final BIN exists, `balong_flash -m` reports `.264`, `FW_WEBUI`, key hash `778A8D17…`, and 11 partitions. Confirm no secrets/firmware staged in git.
- [ ] **Step 5:** Run full test suite; commit scripts/tests/notes.

### Task 4: Phase 2 summary + handoff update

**Files:**
- Create: `recon/phase2-summary.md`
- Modify: `recon/handoff.md`, `docs/superpowers/specs/2026-12-17-huawei-b310s-custom-firmware-design.md` status only

- [ ] **Step 1:** Write sanitized build summary: overlay contents, output path, SHA-256 of output, `balong_flash -m` facts, exact command/tooling provenance, fallback note, what remains before Phase 3 (rollback staging + owner approval).
- [ ] **Step 2:** Update handoff/spec status to Phase 2 complete; keep live-flash gate explicit.
- [ ] **Step 3:** Run full test suite (identifier scan included), verify `git status` has no gitignored artifacts, commit docs.
