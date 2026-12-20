# Huawei B310s-22 Phase 3 (Gated Live Flash Prep) Implementation Plan

> **Historical note:** this plan covers the Phase 3 offline staging work.
> Live results and current artifact hashes/signing info are in
> `recon/phase3-live-attempt-2.md` and `recon/handoff.md` (attempt 1 used the
> wrong `_MRE5` sign suffix; attempt 2 succeeded with `_CPE`).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stage verified rollback firmware offline, write the WebUI-local-update / Ethernet-multicast runbook, and stop at a fresh explicit owner approval gate before any live upload, reboot, or flash.

**Architecture:** A pure-offline staging script copies the verified stock `.00` BIN into gitignored `firmware/rollback/phase3/` and derives a same-payload stock rollback image whose header version is spoofed to `21.333.01.00.264` and re-signed with the leaked keypair (the original `.00` image may be rejected as a downgrade by a `.264` device). The script validates the custom Phase 2 image against its manifest, validates both rollback images with the Phase 2 parser, verifies every rollback partition payload matches stock after signature stripping, runs `balong_flash -m`, and writes a verified manifest. A tracked sanitized runbook records exact WebUI upload fields, multicast fallback steps, post-flash verification, stop conditions, and the approval gate; no live request is sent in this plan.

**Tech Stack:** Python 3.14 stdlib (`hashlib`, `json`, `subprocess`, `unittest`), bash-invoked `sign` v1.3 and `balong_flash -m` from gitignored `firmware/`, existing `scripts/phase2/firmware_image.py` and `build_firmware.py`.

**Spec:** `docs/superpowers/specs/2026-12-17-huawei-b310s-custom-firmware-design.md`

## Global Constraints

- No live device requests, uploads, reboots, flashes, restores, or NVRAM writes in Phase 3 offline prep; live flash requires **fresh explicit owner approval in that session** after the exact request and rollback path are presented.
- Never commit secrets, private keys, firmware binaries, raw dumps, or device identifiers. Rollback outputs stay under gitignored `firmware/rollback/phase3/`; tracked notes are sanitized.
- Never modify NVRAM/IMEI/RF calibration; never run `scripts/phase1/probe_*.py` or `scripts/phase0/device_snapshot.py` as preflight; never use `diagd` type `0x47` byte 1 == 1; never restore `nvram.bak`/`api/nvramul.cgi`.
- Rollback artifacts derive only from the verified stock `.00` BIN SHA-256 `e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299` and the verified Phase 2 custom BIN SHA-256 `132d7768e1891499a5639d16c1c45e22a191f0e8fd58fa344f9baad731f358cb`.
- Rollback version header is exactly `:BV7R11C:21.333.01.00.264`; key hash is `778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697`; WebUI sign info remains `WEBUI:WEBUI_17.100.09.00.03_MRE5`.
- Never print or record private-key contents or device identifiers; the staged manifest and runbook record only artifact hashes/paths and sanitized endpoint/step facts.
- Run the full test suite (`.venv/bin/python -m unittest discover -s tests -v`, identifier scan included) after changes.

## Review Focus

- A rollback image could alter a partition payload instead of only header version/signature; verify all 11 rollback partition payloads are byte-identical to stock after `strip_signature_pimage`, and reject any mismatch.
- The staging script could consume the wrong base (custom BIN instead of stock) or wrong installed version; reject wrong stock SHA-256/version, validate the Phase 2 custom manifest/hash, and validate both rollback images with the Phase 2 parser.
- Offline staging could accidentally perform network I/O or auto-trigger a live upload; keep the module free of network clients and do not create any auto-uploading script in this plan.
- The runbook's preferred rollback could be a raw `.00` image that a `.264` device rejects as downgrade; prefer the `.264`-versioned stock rollback BIN and document the original `.00` only as the preserved verified source.
- Runbook upload fields/status codes could drift from the stock WebUI JS; pin `api/filemanager/upload`, `csrf_token=csrf:<token>`, `cur_path=OU:<filename>`, `uploadfile`, polling `api/monitoring/check-notifications` `OnlineUpdateStatus` values, static PC IP `192.168.8.100`, and the explicit approval stop.

---

### Task 1: Offline rollback staging module + unit tests

**Files:**
- Create: `scripts/phase3/stage_rollback.py`
- Test: `tests/test_phase3_stage_rollback.py`

**Interfaces:**
- Consumes: `scripts/phase2/firmware_image.py` (`parse_firmware`, `serialize_firmware`, `set_firmware_version`, `validate_image`, `strip_signature_pimage`, `EXPECTED_KEY_HASH`, `ALLOWED_CODES`, `PART_NAMES`) and `scripts/phase2/build_firmware.py` (`parse_webui_version`, `webui_sign_version`, `validate_manifest`, `signing_args`, paths/constants as needed).
- Produces:
  - Constants `ROOT`, `STAGE_DIR = ROOT / "firmware" / "rollback" / "phase3"`, `STOCK_BIN`, `CUSTOM_BIN`, `CUSTOM_MANIFEST`, `SIGN_BIN`, `PRIVATE_KEY`, `PUBLIC_KEY`, `BALONG_FLASH`, `EXPECTED_STOCK_SHA256`, `STOCK_VERSION_SHORT = "21.333.01.00.00"`, `STOCK_VERSION_HEADER = ":BV7R11C:21.333.01.00.00"`, `ROLLBACK_VERSION_SHORT = "21.333.01.00.264"`, `ROLLBACK_VERSION_HEADER = ":BV7R11C:21.333.01.00.264"`, `STOCK_COPY_FILENAME = "B310s-22_UPDATE_21.333.01.00.00.BIN"`, `ROLLBACK_FILENAME = "B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN"`, `MANIFEST_FILENAME = "manifest.json"`.
  - `verify_rollback_payloads(stock: fi.FirmwareImage, rollback: fi.FirmwareImage) -> None` — raises `ValueError` if partition code sets differ or any partition's `strip_signature_pimage` payload differs.
  - `validate_stage_manifest(manifest: dict) -> None` — schema 1; requires custom_flash (repo-relative path under `firmware/`), stock_original and rollback_264 entries (plain filenames within the stage dir, no `/` or `..`) with 64-hex sha256, positive size, expected versions/headers, key hash, log filenames, and 11 partition entries.
  - `run_balong_map(bin_path: Path, expected_version: str) -> bytes` — runs `BALONG_FLASH -m`, requires exit 0, `FW_WEBUI`, expected version, expected key hash, and 11 partition lines.
  - `stage_rollback(stage_dir: Path = STAGE_DIR) -> dict`, `verify_stage(stage_dir: Path = STAGE_DIR) -> None`, and CLI `main()` supporting `--verify` (re-validate staged manifest/files/payloads/logs without regenerating) and default stage mode.

- [ ] **Step 1: Write failing tests**

Create `tests/test_phase3_stage_rollback.py` using synthetic 11-partition images built via `fi` helpers like `tests/test_phase2_firmware_image.py`; cover:
1. `verify_rollback_payloads` accepts same payloads with different version/signature and rejects a changed partition payload or missing partition.
2. `validate_stage_manifest` accepts a valid manifest and rejects wrong schema, wrong stock/rollback/custom hashes, wrong versions, missing custom entry, custom path escaping `firmware/`, staged filename containing `/` or `..`, and wrong key hash.
3. `stage_rollback` source-safety static check: source text contains no `requests`, `socket`, `huawei_lte_api`, `urllib.request`, or `http.client` network imports.
4. `@unittest.skipUnless` real inputs exist: `stage_rollback(Path(tempdir))` produces stock copy with SHA `e4a2…`, signed `.264` rollback validated by `fi.validate_image`, payloads equal stock after signature strip, manifest validates, and `verify_stage(Path(tempdir))` / `--verify` logic passes; also assert manifest lists custom BIN hash `132d…`.

Run `.venv/bin/python -m unittest tests.test_phase3_stage_rollback -v`; expect failure (module missing).

- [ ] **Step 2: Implement `scripts/phase3/stage_rollback.py`**

Validate custom Phase 2 manifest with `build_firmware.validate_manifest`, verify custom BIN SHA-256/size match it and `fi.validate_image(custom, ":BV7R11C:21.333.01.00.264", key_hash, signed=True)`. Validate stock BIN SHA-256 equals `EXPECTED_STOCK_SHA256`, parse it, and `fi.validate_image(stock, STOCK_VERSION_HEADER, key_hash, signed=True)`. Copy stock to `stage_dir / STOCK_COPY_FILENAME`. Derive rollback: `sign -r` stock → unsigned (temp inside `stage_dir`); parse/validate unsigned stock; `set_firmware_version` to `ROLLBACK_VERSION_HEADER`; validate unsigned; serialize; sign with `sign -s <unsigned> <rollback> <private> <public> -sv 1.3 -i WEBUI:<webui_sign_version>` using WebUI version parsed from `firmware/unpacked/webui/WebApp/common/config/version.xml`; parse/validate signed rollback; `verify_rollback_payloads(stock, rollback)`; `run_balong_map` both stock copy and rollback; write logs and `manifest.json` with schema 1 entries (`custom_flash`, `stock_original`, `rollback_264`, `key_hash`, `partitions`, `date`). Remove temporary unsigned intermediates. Use `_run` with `stdin=DEVNULL` like Phase 2; never print private-key contents. Implement `verify_stage`/`--verify` to validate manifest, file hashes/sizes, each parsed image, payload equivalence, and logs. Fail loudly on any check.

- [ ] **Step 3: Run tests and commit**

Run `.venv/bin/python -m unittest tests.test_phase3_stage_rollback -v`; expect PASS. Run full suite; then:
```bash
git add scripts/phase3/stage_rollback.py tests/test_phase3_stage_rollback.py
git commit -m "feat: add offline Phase 3 rollback staging"
```

### Task 2: Stage and verify offline rollback artifacts

**Files:**
- Create (gitignored): `firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.00.BIN`, `B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN`, `manifest.json`, and `balong_flash -m` logs.
- No tracked source changes.

**Interfaces:**
- Consumes: `scripts/phase3/stage_rollback.py` from Task 1; existing gitignored Phase 2 artifact/manifest and stock BIN.

- [ ] **Step 1:** Run `.venv/bin/python scripts/phase3/stage_rollback.py`; expect stock copy SHA `e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299`, rollback signed with key hash `778a8d17…`, `balong_flash -m` logs showing `FW_WEBUI`, `.00`/`.264` versions, 11 partitions.
- [ ] **Step 2:** Run `.venv/bin/python scripts/phase3/stage_rollback.py --verify`; expect PASS.
- [ ] **Step 3:** Verify `git check-ignore -v firmware/rollback/phase3/manifest.json` and `git status --short` show no firmware artifacts staged; record exact hashes/sizes for Task 3 notes.

### Task 3: Write Phase 3 flash/rollback runbook + docs tests

**Files:**
- Create: `recon/phase3-runbook.md`
- Test: `tests/test_phase3_runbook.py`

**Interfaces:**
- Consumes: staged artifact paths/hashes from Task 2; Phase 0 WebUI upload facts and community multicast facts; existing Phase 2 output paths.

- [ ] **Step 1: Write failing runbook tests**

Create `tests/test_phase3_runbook.py` asserting `recon/phase3-runbook.md` exists and contains: explicit owner approval gate wording; custom and rollback paths/versions; `api/filemanager/upload`; `csrf_token`/`csrf:`; `cur_path`/`OU:`; `uploadfile`; `api/monitoring/check-notifications` and `OnlineUpdateStatus`; `192.168.8.100`; `WPS`; `FW_WEBUI`; post-flash checks for boot/LAN/Wi-Fi/SIM-LTE/root login and NVRAM/IMEI/serial/MAC preservation; stop-and-ask-owner condition if both soft routes fail; and prohibitions on `nvram.bak` restore, `api/nvramul.cgi`, `diagd` `0x47`, and any auto-upload without approval. Also assert no secret-looking private-key text is present. Run the test; expect failure.

- [ ] **Step 2: Write `recon/phase3-runbook.md` (sanitized, tracked)**

Include:
1. **Status/gate:** Phase 3 offline prep only; no live upload/reboot/flash authorized by the document; fresh explicit owner approval required per attempt/session.
2. **Artifacts:** custom BIN path/SHA/size/version; preserved stock `.00` BIN path/SHA; preferred rollback `.264`-versioned stock BIN path/SHA/version and why preferred (downgrade check risk for raw `.00`); Phase 2 manifest; verification command `stage_rollback.py --verify`; no private key path/content.
3. **Preflight (read-only only):** confirm device reachable and record read-only baseline values (firmware/WebUI version, boot_time, LAN/Wi-Fi/LTE status, serial/IMEI/MAC saved only to gitignored local file) without running `device_snapshot.py`/state-changing Control=3 or probe scripts; describe rollback decision tree.
4. **WebUI local-update procedure:** `/html/update_local.html` upload of custom BIN; exact API fields `POST /api/filemanager/upload` multipart `csrf_token=csrf:<token>`, `cur_path=OU:<filename>`, `uploadfile=<BIN>` with authenticated session; poll `GET /api/monitoring/check-notifications` `OnlineUpdateStatus` (~3 s) and interpret 10/20/30/51/60/70/80/90/100; expect reboot; do not close/retry repeatedly; failure handling = verify unchanged and stop/ask.
5. **Ethernet multicast fallback:** PC Ethernet static IPv4 `192.168.8.100/24`; power off, hold WPS while powering on (fallback WPS+Wi-Fi if model-specific variant needed), run Multicast Upgrade Tool (exe via WINE or equivalent; tool acquisition/provenance still must be verified before live use) selecting wired NIC and BIN; verify device discovery before sending, wait for reboot; note unverified on this unit and no retry loops; stop/ask if both soft routes fail (no hardware route without fresh approval).
6. **Rollback procedure:** preferred `.264` rollback BIN via same WebUI upload flow (or multicast if WebUI unreachable); original `.00` retained only as source/equivalent if accepted; explicit rule never restore `nvram.bak`/`api/nvramul.cgi`/NVRAM commands.
7. **Post-flash verification:** HTTP reachability/boot_time change, LAN, Wi-Fi, SIM/LTE status (pre-existing `NO SERVICE` expected unchanged), root access on custom image (TCP 23/login prompt/root shell + hostname `huawei-b310` and kitchen tools), NVRAM/identity baseline equality, and rollback triggers.
8. **Approval request template:** exact upload request summary + artifact hash + rollback path, for owner sign-off before live action.

- [ ] **Step 3: Run tests and commit**

Run `.venv/bin/python -m unittest tests.test_phase3_runbook -v`; expect PASS. Commit:
```bash
git add recon/phase3-runbook.md tests/test_phase3_runbook.py
git commit -m "docs: add Phase 3 flash and rollback runbook"
```

### Task 4: Phase 3 staging summary + handoff/spec status update

**Files:**
- Create: `recon/phase3-staging.md`
- Modify: `recon/handoff.md`
- Modify: `docs/superpowers/specs/2026-12-17-huawei-b310s-custom-firmware-design.md` (status only)

- [ ] **Step 1:** Write sanitized `recon/phase3-staging.md` with date, offline-only statement, staged artifact paths/sizes/SHA-256s, rollback derivation/validation facts, `balong_flash -m` facts, test count/command, and explicit open live-flash gate.
- [ ] **Step 2:** Update `recon/handoff.md` Phase 3 next steps/current state (offline prep complete, runbook path, live gate still closed, exact next action = ask owner), and update spec status line with Phase 3 offline staging complete but no live flash.
- [ ] **Step 3:** Run full test suite `.venv/bin/python -m unittest discover -s tests -v`; confirm all tests pass incl. identifier scan; run `git status --short` and `git check-ignore` checks; commit:
```bash
git add recon/phase3-staging.md recon/handoff.md docs/superpowers/specs/2026-12-17-huawei-b310s-custom-firmware-design.md
git commit -m "docs: record Phase 3 offline staging and keep live gate closed"
```

### Task 5: Fresh owner approval gate (blocking, no live action)

**Files:** none.

- [ ] **Step 1:** Present the owner with the exact live request (`POST /api/filemanager/upload` of the custom BIN, its SHA-256, WebUI local-update flow) and exact rollback (`B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN` via WebUI local update or Ethernet multicast) plus post-flash checks/stop conditions.
- [ ] **Step 2:** **STOP.** Do not upload, reboot, flash, restore, or send any state-changing request unless the owner gives fresh explicit approval in that session. If approved, log the approval and execute only the approved step(s), then record results and update notes.
