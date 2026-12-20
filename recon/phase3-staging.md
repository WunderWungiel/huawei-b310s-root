# Phase 3 staging summary — gated live flash prep (offline)

Date: 2026-12-20. The original Phase 3 offline staging work was **offline
only**; no live device requests, uploads, reboots, flashes, restores, or NVRAM
writes were performed during staging. Later owner-approved live WebUI attempts
followed: attempt 1 failed cleanly with the wrong `_MRE5` sign suffix, and
attempt 2 succeeded with the corrected `_CPE` image (see
`recon/phase3-live-attempt-2.md`). No NVRAM, IMEI, or RF calibration data was
touched. Any further live upload/flash/rollback still requires fresh explicit
owner approval.

## Staged artifacts (gitignored)

All binaries, manifests, and logs remain under gitignored `firmware/`
(`git check-ignore -v firmware/rollback/phase3/manifest.json` matches
`.gitignore`'s `firmware/` rule); tracked notes record only paths, sizes, and
hashes.

- Custom flash image:
  `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN`
  — 75,614,500 bytes, SHA-256
  `2281f0cc9ebb9a799ed46b8fee1e978fee7b680786163720b1e29c3817940773`,
  version `21.333.01.00.264` (`:BV7R11C:21.333.01.00.264`); signed with
  corrected WebUI sign version `WEBUI_17.100.09.00.03_CPE`.
- Phase 2 manifest: `firmware/build/phase2/manifest.json`.
- Preserved stock `.00` copy:
  `firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.00.BIN`
  — 70,731,220 bytes, SHA-256
  `e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299`,
  version `21.333.01.00.00` (`:BV7R11C:21.333.01.00.00`).
- Preferred `.264`-versioned stock rollback:
  `firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN`
  — 70,731,220 bytes, SHA-256
  `90e9053022e186d6d26396de9087e8e5aac54ae7f3c0380544ac73ad603e949a`,
  version `21.333.01.00.264` (`:BV7R11C:21.333.01.00.264`).
- Phase 3 manifest: `firmware/rollback/phase3/manifest.json` (schema 1,
  date `2026-12-20`, key hash
  `778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697`).
- `balong_flash -m` logs:
  `firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.00.balongflash.txt`
  and
  `firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.balongflash.txt`.

Artifacts were produced with
`.venv/bin/python scripts/phase3/stage_rollback.py` and re-validated with
`.venv/bin/python scripts/phase3/stage_rollback.py --verify` -> `verify: PASS`.
The staging module (`scripts/phase3/stage_rollback.py`) is offline-only and
contains no network clients; no auto-uploading script was created.

## Rollback derivation and validation facts

1. Validated the Phase 2 custom manifest with
   `build_firmware.validate_manifest`, checked the custom BIN SHA-256/size
   against both the manifest and the expected
   `132d7768…` hash, and validated the custom image with the Phase 2 parser
   (`validate_image` at `:BV7R11C:21.333.01.00.264`, key hash `778a8d17…`,
   signed).
2. Validated the stock `.00` BIN SHA-256 `e4a2b471…` and parsed/validated it
   at `:BV7R11C:21.333.01.00.00` with the Phase 2 parser (signed). Copied it
   byte-for-byte to the staged `.00` copy.
3. Derived the rollback image entirely offline: `sign -r` stripped the stock
   signature to a temporary file inside the stage dir; the unsigned stock was
   parsed/validated; `set_firmware_version` set all 11 partition header
   version fields to `:BV7R11C:21.333.01.00.264`; the modified unsigned image
   was validated, serialized, and signed with `make_pkg_secure_v1_3`
   (`-sv 1.3 -i WEBUI:WEBUI_17.100.09.00.03_CPE`). Temporary unsigned
   intermediates were removed.
4. Parsed and validated the signed rollback image with the Phase 2 parser at
   `:BV7R11C:21.333.01.00.264`, key hash `778a8d17…`, signed. Verified all 11
   rollback partition payloads are byte-identical to stock after
   `strip_signature_pimage` (only header version/signature changed).
5. `verify_stage`/`--verify` re-checks the manifest, custom/stock/rollback
   hashes and sizes, all parsed images, payload equivalence, manifest/log
   partition metadata against the parsed images, and both logs without
   regenerating files. Staging builds in a temporary sibling directory and
   publishes only after every check succeeds, preserving the previous
   verified stage on failure.

## `balong_flash -m` facts

- Both logs report file code `d (FW_WEBUI)`, signature 3222 bytes, key hash
  `778A8D175E602B7B779D9E05C330B5279B0661BF2EED99A20445B366D63DD697`, platform
  `BV7R11C`, build date `2018.08.21 04:04:45`, header version 1,
  compatibility code `HWEW11.1`.
- Stock log version: `21.333.01.00.00`; rollback log version:
  `21.333.01.00.264`.
- Both logs list exactly the 11 expected partitions in stock order:
  `Fastboot`, `M3Boot_R11`, `M3Boot-ptable`, `Kernel_R11`, `VxWorks_R11`,
  `M3Image_R11`, `DSP_R11`, `Nvdload_R11`, `System`, `APP`, `WEBUI`.
  Rollback/stock `System` size is 25,928,704 bytes; `APP` 10,921,472 bytes;
  `WEBUI` 12,844,032 bytes.

## Runbook and tests

- Sanitized tracked runbook: `recon/phase3-runbook.md` (exact WebUI upload
  fields `POST /api/filemanager/upload`, `csrf_token=csrf:<token>`,
  `cur_path=OU:<filename>`, `uploadfile`; `check-notifications`
  `OnlineUpdateStatus` status table; Ethernet multicast `WPS`/`192.168.8.100`
  fallback; post-flash checks; stop conditions; explicit approval gate).
- New tests: `tests/test_phase3_stage_rollback.py` (16 tests) and
  `tests/test_phase3_runbook.py` (10 tests).
- Full suite: `.venv/bin/python -m unittest discover -s tests -v` -> **121
  tests pass**, including the tracked-file identifier scan.

## Live result and remaining gate

Offline staging is complete. A later owner-approved live WebUI local-update
attempt 1 (2026-12-20) used the wrong `_MRE5` sign suffix and failed cleanly
(`OnlineUpdateStatus=70`, device still stock `.264`). Attempt 2 with the
corrected `_CPE` image succeeded (`OnlineUpdateStatus=90`): the device booted
the custom image, TCP 23 telnet root works with hostname `huawei-b310`,
kitchen tools are present, and identity/config baseline matches except the
recorded `WifiCountry` `PL` -> `ALL` change. See
`recon/phase3-live-attempt-2.md`; raw data stays gitignored under
`recon/private/phase3/`.

No further flash, rollback, restore, or NVRAM write is authorized or pending.
Any chosen next live flash/rollback step requires fresh explicit owner
approval, presenting the exact request, artifact hash, rollback path,
post-flash checks, and stop conditions from `recon/phase3-runbook.md`
(approval request template). Never restore `nvram.bak`, never call
`api/nvramul.cgi`, and never use `diagd` type `0x47`.
