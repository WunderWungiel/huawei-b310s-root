# Phase 2 summary — custom B310s-22 firmware build (offline)

Date: 2026-12-20. Phase 2 is complete **offline only**: no live device
requests, uploads, reboots, or flashes were performed. No NVRAM, IMEI, or RF
calibration data was touched.

## Output artifact (gitignored)

- Path: `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN`
- Size: 75,614,500 bytes
- SHA-256:
  `2281f0cc9ebb9a799ed46b8fee1e978fee7b680786163720b1e29c3817940773`
- Re-signed 2026-12-20 with corrected WebUI sign version
  `WEBUI_17.100.09.00.03_CPE` after live attempt 1 with `_MRE5` was rejected
  by the device (`OnlineUpdateStatus=70`).
- Manifest: `firmware/build/phase2/manifest.json`
- `balong_flash -m` log:
  `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.balongflash.txt`
- Built cpio images under `firmware/build/phase2/`: `system.cpio`
  (30,809,600 bytes), `app.cpio` (10,921,472 bytes), `webui.cpio`
  (12,844,032 bytes).

## Overlay contents

Tracked overlay at `scripts/phase2/overlay/b310s-22_21.333.01.00.00/`:

- `after_copy.sh` restores the stock B310 `led` binary from `led.orig` and
  removes the E-series-oriented `led_hijack` directory.
- `root/system/etc/sysctl.conf` keeps the `v7r11` defaults with
  `kernel.hostname=huawei-b310`.
- `root/system/etc/patchblocked_device.sh` is an executable intentional no-op;
  overlay scripts contain no IMEI/NVRAM-write actions.
- `README.md` documents the overlay.

Build-time verification confirms the built APP tree and APP cpio contain the
stock B310 `led` (SHA-256
`78761d6ce1b2234b7afa600aff66740342525317b966cdd0b0ff16316f30e376`) and no
`led_hijack` or `led.orig`.

## Build command and tooling provenance

- Command: `.venv/bin/python scripts/phase2/build_firmware.py`
- Kitchen: `firmware/tooling/huawei_balong_modfw_kitchen` pinned at
  `65635281685a80d65f2f3b951a87d0b1a98bc8e4`, invoked as
  `./build.sh v7r11 b310s-22_21.333.01.00.00 firmware/unpacked` after copying
  the tracked overlay into `device_overlay/`.
- Signing kit: `make_pkg_secure_v1_3` archive
  `firmware/acquire/make_pkg_secure_v1_3.rar` SHA-256
  `3168b704812f0a8eccc06b316c79eb165fcca22725adafafc549052656ca3c6f`;
  `sign` is a static i386 ELF reporting v1.3; private key path is gitignored
  and redacted. Public-key SHA-256 matches
  `778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697`.
- Pipeline: install overlay into kitchen; build `System`/`APP`/`WEBUI` cpios;
  `sign -r` on the signed stock BIN (stdin `/dev/null`); replace only
  `System` (`0x590000`), `APP` (`0x5a0000`), and `WEBUI` (`0x5b0000`); set
  every partition header version to `:BV7R11C:21.333.01.00.264` and recompute
  header/block CRCs; re-sign with `sign -s ... -sv 1.3 -i
  WEBUI:WEBUI_17.100.09.00.03_CPE`; validate offline; run `balong_flash -m`
  and write the log/manifest.
- Build/test coverage: 89 unit tests pass, including overlay, firmware image
  CRC/parse/serialize/rewrite/validation, build helper/signing/manifest, APP
  cpio `led` verification, and tracked-file identifier scan.

## `balong_flash -m` facts

- File code: `d (FW_WEBUI)`
- Signature: 3222 bytes; key hash
  `778A8D175E602B7B779D9E05C330B5279B0661BF2EED99A20445B366D63DD697`
- Firmware version: `21.333.01.00.264`
- Platform: `BV7R11C`; build date `2018.08.21 04:04:45`; header version 1,
  compatibility code `HWEW11.1`
- Partition set: exactly the 11 expected codes in stock order — `Fastboot`,
  `M3Boot_R11`, `M3Boot-ptable`, `Kernel_R11`, `VxWorks_R11`,
  `M3Image_R11`, `DSP_R11`, `Nvdload_R11`, `System`, `APP`, `WEBUI`.
- Offline validation checks: signature key hash, all 11 expected codes, all
  header and block CRCs, target sizes (System 30,809,600 <= 100 MiB; APP
  10,921,472 <= 25 MiB; WEBUI 12,844,032 <= 48 MiB), all header version
  strings, and byte-identical non-target partition pimages after stripping
  signatures (including `Nvdload_R11` and all boot/modem partitions).
  `system.cpio`/`app.cpio`/`webui.cpio` bytes are confirmed present in the
  final image.

## Base-image fallback

No exact installed `21.333.01.00.264` image was found in available sources.
Per the design spec/owner decision, the generic EU B310s-22
`21.333.01.00.00` stock BIN (SHA-256
`e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299`) is the
base; only the header version string is spoofed to `.264` for downgrade/
datalock sanity-check bypass. That stock BIN remains the staged rollback
candidate for Phase 3.

## Phase 3 live status

- Live WebUI local-update attempt 1 (2026-12-20) used the wrong WebUI sign
  suffix `_MRE5` and failed cleanly with `OnlineUpdateStatus=70`; the device
  stayed on stock `.264`.
- Live attempt 2 with the corrected `_CPE` image succeeded (`OnlineUpdateStatus=90`),
  rebooting into the custom image with root telnet on TCP 23, hostname
  `huawei-b310`, kitchen tools present, and identity baseline unchanged. See
  `recon/phase3-live-attempt-2.md`.
- Phase 3 preserved NVRAM/IMEI/RF calibration (identity fields match baseline;
  no NVRAM writes) and verified boot, LAN/Wi-Fi, SIM/LTE, and root behavior
  after the flash.
