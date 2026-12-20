# Custom B310s-22 firmware — build, signing, and provenance

All firmware binaries, keys, and tooling live under gitignored `firmware/`
and are never committed; this document records the pipeline, provenance, and
verification facts. Scripts: `scripts/phase2/build_firmware.py` (pipeline
driver) and `scripts/phase2/firmware_image.py` (image parser/serializer);
tests: `tests/test_phase2_*.py`.

## Output artifact (gitignored)

- Path: `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN`
- Size: 75,614,500 bytes
- SHA-256:
  `2281f0cc9ebb9a799ed46b8fee1e978fee7b680786163720b1e29c3817940773`
- Signed with WebUI sign version `WEBUI_17.100.09.00.03_CPE` (re-signed
  2026-12-20 after the first live attempt with a wrong `_MRE5` suffix was
  rejected by the device — see `docs/flash-and-rollback.md`).
- Manifest: `firmware/build/phase2/manifest.json`
- `balong_flash -m` log:
  `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.balongflash.txt`
- Built cpio images alongside: `system.cpio` (30,809,600 bytes),
  `app.cpio` (10,921,472 bytes), `webui.cpio` (12,844,032 bytes).

## Base image and version spoofing

No exact installed `21.333.01.00.264` image was ever found in any source. Per
the project decision, the generic EU B310s-22 `21.333.01.00.00` stock BIN
(SHA-256
`e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299`)
is the base; only the partition-header version strings are spoofed to
`21.333.01.00.264` so the WebUI local-update path does not treat it as a
downgrade. All partition payloads come from that stock image except the
three rebuilt below.

## Kitchen overlay (tracked)

`scripts/phase2/overlay/b310s-22_21.333.01.00.00/`:

- `after_copy.sh` restores the stock B310 `led` binary from `led.orig` and
  removes the E-series-oriented `led_hijack` directory (the kitchen's V7R11
  base is E5372/E5573-shaped; kitchen issue #21 reports a B310s-22 build
  with an empty overlay fail-boots).
- `root/system/etc/sysctl.conf` keeps the `v7r11` defaults with
  `kernel.hostname=huawei-b310`.
- `root/system/etc/patchblocked_device.sh` is an executable intentional
  no-op; overlay scripts contain no IMEI/NVRAM-write actions.
- `README.md` documents the overlay.

Build-time verification confirms the built APP tree and APP cpio contain
the stock B310 `led` (SHA-256
`78761d6ce1b2234b7afa600aff66740342525317b966cdd0b0ff16316f30e376`) and no
`led_hijack` or `led.orig`.

## Signing tooling provenance

- Signing kit: `make_pkg_secure_v1_3` from the 4pda community post linked
  in the pinned `Huawei-LTE-routers-mods/README` guide; local archive
  `firmware/acquire/make_pkg_secure_v1_3.rar` (SHA-256
  `3168b704812f0a8eccc06b316c79eb165fcca22725adafafc549052656ca3c6f`).
- `sign` is a static i386 ELF reporting v1.3.
- Public key SHA-256 matches
  `778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697`
  (the leaked key id; also the key hash embedded in the stock image's
  signature). The private key exists only at a gitignored local path;
  contents never printed or committed.
- Kitchen pinned at `65635281685a80d65f2f3b951a87d0b1a98bc8e4`
  (`./build.sh v7r11 b310s-22_21.333.01.00.00 firmware/unpacked` after
  copying the tracked overlay into `device_overlay/`).
- `balongflash` pinned at `bf43faa4b5f60205a7950b8ecee5fe81a3226239`
  (built with `make`; used as the offline image parser of record).

## Pipeline (one command)

`.venv/bin/python scripts/phase2/build_firmware.py`

1. Install the tracked B310s-22 overlay into the kitchen's `v7r11` base.
2. Build `System`/`APP`/`WEBUI` cpios with the kitchen.
3. `sign -r` on the signed stock `.00` BIN to strip the 3222-byte signature.
4. Replace only the `System` (`0x590000`), `APP` (`0x5a0000`), and `WEBUI`
   (`0x5b0000`) partitions in the stock image.
5. Set every partition header version string to `:BV7R11C:21.333.01.00.264`
   and recompute header/block CRCs (`scripts/phase2/firmware_image.py` —
   reproducible, no dependency on the `qhuaweiflash` GUI).
6. Re-sign the whole image: `sign -s ... -sv 1.3 -i
   WEBUI:WEBUI_17.100.09.00.03_CPE`.
7. Validate offline (below), run `balong_flash -m`, and write the
   manifest/log next to the image.

## Offline validation facts

- `balong_flash -m` reports file code `d (FW_WEBUI)`, signature 3222 bytes,
  key hash `778A8D175E602B7B779D9E05C330B5279B0661BF2EED99A20445B366D63DD697`,
  firmware version `21.333.01.00.264`, platform `BV7R11C`, build date
  `2018.08.21 04:04:45`, header version 1, compatibility `HWEW11.1`.
- Partition set: exactly the 11 expected codes in stock order — `Fastboot`,
  `M3Boot_R11`, `M3Boot-ptable`, `Kernel_R11`, `VxWorks_R11`, `M3Image_R11`,
  `DSP_R11`, `Nvdload_R11`, `System`, `APP`, `WEBUI`.
- Validation checks: signature key hash; all 11 codes present; all header and
  block CRCs; target sizes (System 30,809,600 <= 100 MiB; APP 10,921,472 <=
  25 MiB; WEBUI 12,844,032 <= 48 MiB); all header version strings; and
  **byte-identical non-target partition payloads after stripping signatures**
  (including `Nvdload_R11` and all boot/modem partitions — nothing
  NVRAM-like is modified). The three built cpios are confirmed present as
  bytes in the final image.

The built APP cpio contains the restored stock B310 `led` and no
`led_hijack`.
