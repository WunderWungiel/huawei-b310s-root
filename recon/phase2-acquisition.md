# Phase 2 acquisition and signing-tooling provenance (sanitized)

All archives, keys, binaries, and images live under gitignored `firmware/`; this
note records only provenance, hashes, and sanitized status. No key material or
firmware bytes are committed.

## Signing kit (`make_pkg_secure_v1_3`)

- Community source: 4pda forum post
  <https://4pda.ru/forum/index.php?s=&showtopic=744265&view=findpost&p=62139559>
  (linked from the pinned `Huawei-LTE-routers-mods/README` community guide).
- Local archive: `firmware/acquire/make_pkg_secure_v1_3.rar`
  - SHA-256: `3168b704812f0a8eccc06b316c79eb165fcca22725adafafc549052656ca3c6f`
  - Extracted under gitignored `firmware/tooling/make_pkg_secure_v1_3/`.
- Public key: `firmware/tooling/make_pkg_secure_v1_3/public.key`
  - SHA-256: `778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697`
  - Matches the leaked key id required by the Phase 2 plan and the stock
    `.00` image's embedded signature key hash.
- Private key: present only at a gitignored local path under
  `firmware/tooling/make_pkg_secure_v1_3/` (path/filename redacted; contents
  never printed or committed).
- Signing binary: `firmware/tooling/make_pkg_secure_v1_3/sign`
  - Static 32-bit i386 ELF (`ELF 32-bit LSB executable, Intel i386, statically
    linked`), reports `sign version is: v1.3`; SHA-256
    `7cb184b4d50efb8cc376d36e6d75c71d09e47e470d0839ca49f93392546bc465`.
  - Offline behaviour exercised with stdin redirected from `/dev/null`:
    - `sign -r <stock signed BIN> <unsigned BIN>` removed the 3222-byte
      signature and produced a valid unsigned image (70,727,092 bytes).
    - `sign -s <unsigned BIN> <signed BIN> <redacted private key> public.key
      -sv 1.3 -i WEBUI:WEBUI_17.100.09.00.03_CPE` succeeded offline and
      produced a signed image (70,731,220 bytes) whose signature key hash is
      `778A8D17…D63DD697` and whose `balong_flash -m` header reports
      `FW_WEBUI`. (The earlier `_MRE5` suffix test was corrected after live
      attempt 1; the stock B310s-22 wrapper uses `_CPE`.)
- Second acquisition archive `firmware/acquire/_D1_E1_EE_F0_EA_E0__EF_F0_EE_F8_E8_E2_EA_E8.zip`
  (shell build helper bundle) SHA-256:
  `6129cac54c8cf4edd7f6f8e0499a2278b9341d1c0dd964c7f57bbda45133af44`.

## Stock base image (fallback `.00`)

- Generic EU B310s-22 `21.333.01.00.00` image acquired from androiddatahost
  (`Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA.zip`), source
  and extraction details in `recon/phase0-firmware-notes.md`.
- Stock ZIP SHA-256:
  `a6d8e6f30b2358955f25d43b13071cf8628c5d0236065222fa71b16ff63169f2`
- Stock BIN SHA-256:
  `e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299`
- Exact installed `21.333.01.00.264` image was not found in the available
  sources; per the design spec and owner decision, generic EU `.00` is the
  accepted fallback base. Its WebUI version config reports
  `17.100.09.00.03`, and its embedded signature key hash matches the leaked
  key id above.

## qhuaweiflash build status

- Source: <https://github.com/forth32/qhuaweiflash> pinned at
  `54ec963fd3f4b101feb625df3634cf81c6e07ca7` under gitignored
  `firmware/tooling/qhuaweiflash/`.
- Built locally with Qt5/qmake; `firmware/tooling/qhuaweiflash/qhuaweiflash` is
  an x86-64 ELF binary. Phase 2 does not depend on its GUI: header
  version-spoofing and rewrite are done reproducibly by
  `scripts/phase2/firmware_image.py`.
