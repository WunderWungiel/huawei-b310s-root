# Phase 3 runbook — gated live flash and rollback (B310s-22)

## 1. Status and approval gate

Phase 3 **offline prep only** for the original staging work. A later
owner-approved live WebUI local-update attempt 1 (2026-12-20) failed cleanly
(`OnlineUpdateStatus=70`, wrong `_MRE5` sign suffix; device stayed stock
`.264`), and attempt 2 with the corrected `_CPE` image succeeded
(`OnlineUpdateStatus=90`; root/TCP 23 active). See
`recon/phase3-live-attempt-1.md` and `recon/phase3-live-attempt-2.md`. This
document authorizes no live upload, reboot, or flash. Every live attempt
requires **fresh explicit owner approval** per attempt/session after the exact
request, artifact hash, rollback path, post-flash checks, and stop conditions
are presented.

**STOP and ask the owner** if any condition is not satisfied, if a response is
unexpected, or before any retry. Do not infer approval from an earlier phase
or an earlier attempt. If both soft routes fail, stop and ask the owner; no
hardware route without fresh approval.

## 2. Staged artifacts (gitignored)

All firmware binaries, manifests, and logs live under gitignored `firmware/`;
tracked notes record only paths, sizes, and SHA-256 values.

| Role | Path | Version | Size | SHA-256 |
| --- | --- | --- | --- | --- |
| Custom flash image | `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN` | `21.333.01.00.264` (`:BV7R11C:21.333.01.00.264`) | 75,614,500 bytes | `2281f0cc9ebb9a799ed46b8fee1e978fee7b680786163720b1e29c3817940773` |
| Phase 2 manifest | `firmware/build/phase2/manifest.json` | `21.333.01.00.264` | — | (references custom image) |
| Preserved stock source (`.00`) | `firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.00.BIN` | `21.333.01.00.00` (`:BV7R11C:21.333.01.00.00`) | 70,731,220 bytes | `e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299` |
| **Preferred rollback** (`.264`-versioned stock) | `firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN` | `21.333.01.00.264` (`:BV7R11C:21.333.01.00.264`) | 70,731,220 bytes | `90e9053022e186d6d26396de9087e8e5aac54ae7f3c0380544ac73ad603e949a` |
| Phase 3 manifest | `firmware/rollback/phase3/manifest.json` | — | — | records both rollback files and logs |

- Key hash: `778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697`
  (matches `balong_flash -m` key hash `778A8D17…`).
- Dload/file code: `FW_WEBUI`; WebUI sign info remains
  `WEBUI_17.100.09.00.03_CPE`.
- Rollback manifests/logs: `firmware/rollback/phase3/manifest.json` and the
  `balong_flash -m` logs `B310s-22_UPDATE_21.333.01.00.00.balongflash.txt`
  and `B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.balongflash.txt` (same
  directory).
- **Why `.264` rollback is preferred:** the device runs `21.333.01.00.264`;
  the raw `.00` image may be rejected as a downgrade. The preferred rollback
  is the same stock payload with all header versions spoofed to
  `:BV7R11C:21.333.01.00.264` and re-signed with the same leaked keypair, so
  every partition payload matches stock after stripping signatures. Keep the
  preserved `.00` BIN only as the verified source/equivalent if a route
  accepts it.
- Verify offline before any live action:
  `.venv/bin/python scripts/phase3/stage_rollback.py --verify`
  (re-validates manifest, hashes/sizes, both images, payload equivalence, and
  logs without regenerating anything).
- No private key path or private-key contents are recorded in this runbook.

## 3. Preflight (read-only only)

Do not run `scripts/phase0/device_snapshot.py`, state-changing
`api/device/control` `Control=3`, or any `scripts/phase1/probe_*.py` script as
preflight. Only GET/read-only checks are allowed before approval:

1. Confirm device HTTP reachability at `http://192.168.8.1/`.
2. Record a local read-only baseline (saved only in gitignored `secrets/` or
   `recon/private/`, never in tracked files): firmware version
   `21.333.01.00.264`, WebUI version `17.100.09.00.03`, `boot_time`, LAN
   status, Wi-Fi status, SIM/LTE status (pre-existing `NO SERVICE` expected),
   and serial/IMEI/MAC values (baseline only; never modify them).
3. Confirm the staged artifacts with the offline verification command above
   and check `firmware/rollback/phase3/manifest.json`.
4. Establish the rollback decision tree:
   - Prefer WebUI local update of the custom BIN.
   - If WebUI upload is unavailable or fails cleanly with the device unchanged,
     stop and ask the owner before trying the Ethernet multicast fallback.
   - If the flashed custom image boots but fails post-flash checks, roll back
     with the preferred `.264` rollback BIN via the same WebUI local-update
     flow (or multicast if WebUI is unreachable).
   - If both soft routes fail, stop and ask the owner; do not attempt a
     hardware route without fresh approval.

## 4. WebUI local-update procedure (preferred soft route)

Only after fresh explicit owner approval:

1. Open `/html/update_local.html` in an authenticated WebUI session.
2. Choose `B310s-22_UPDATE_21.333.01.00.264_MOD.BIN` (custom BIN); the page
   sets `cur_path=OU:<filename>` and enables upload for `.bin`/`.zip`.
3. The page submits the multipart form via `POST /api/filemanager/upload`
   with:
   - `csrf_token=csrf:<token>` (from the page CSRF token; authenticated
     session cookie required)
   - `cur_path=OU:<filename>`
   - `uploadfile=<BIN>` (the file field carrying the selected BIN)
4. A successful upload response contains `ok` (case-insensitive check in
   `update_local.js`). After upload, poll
   `GET /api/monitoring/check-notifications` every ~3 s (3000 ms) and read
   `OnlineUpdateStatus` (the first UI poll is after ~6 s):
   - `10` — download idle (initial state; if it persists after upload, treat
     as failure)
   - `20` — download failed
   - `30` — download progressing
   - `51` — battery low warning
   - `60` — update progressing
   - `70` — failed (have data)
   - `80` — failed (no data)
   - `90` — successful (have data)
   - `100` — successful (no data)
5. expect reboot after a successful status; the device goes offline and
   returns on the new firmware. Wait for it; do not close the browser or
   interrupt power during upload/update.
6. **Rule:** do not retry repeatedly. If the upload/status fails, first verify the
   device is unchanged (HTTP reachable, same version, same `boot_time`) and
   stop and ask the owner before any retry or alternate route.
7. Before the live attempt, the owner approval must cover the exact upload
   request summary, custom artifact SHA-256, rollback path, post-flash checks,
   and stop conditions (see section 8).

## 5. Ethernet multicast fallback (if WebUI local update is unavailable)

This route is community-documented but **unverified on this unit** on the
current Play firmware. Only use it after the owner approves the fallback:

1. Connect the PC to the router's LAN port by Ethernet and set the PC wired
   NIC to static IPv4 `192.168.8.100/24` (no conflicting gateway needed).
2. Power off the router. Hold `WPS` while powering on to enter the recovery
   / multicast upgrade mode; if the model-specific variant needs the
   Wi-Fi/WPS sequence, use the documented WPS+Wi-Fi fallback. Stop and ask the
   owner if the device does not enter the expected mode.
3. Run the Multicast Upgrade Tool (Windows `.exe` via `WINE` or a verified
   Linux equivalent). Tool acquisition/provenance still must be verified
   before live use.
4. Select the wired NIC and the exact BIN; verify device discovery before
   sending (no blind send). Send once, wait for reboot, and watch for the
   expected `FW_WEBUI` update behavior.
5. Note: unverified on this unit; no retry loops and no repeated sends. If
   both soft routes fail, stop and ask the owner; no hardware route without
   fresh approval.

## 6. Rollback procedure

Rollback uses the same WebUI local-update flow with the **preferred `.264`
rollback BIN**:

- Upload `firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN`
  (SHA-256
  `90e9053022e186d6d26396de9087e8e5aac54ae7f3c0380544ac73ad603e949a`,
  version `21.333.01.00.264`, stock payload re-signed with key hash
  `778a8d17…`) via `POST /api/filemanager/upload` using the exact fields in
  section 4, then poll `api/monitoring/check-notifications`
  `OnlineUpdateStatus`.
- If WebUI is unreachable, use the Ethernet multicast fallback with the same
  rollback BIN after fresh owner approval.
- The original `.00` BIN (`B310s-22_UPDATE_21.333.01.00.00.BIN`) is retained
  only as the verified source/equivalent if a route accepts `.00` without a
  downgrade rejection. Prefer the `.264` rollback.
- Rollback triggers: custom image fails to boot or WebUI/LAN is unreachable
  after the expected reboot window; Wi-Fi or LAN fails on the custom image;
  root login/hostname/tools are missing; NVRAM/IMEI/serial/MAC baseline
  differs; or any unexpected state-change/error occurs.
- Rules: never restore `nvram.bak`; never call `api/nvramul.cgi`;
  never use `diagd` type `0x47` (byte 1 == 1 writes NV item `0x0f`); never
  modify NVRAM/IMEI/RF calibration with NVRAM commands; no auto-upload
  script, scheduler, or automation may run without fresh explicit owner
  approval.

## 7. Post-flash verification

After the expected reboot, compare against the preflight baseline:

1. **Reachability/boot:** HTTP reachable at `http://192.168.8.1/` and
   `boot_time` changed; WebUI loads; version expected.
2. **LAN:** Ethernet LAN reachable; client receives/keeps expected LAN
   access.
3. **Wi-Fi:** SSID/association and Wi-Fi management work.
4. **SIM/LTE:** check LTE status; pre-existing `NO SERVICE` is expected to
   remain unchanged (record any change; do not modify SIM/NVRAM).
5. **Root access (custom image):** TCP 23 is open; telnet login prompt
   appears; root shell works; hostname is `huawei-b310`; kitchen tools
   (Entware/opkg bootstrap and expected overlay tools) are present.
6. **Identity preservation:** NVRAM/IMEI/serial/MAC values equal the
   read-only baseline; no NVRAM writes were performed.
7. **Post-flash rollback triggers:** if any check fails, especially boot/LAN/Wi-Fi/root
   or identity baseline mismatch, stop and ask the owner before deciding on
   rollback; execute rollback only with fresh owner approval using the
   preferred `.264` rollback path.

## 8. Approval request template

Use this exact summary (with the artifact hash and rollback path filled in)
before any live action:

```
Approval request: live Phase 3 flash — exact upload request summary
Target: http://192.168.8.1/html/update_local.html
Request: POST /api/filemanager/upload (multipart csrf_token=csrf:<token>,
         cur_path=OU:B310s-22_UPDATE_21.333.01.00.264_MOD.BIN,
         uploadfile=the custom BIN) with authenticated session; poll
         GET /api/monitoring/check-notifications OnlineUpdateStatus.
Custom BIN: firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN
Custom SHA-256: 2281f0cc9ebb9a799ed46b8fee1e978fee7b680786163720b1e29c3817940773
Rollback path: firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN
Rollback SHA-256: 90e9053022e186d6d26396de9087e8e5aac54ae7f3c0380544ac73ad603e949a
Rollback route: WebUI local update (Ethernet multicast fallback only if approved)
Post-flash checks: reachability/boot_time, LAN, Wi-Fi, SIM/LTE, root login
  (TCP 23, root shell, huawei-b310, kitchen tools), NVRAM/IMEI/serial/MAC baseline.
Stop conditions: unexpected response/status, unchanged device after failure,
  post-flash check failure, both soft routes failing — stop and ask the owner.
No live upload, reboot, flash, restore, or NVRAM write occurs without fresh
explicit owner approval in this session.
Owner decision: __________________________________  Date/time: ____________
```
