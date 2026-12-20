# Phase 3 live attempt 1 — WebUI local update (2026-12-20)

> **Superseded by attempt 2:** attempt 1 was signed with the wrong WebUI
> version suffix (`_MRE5` instead of the B310s-22 `_CPE`), so the device
> rejected it with `OnlineUpdateStatus=70` and stayed unchanged. Attempt 2
> with the corrected `_CPE` image succeeded — see
> `recon/phase3-live-attempt-2.md`.

## Approval and preflight

- Owner approved the exact approval request summary in-session before any
  live request. Single upload attempt; no retry.
- Offline verification:
  `.venv/bin/python scripts/phase3/stage_rollback.py --verify` -> PASS;
  custom BIN size/hash verified (`75,614,500` bytes, SHA-256
  `132d7768e1891499a5639d16c1c45e22a191f0e8fd58fa344f9baad731f358cb`).
- Read-only preflight: HTTP 200; `SoftwareVersion` `21.333.01.00.264`;
  `WebUIVersion` `17.100.09.00.03`; `DeviceName` `B310s-22`;
  `OnlineUpdateStatus` `10`; Wi-Fi enabled; SIM/LTE baseline recorded
  (`ConnectionStatus` `902`, `SignalStrength` `0`, `SimStatus` `255`,
  `ServiceStatus` `1`). Identity/config baseline saved only in gitignored
  `recon/private/phase3/preflight/`. `api/device/boot_time` returned `100002`
  (unsupported on this firmware).

## Live request

- Authenticated `POST /api/filemanager/upload` (multipart) with
  `csrf_token=csrf:<token>` from the authenticated
  `/html/update_local.html` meta tag,
  `cur_path=OU:B310s-22_UPDATE_21.333.01.00.264_MOD.BIN`, and
  `uploadfile=<custom BIN>`.
- Response: HTTP 200 `<response>OK</response>` (65 bytes) after ~75 s.
- Polled `GET /api/monitoring/check-notifications`:
  - t+6.0 s: `OnlineUpdateStatus=60` (update progressing)
  - t+22.1 s: device unreachable (expected reboot window)
  - t+96.7 s: device HTTP reachable again

## Post-attempt state (read-only)

- `OnlineUpdateStatus=70` (failed, have data);
  `api/online-update/status` `CurrentComponentStatus=70`.
- `SoftwareVersion` still `21.333.01.00.264`; `WebUIVersion` unchanged;
  `DeviceName` unchanged; identity fields (serial/IMEI/IMSI/ICCID/MSISDN/MACs)
  match baseline; device/monitoring/LAN/Wi-Fi config fields match baseline.
- TCP `22`/`23`/`5555`/`8023` closed; TCP `23` was expected open with the
  custom image, so root login/hostname/kitchen-tool checks could not run.
  Device appears to remain on stock `.264`.
- No rollback was attempted (not approved/needed so far); no retry; no
  Ethernet multicast; no NVRAM write; no `nvram.bak` restore; no `diagd`.
- Raw responses/logs remain gitignored under `recon/private/phase3/`
  (`live-flash-log.json`, `preflight/`, `live/`).

## Decision gate

Per the runbook stop conditions, the update reported failure and the root
post-flash check did not pass. **STOP and ask the owner** before any retry,
Ethernet multicast fallback, or rollback. The device is reachable and its
identity/config baseline is unchanged.
