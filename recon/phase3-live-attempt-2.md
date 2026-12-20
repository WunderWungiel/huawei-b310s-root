# Phase 3 live attempt 2 — WebUI local update (2026-12-20)

## Cause of attempt 1 failure and offline fix

Attempt 1 was signed with WebUI version `WEBUI_17.100.09.00.03_MRE5`.
The stock B310s-22 `.00` image's signature wrapper and the signing kit's
B310/B315 default use `WEBUI_17.100.09.00.03_CPE`; the `_MRE5` suffix was
wrong for this device family. The device rejected the image at update
validation (`OnlineUpdateStatus=70`) and stayed on the original firmware.

Offline fix:

- `scripts/phase2/build_firmware.py` now signs with `WEBUI_<version>_CPE`.
- Rebuilt custom image:
  `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN`,
  `75,614,500` bytes, SHA-256
  `2281f0cc9ebb9a799ed46b8fee1e978fee7b680786163720b1e29c3817940773`,
  wrapper strings `WEBUI_17.100.09.00.03_CPE`, `21.333.01.00.264`,
  `BV7R11C`.
- Restaged preferred rollback:
  `firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN`,
  `70,731,220` bytes, SHA-256
  `90e9053022e186d6d26396de9087e8e5aac54ae7f3c0380544ac73ad603e949a`.
- `.venv/bin/python scripts/phase3/stage_rollback.py --verify` -> PASS.

## Approval and preflight

- Owner approved the exact attempt 2 request summary in-session before the
  live request. Single upload attempt; no retry.
- Read-only pre-upload state: HTTP reachable; `OnlineUpdateStatus=70` (idle
  after failed attempt 1); `SoftwareVersion` `21.333.01.00.264`; WebUI
  `17.100.09.00.03`; identity/config baseline unchanged.

## Live request

- Authenticated `POST /api/filemanager/upload` (multipart) with
  `csrf_token=csrf:<token>` from the authenticated
  `/html/update_local.html` meta tag,
  `cur_path=OU:B310s-22_UPDATE_21.333.01.00.264_MOD.BIN`, and
  `uploadfile=<rebuilt custom BIN>`.
- Response: HTTP 200 `<response>OK</response>` (65 bytes) after ~89 s.
- Polled `GET /api/monitoring/check-notifications`:
  - t+6.0 s: `OnlineUpdateStatus=60` (update progressing)
  - t+22.1 s: device unreachable (expected reboot/update window)
  - t+196.9 s: device HTTP reachable again

## Post-flash state (verified read-only)

- `OnlineUpdateStatus=90` (successful, have data);
  `SoftwareVersion` now `21.333.01.00.00` (the generic EU `.00` payload; the
  partition header version remains spoofed `:BV7R11C:21.333.01.00.264` as
  designed); WebUI `17.100.09.00.03`; `DeviceName` `B310s-22`.
- Reachability/boot: HTTP reachable after reboot/offline window. The
  `api/device/boot_time` endpoint still returns `100002` (unsupported on this
  firmware; pre-existing).
- LAN/Wi-Fi: host remains connected through Wi-Fi to `192.168.8.1`;
  `WifiEnable=1`; SSID unchanged. `WifiCountry` changed from `PL` to `ALL`
  (generic EU `.00` base default; recorded, not changed back).
- SIM/LTE: `ConnectionStatus=902`, `SignalStrength=0`, `SimStatus=255`,
  `ServiceStatus=1` — pre-existing `NO SERVICE` unchanged.
- Root access: TCP `23` open; telnet login prompt shows `huawei-b310 login:`;
  kitchen default root password works; `id` = `uid=0(root) gid=0(root)`;
  `/proc/sys/kernel/hostname` and `/system/etc/sysctl.conf` both report
  `huawei-b310`; `/system/bin/entware`, `busybox`, `curl`, `dnsmasq`,
  `openvpn`, `stubby`, and `/system/xbin/atc` are present. `entware` reports
  "not installed" (bootstrap present; `entware install` needs internet).
  The router currently has no default route (`ping 8.8.8.8` -> Network is
  unreachable), so Entware installation is blocked until WAN/LTE connectivity
  is restored.
- Identity preservation: all `device_information` identity fields
  (`DeviceName`, `SerialNumber`, `Imei`, `Imsi`, `Iccid`, `Msisdn`,
  `HardwareVersion`, `MacAddress1`, `MacAddress2`, `ProductFamily`, `Classify`,
  `supportmode`, `workmode`) match the preflight baseline. Non-dynamic
  device/monitoring/LAN/Wi-Fi config fields match baseline except
  `WifiCountry`. No NVRAM write was performed by the live action.
- Rollback was not executed. The preferred rollback image is staged and
  verified with the corrected `_CPE` signing info.

Raw responses/logs remain gitignored under `recon/private/phase3/`
(`live-flash-attempt2-log.json`, `live-attempt2/`).
