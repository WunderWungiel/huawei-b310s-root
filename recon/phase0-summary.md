# Phase 0 summary — Safety net & offline recon

Date: 2026-12-17. Device left untouched (no flash/config restore/reboot).
The only non-GET device action was the WebUI configuration backup trigger
(`Control=3`, creates `/nvram.bak` for export).

## Completed

1. **Repo guardrails** — `.gitignore` covers `secrets/`, `firmware/`,
   `recon/private/`, `.venv/`, `.superpowers/`; verified with
   `git check-ignore`. Credentials live only in local `secrets/router.env`
   (mode 600).
2. **Live snapshot + config backup** — `scripts/phase0/device_snapshot.py`
   succeeded (exit 0):
   - Identity matches spec: B310s-22, HW `WL1B310FM03`, FW
     `21.333.01.00.264`, WebUI `17.100.09.00.03`, serial/IMEI/MAC match.
   - LTE remains `NO SERVICE` (`ConnectionStatus 902`, `SignalStrength 0`),
     consistent with pre-existing state.
   - Private outputs: `secrets/device-snapshot.json` (53 ok / 32 unsupported
     endpoints), `secrets/device-secrets.md`,
     `secrets/webui-config-backup.bak` (78,786 bytes, SHA-256
     `0fa039c53fceaeaeadc94260678136f62783c723fb8b33ac6c63e7859f069eb7`).
3. **WebUI recon** — `scripts/phase0/webui_recon.py` downloaded 82 HTML pages
   and 86 JS assets (authenticated GETs) and extracted 236 endpoints/config
   paths; detailed notes in `recon/phase0-webui-notes.md`.
   - **Local update exists and is enabled:** `html/update_local.html` +
     `js/update_local.js`; live `module-switch` has `localupdate_enabled=1`;
     upload endpoint `api/filemanager/upload` (no upload attempted).
   - **Hidden backup/restore page** `html/configuration.html` works; backup
     endpoint `api/device/control` Control=3 + `/nvram.bak`; restore is
     `POST /api/nvramul.cgi` (not exercised).
   - Phase 1 leads: `api/syslog/{querylog,processlog,downlog}`,
     `api/diagnosis/{ping,traceroute,tracerouteresult}`,
     `api/security/acls` (UI knows TELNET/SSH services),
     `api/user/{login,challenge_login,authentication_login,password_scram}`
     and `api/online-update/*`.
4. **Stock image + toolchain + offline unpack** — `scripts/phase0/fetch_firmware.sh`
   reproduces the setup; notes in `recon/phase0-firmware-notes.md`.
   - Generic EU `B310s-22` `21.333.01.00.00` image acquired (ZIP SHA-256
     `a6d8e6f3…69f2`, BIN SHA-256 `e4a2b471…a299`). It is **not** the exact
     installed `.264`; acceptable fallback per spec, exact image still TODO.
   - `balongflash` built; partition map recorded (11 partitions incl.
     Fastboot/M3Boot/Kernel/VxWorks/M3Image/DSP/Nvdload/System/APP/WEBUI).
     No `nvram` partition in image; `Nvdload_R11` and boot/modem partitions
     are excluded from future flashing. Target changes only `System`, `APP`,
     `WEBUI`.
   - Image public-key hash `778A8D17…D63DD697` **matches the leaked key id**
     in the spec. Leaked private key / `make_pkg_secure_1.3` still TODO.
   - Extracted `firmware/unpacked/{system,app,webui}`; webserver binary at
     `app/bin/webserver` (SHA-256 `d9f056c3…e811f`); stock WEBUI includes
     `update_local.html.gz` / `configuration.html.gz`; `input_event` string
     present in webserver (Phase 1 candidate).

## Blocked / deferred

- Exact `21.333.01.00.264` image not sourced (generic `.00` fallback used).
- Leaked signing keypair / `make_pkg_secure 1.3` not yet obtained (4pda link
  documented in notes).
- `qhuaweiflash` Qt GUI cloned but not built (needed later for version spoof).
- `huawei_balong_modfw_kitchen` has V7R11 base but no B310s-22 device
  overlay yet (Phase 2 work).
- WebUI/multicast acceptance of a re-signed modified image unverified until
  Phase 2/3 (staged rollback first).

## Next concrete Phase 1 action (when resumed)

Static audit of `firmware/unpacked/app/bin/webserver` endpoint dispatch
tables/`input_event` string plus read-only probing of `/api/syslog/*`,
`/api/security/acls`, `/api/diagnosis/*` and hidden `/api/device/*` routes
for an auth bypass or command/debug surface — no writes/uploads until a
vector is identified and approved.

## Secret scan

Tracked files contain no router password, no generated secret dumps, and no
firmware binaries; `secrets/`, `firmware/`, `recon/private/` are gitignored.
