# Huawei B310s-22 — research notes (the route to root)

This document consolidates the full research record (2026-12-17 to
2026-12-20): what the device is, what attack surface was investigated on the
stock firmware, which vectors worked, which failed and why, and how the
final root solution was chosen. Companion documents:

- `docs/diagd-protocol.md` — full reverse-engineering write-up of the hidden
  `diagd` UDP unlock protocol.
- `docs/firmware-build.md` — custom firmware image build and signing.
- `docs/flash-and-rollback.md` — flash/rollback runbook and the live flash
  outcome.

Epistemic tags used below: **[live]** confirmed on this unit, **[firmware]**
derived from the extracted stock firmware (static evidence; not yet confirmed
on running hardware unless also marked **[live]**), **[doc]** documented by
the Balong modding community.

## Goal and ground rules

Personally owned Huawei B310s-22 (Play firmware). Objective: persistent LAN
root + Entware/opkg on Huawei's kernel while keeping LTE/Wi-Fi working —
without opening the case. Rules observed throughout the project:

- **No NVRAM/IMEI/RF-calibration writes, ever.** Only `System`, `APP`,
  `WEBUI` partitions are ever flashed.
- Before any flash: stage and verify a stock rollback image first.
- Every live mutating action (POST/upload/flash/rollback) required fresh
  explicit owner approval in-session; probes were one-shot, never retried.
- No secrets, device identifiers, raw API dumps, or firmware binaries in
  git. Raw output lives under gitignored `recon/private/`, `secrets/`,
  `firmware/`.

Out of scope for this project (though not ruled out as a future effort):
hardware USB flashing (requires case opening + soldering; last resort only) and
a literal OpenWrt port. A dedicated OpenWrt port is a separate, challenging but
plausible development project: the extracted firmware points to a Broadcom
BCM43217 Wi-Fi chip (supported by upstream Linux `b43`, with 802.11n/HT
caveats), Ethernet appears to use the upstream-supported `stmmac` controller,
Huawei GPL kernel sources exist, and a related Balong device reportedly runs a
reconstructed vendor kernel. There is still no mainline Hi6921 target, and
modem integration plus the CPU/RAM constraints would need substantial work;
this repository's working vendor-kernel root route is the practical option in
the meantime.

## Device and firmware facts

- Identification **[live]**: B310s-22, HW `WL1B310FM03`, FW
  `21.333.01.00.264`, WebUI `17.100.09.00.03`.
- SoC/platform **[doc]**: HiSilicon Balong Hi6921 (V7R11), 2× ARMv7 cores,
  128 MB RAM, 128 MB NAND. The platform docs note that only ~41 MB of RAM is
  available to Linux because of modem reservations (the live figure may be
  around 41–50 MB).
- CPU/memory as seen by Linux **[firmware]**: the extracted `Kernel_R11` image
  is Linux 3.4.5 (bionic/Android modifications) built without enabled SMP
  support, so Linux runs on a single core. Verify the online CPU count and
  `MemTotal` in `/proc/cpuinfo` and `/proc/meminfo` on the running system before
  marking either **[live]**.
- Wi-Fi **[firmware]**: **Broadcom BCM43217 (PCIe)**, not Realtek RTL8192ES.
  Extracted `System` contains `bcm43217.ko` (with a PCI class alias),
  `B310s-22_43217pa.nvm`, `wifi_poweron_43217.sh`, and Broadcom `wl`/`wlconf`/
  `eapd` utilities; the kernel also references `wlan_at_reg_bcm43217`. Live PCI
  enumeration (e.g. `lspci -nn` / `/sys/bus/pci/devices`) is still needed to
  confirm the part on the running unit **[live]**.
- External hardware **[live]**: 1 FE RJ45, no USB socket.
- Admin URL `http://192.168.8.1`; serial/IMEI/MAC recorded only in gitignored
  `secrets/device-secrets.md` **[live]**.
- LTE reported `NO SERVICE` before any of this work (pre-existing;
  `ConnectionStatus 902`, `SignalStrength 0`) and stayed that way **[live]**.

## Phase 0 — recon and safety net [live]

Scripts: `scripts/phase0/` (`device_snapshot.py`, `webui_recon.py`,
`fetch_firmware.sh`).

- **WebUI config backup works:** hidden `html/configuration.html` page;
  `POST api/device/control` with `Control=3` creates `/nvram.bak` for export
  (78,786 bytes, saved to gitignored `secrets/`). Restore would be
  `POST /api/nvramul.cgi` — never exercised (mutating NVRAM restore is
  prohibited).
- **WebUI local update exists and is enabled:** `html/update_local.html` +
  `js/update_local.js`, `localupdate_enabled=1` in live `module-switch`,
  upload endpoint `api/filemanager/upload`. No upload attempted in Phase 0.
- Authenticated asset recon downloaded 82 HTML pages + 86 JS files,
  extracting 236 endpoints/config paths (inventory gitignored under
  `recon/private/webui/`).
- **Stock image acquired and unpacked:** generic EU B310s-22
  `21.333.01.00.00` (`Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA.zip`,
  BIN SHA-256 `e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299`).
  This is **not** the exact installed `.264` image; the exact image was never
  found in any source, so `.00` became the accepted fallback base.
- **Partition map** (`balong_flash -m`, 11 partitions): `Fastboot`,
  `M3Boot_R11`, `M3Boot-ptable`, `Kernel_R11`, `VxWorks_R11`, `M3Image_R11`,
  `DSP_R11`, `Nvdload_R11`, `System` (25,928,704), `APP` (10,921,472),
  `WEBUI` (12,844,032). No `nvram` partition in the image; `Nvdload_R11` and
  all boot/modem partitions are excluded from flashing.
- **Signing premise confirmed offline:** the image's embedded public-key hash
  `778A8D175E602B7B779D9E05C330B5279B0661BF2EED99A20445B366D63DD697`
  matches the community "leaked key" id — Huawei update images are signed
  with a keypair that leaked years ago (`make_pkg_secure 1.3`, 4pda).
- Extracted filesystem under gitignored `firmware/unpacked/`:
  `app/bin/webserver` (ELF 32-bit ARM, stripped, 134,768 bytes), plus
  `device`, `diagd`, `syswatch`, etc. — the analysis targets for Phase 1.

## Attack surface investigated on stock `.264`

### CVE-2018-7921 — confirmed still unpatched [live]

Documented for B315s-22 (Exploit-DB 45971, Huawei PSIRT
huawei-sn-20180903-01) and **verified live on this `.264` unit**:

- 8 unauthenticated `/config/...` XML files return 200
  (deviceinformation, dialup, global, global/net-type, lan, pcassistant,
  voice, wifi).
- Unauthenticated `GET /api/webserver/SesTokInfo` returns valid
  `SesInfo`/`TokInfo`.
- Using only those tokens (cookie + `__RequestVerificationToken`), GETs
  succeed on `api/cradle/status-info`, `api/monitoring/status`,
  `api/syslog/querylog`, `api/device/device-feature-switch`,
  `api/global/module-switch`.
- Also unauthenticated: `api/online-update/status`.
- Still rejected token-only: `api/device/information`, `api/security/acls`,
  `api/online-update/configuration`.

Impact: information disclosure (config/status/logs without login). Whether
the token-only session is accepted by **state-changing** endpoints was the
key follow-up — tested below, and rejected.

### `api/device/mode` telnet toggle — blocked on 21.333 [live]

The community's old telnet-switch route (used on 21.311/21.316 firmwares)
returns `100002 No support` on 21.333, confirmed live via
`huawei-lte-api` and plain GET. Dead on this firmware.

### Token-only `POST api/device/mode` — rejected [live, owner-approved]

Script: `scripts/phase1/probe_token_post.py`; test:
`tests/test_phase1_token_post.py`. Using unauthenticated `SesTokInfo`
tokens only, `POST` with `<request><mode>2</mode></request>` returned
`100003` (operation failed). Port 23 stayed closed; authenticated
before/after snapshots identical. The CVE-2018-7921 token session does **not**
extend to state-changing POSTs.

### `POST /CGI` `switchMode` debug mode — 404 [live, owner-approved]

Script: `scripts/phase1/probe_cgi_switchmode.py`; test:
`tests/test_phase1_cgi_switchmode.py`. The documented debug-mode XML
(`<function>switchMode</function>`, `<switchType>1</switchType>`, present as
strings/templates in the `.00` webserver binary) returned HTTP 404 with
empty body. Community reports say this route stopped working above ~21.316;
the hidden WebUI pages `switchDebugMode.html`/`switchProjectMode.html` also
404 on `.264`. Dead.

### `diagd` UDP unlock → telnetd:8023 — no response [live, owner-approved]

The strongest static root lead: a hidden UDP unlock daemon that would start a
root `busybox telnetd` on port 8023 if given the 8-character datalock
password. Fully reverse-engineered offline (see `docs/diagd-protocol.md`).
Three owner-approved one-packet probes against `192.168.8.1:1280` (unlock
type `0x40` with invalid placeholder password; TEST type `0x45`; same TEST
via connected-UDP to also catch ICMP port-unreachable) all produced **no
response and no ICMP error**, with the device staying reachable. `.264`
parity was never confirmed and the lead was left stalled.

### `api/diagnosis/ping`/`traceroute` shell-command injection — allowlist holds [live]

Static finding: the `device` binary builds shell commands from XML fields —
`ping '%s' -s %d -c 3 -W %d %s` and `%s -n '%s' -m %d -w %d` — run via
`osa_system`, results collected from `/var/pingres.txt`. Manual decompilation
of both handlers (`.00` binaries) showed a **strict server-side target
allowlist** (`a-zA-Z0-9./-:`, length <= 63, enforced per-byte via `strchr`,
plus `osa_str_check_postbodyEX`) and the target embedded in single quotes.

Owner-approved controlled live test
(`scripts/phase1/probe_traceroute.py`):
- Benign `127.0.0.1`: accepted (HTTP 200 `<response>OK</response>`), command
  executed (`resultdetail=traceroute: can't find interface`).
- Injection canary `127.0.0.1;id`: first attempt rejected at the CSRF token
  layer (`125003`, stale token); a 2026-12-20 retry with fixed token rotation
  returned `100005` (`ERROR_FORMAT_ERROR`) with no new trace run — rejected
  by endpoint validation, consistent with the offline allowlist. **Lead
  closed.**

### Static audit summary (other)

`scripts/phase1/static_audit.py` scanned 35 `app/bin` binaries and 28
`app/lib` libraries for dangerous imports (`system`, `popen`, `exec*`,
`dlopen`) and endpoint/keyword strings. Notable beyond the above:

- `webserver` route table (33 entries) extracted from `.data.rel.ro`;
  `input_event` handler decompiled — a screen-state setter, no shell sink.
- The one `osa_system` call site in `webserver` (redirect/randid handling)
  writes a numeric value to a fixed `/proc` path — not injectable.
- `atproxy`, `npdaemon`, `syswatch` etc. import `system`/`popen` but no
  reachable injection path was identified.

No read-only or low-mutation root vector survived testing. Every candidate
was either blocked on 21.333 (`device/mode`), removed (`switchMode`),
rejected (`100003`), validated (ping/traceroute allowlist), or silent
(`diagd`).

## The working route: custom signed firmware

With no exploitable stock surface, the project pivoted to the
community-proven approach [doc]:

1. Build a modified image from the generic `.00` stock base using the
   `huawei_balong_modfw_kitchen` (V7R11 base provides root telnet, Entware
   bootstrap, busybox; a B310s-22 device overlay fixes the LED binary and
   hostname) — `docs/firmware-build.md`.
2. Spoof all partition header version strings to the installed
   `21.333.01.00.264` (bypasses downgrade/datalock sanity checks) and sign
   with the leaked keypair (`make_pkg_secure 1.3`) — the device's WebUI
   local-update accepts it.
3. Flash via the authenticated WebUI local update, with a staged and
   verified stock rollback image first — `docs/flash-and-rollback.md`.

That route succeeded (attempt 2; attempt 1 failed cleanly on a wrong WebUI
sign suffix). The device now runs the custom image with root telnet on
TCP 23, hostname `huawei-b310`, kitchen toolset present, identity fields
(serial/IMEI/MAC) unchanged, LTE `NO SERVICE` unchanged, and a recorded
`WifiCountry` change `PL` -> `ALL` (generic base default).

## Sources worth keeping

- Exploit-DB 45971 / NVD CVE-2018-7921 / Huawei PSIRT
  huawei-sn-20180903-01 (B315s-22 info disclosure).
- `huawei-lte-api` issue #193 (`device/mode` blocked on 21.333):
  <https://github.com/Salamek/huawei-lte-api/issues/193>
- `huawei_balong_modfw_kitchen` (V7R11 kitchen + overlays):
  <https://github.com/Huawei-LTE-routers-mods/huawei_balong_modfw_kitchen>
  — issue #21 documents that an empty device overlay fail-boots B310s-22,
  which is why the B310 overlay matters.
- `balongflash` (image parser/flasher):
  <https://github.com/forth32/balongflash>
- Community README with the V7R11 signing/flashing guide and the
  `make_pkg_secure_v1_3` source (4pda post `p=62139559`, key id `778a8d17…`):
  <https://github.com/Huawei-LTE-routers-mods/README>
- Stock `.00` image mirror:
  <https://androiddatahost.com/hu8ft/> (ZIP SHA-256
  `a6d8e6f30b2358955f25d43b13071cf8628c5d0236065222fa71b16ff63169f2`).

## Verification and hygiene

- Full test suite: `.venv/bin/python -m unittest discover -s tests -v`
  (121 tests, including a tracked-file scan against local device
  identifiers from `secrets/device-secrets.md`).
- Gitignored by design: `secrets/` (router credentials, identifiers,
  config backup), `firmware/` (images, tooling, keys), `recon/private/`
  (raw HTTP/UDP dumps), `.venv/`.
- Note: an early Phase 0 script briefly leaked identifiers into a tracked
  file; that history has since been rewritten with `git filter-repo`
  (replacement rules built from `secrets/device-secrets.md`), and every
  commit was re-scanned clean. If you fork from an old copy, re-check.
