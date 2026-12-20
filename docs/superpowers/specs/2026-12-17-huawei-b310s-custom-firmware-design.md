# Huawei B310s-22 (Play) — Custom Rooted Firmware Design

- **Date:** 2026-12-17
- **Status:** approved; Phase 0 complete 2026-12-17 (see
  `recon/phase0-summary.md`); Phase 1 read-only work complete 2026-12-17; Phase
  1b approved probes (token-only `device/mode` POST, `/CGI` `switchMode`) both
  failed 2026-12-17; `diagd` UDP protocol reverse-engineered offline 2026-12-17
  and one approved invalid-password UDP probe got no response 2026-12-17; a
  second approved type `0x45` (`TEST`) UDP probe also got no response 2026-12-17;
  a connected-UDP type `0x45` reachability probe timed out with no ICMP
  port-unreachable 2026-12-20; controlled `api/diagnosis/traceroute` test
  accepted benign `127.0.0.1` (HTTP 200 `<response>OK</response>`) while its
  injection canary was rejected at the CSRF token layer (`125003`) on 2026-12-17
  and, on a 2026-12-20 retry with token rotation, returned `100005`
  (`ERROR_FORMAT_ERROR`) with no new trace run (see
  `recon/phase1-summary.md`, `recon/phase1-diagd-protocol.md`,
  `recon/phase1c-diagd-probe.md`, `recon/phase1d-diagd-test.md`,
  `recon/phase1f-diagd-reachability.md`, `recon/phase1e-traceroute.md`);
  Phase 2 offline custom image build complete 2026-12-20 (see
  `recon/phase2-summary.md`); Phase 3 offline rollback staging and runbook
  complete 2026-12-20 (see `recon/phase3-staging.md`,
  `recon/phase3-runbook.md`); owner-approved live WebUI local-update attempt 1
  performed 2026-12-20 failed cleanly (`OnlineUpdateStatus=70`, wrong `_MRE5`
  sign suffix; device stayed stock `.264`; see
  `recon/phase3-live-attempt-1.md`); attempt 2 with the corrected `_CPE` image
  succeeded 2026-12-20 (`OnlineUpdateStatus=90`; root telnet TCP 23, hostname
  `huawei-b310`, kitchen tools present, identity baseline unchanged, LTE
  `NO SERVICE` unchanged; `WifiCountry` changed `PL` -> `ALL`; see
  `recon/phase3-live-attempt-2.md`); no rollback was performed, and fresh
  explicit owner approval is required before any further live flash/rollback
- **Owner:** wunderwungiel (personal device, personal use)

## Intent

Replace the locked-down, Play-branded stock firmware experience on a personally
owned Huawei B310s-22 LTE CPE with a fully controlled Linux system: persistent
root access over the LAN, the OpenWrt package ecosystem (Entware/opkg), and
useful router features — while keeping the device usable (LTE + Wi-Fi) and
**without ever opening the case**. Exploits are fair game: the device is old,
privately owned, and expendable-ish ("prefer to keep the SIM working, but I
don't use it at all").

Literal "OpenWrt with the latest kernel" was investigated and rejected as a
goal (see *Approaches*); the agreed target is the nearest achievable thing:
root + OpenWrt-style package management on Huawei's kernel.

## Goals

1. **Persistent root shell** on the LAN (telnet/ADB and/or dropbear SSH with
   key auth), surviving reboots and future stock-version re-flashes.
2. **OpenWrt package ecosystem**: Entware (`opkg`) installed from the
   armv7sf-k3.2 feed (compatible with the 3.4.5 kernel), so the device gets
   the practical OpenWrt workflow: packages, scripts, userland control.
3. **LTE + Wi-Fi keep working** on the `-22` RF/NVRAM configuration; IMEI,
   serial, and RF calibration never modified.
4. **Reversible**: before any flash, a known-good stock image is staged and a
   tested rollback path (Ethernet multicast or WebUI local update) is written
   down.
5. **No disassembly**: all flashing via soft routes. Case opening / USB
   soldering only as an explicitly re-approved last resort.
6. **Reproducible pipeline**: every script and doc lives in this repo;
   firmware images and secrets do not.

## Non-goals

- A mainline/literal OpenWrt port (dead end — see *Approaches*).
- Performance tuning, external antennas, case or hardware mods.
- Band unlocking / de-branding: optional backlog items, only if they fall out
  of the kitchen for free.

## Anti-goals (failure even if it technically works)

- Bricking without a staged recovery image.
- Wiping or rewriting NVRAM/IMEI partitions (only `system`/`app`-style
  partitions are ever flashed; `usblsafe`-style discipline everywhere).
- Committing credentials, IMEI, or firmware binaries to git.

## Constraints (discovered facts)

Epistemic tags: **[live]** confirmed on this unit, **[doc]** documented by the
Balong modding community, **[TODO]** to verify in Phase 0/1 before relying on it.

- **Device [live]:** B310s-22, HW `WL1B310FM03`, FW `21.333.01.00.264`,
  WebUI `17.100.09.00.03`. Serial/IMEI/MAC and the admin password live in the
  gitignored `secrets/` file — never committed. LTE currently reports NO
  SERVICE.
- **Silicon [doc]:** HiSilicon Balong **Hi6921 (V7R11)**: 2× ARMv7 (Linux,
  kernel 3.4.5 Android-ish, bionic), 128 MB RAM, 128 MB NAND, Realtek RTL8192ES
  Wi-Fi, 1× FE RJ45, **no USB socket**, LTE baseband proprietary in-SoC.
- **Exploit surface [live]:** the documented `device/mode` telnet-switch API is
  **blocked** on 21.333 (returns `100002 No support`), confirmed via
  huawei-lte-api against this unit. Soft root must come from elsewhere.
- **Signing [doc]:** Huawei update images are signature-checked; a signing
  keypair leaked years ago (`make_pkg_secure 1.3`, key id
  `778a8d17…`) and version-spoofing an image to the installed version bypasses
  downgrade/datalock sanity checks in flashing tools. [TODO] whether this
  holds for the WebUI local-update and multicast paths on this exact unit.
- **Soft flash routes [doc]:** (a) WebUI local update [TODO] exists on the Play
  WebUI?; (b) Ethernet multicast upgrade (Power+WPS at power-on, PC static
  192.168.8.100, multicast tool) — reported working on B310s-22 with intact
  bootloader [TODO on this unit]; (c) direct web-API exploitation of 21.333.
- **Tooling [doc]:** `huawei_balong_modfw_kitchen` (V7R11 supported),
  `qhuaweiflash` (image unpack/edit/sign), `balongflash -m` (offline image
  parsing), `huawei-lte-api` (installed, working), B310s-22 firmware image
  collections (e.g. modified `21.333.01.00.00_M_AT_04.10.bin` seen in the
  wild [TODO] source our exact base image).
- **User decisions:** prefer no case opening; SIM/LTE nice-to-have, device
  expendable; exploits welcome.
- **Phase 0 results [live] (2026-12-17):** WebUI local-update page exists and
  `localupdate_enabled=1`; hidden `configuration.html` backup works via
  `api/device/control` Control=3 + `/nvram.bak`. Generic EU B310s-22
  `21.333.01.00.00` image acquired and unpacked offline; its public-key hash
  matches leaked key id `778a8d17…`. Exact installed `21.333.01.00.264`
  image and leaked private key still [TODO]. Webserver binary located at
  `app/bin/webserver` (details in `recon/phase0-*.md`).
- **Phase 1 results [live] (2026-12-17):** CVE-2018-7921 family still present
  on `21.333.01.00.264`: unauthenticated `/config/*.xml` reads and `SesTokInfo`
  token generation; token-only GET access works for several status/log/feature
  routes, no read-only command/root vector. `api/security/acls`/`device/mode`
  unsupported. Static-only leads: `diagd` telnetd:8023 unlock path, `/CGI`
  `switchMode` debug XML, `device` diagnosis shell command construction (ping
  allowlist). Phase 1b owner-approved mutating probes both failed with no state
  change: token-only POST `api/device/mode` returned `100003`, and `POST /CGI`
  `switchMode` returned HTTP 404 (see `recon/phase1b-*.md`). Offline `diagd`
  protocol RE (`.00`): UDP 1280 HDLC/PPP frames, unlock types `0x40`/`0x47`
  with 8-char `AT^DATALOCK` password, success starting `telnetd` on LAN IP
  port 8023 (`-l sh`); type `0x47` byte 1 == 1 writes NV item `0x0f` (NVRAM)
  (`recon/phase1-diagd-protocol.md`). One owner-approved type `0x40`
  invalid-password UDP probe got **no response in 3 s**; HTTP stayed
  reachable and ports stayed closed (`recon/phase1c-diagd-probe.md`). A
  follow-up owner-approved type `0x45` (`TEST`) UDP probe also got **no
  response in 3 s** with the same reachable/closed-port state
  (`recon/phase1d-diagd-test.md`). An owner-approved connected-UDP type `0x45`
  reachability probe on 2026-12-20 also timed out with no UDP response and no
  ICMP port-unreachable, HTTP reachable and ports closed
  (`recon/phase1f-diagd-reachability.md`). Offline `.00` decompilation confirmed the
  `traceroute` handler shares the strict server-side target allowlist; the
  owner-approved live `api/diagnosis/traceroute` test accepted benign
  `127.0.0.1` (HTTP 200 `<response>OK</response>`, result detail
  `traceroute: can't find interface`) while the single injection canary was
  rejected with `125003` on 2026-12-17 (wrong session token due stale raw-POST
  token, not validation); a 2026-12-20 retry with token rotation returned
  `100005` (`ERROR_FORMAT_ERROR`) with no new trace run, closing that lead
  (`recon/phase1e-traceroute.md`). Exact `.264` image remains unavailable, so
  `diagd` is stalled; Phase 3 live WebUI attempt 2 (2026-12-20) succeeded
  with the corrected `_CPE`-signed image (root/TCP 23 active; see
  `recon/phase3-live-attempt-2.md`).

## Approaches

1. **Modified stock firmware, flashed via soft routes (chosen).** Build a
   kitchen-based custom image with the same version string as installed
   (21.333.01.00.264), signed with the leaked keypair; get root either from a
   web exploit first (no flash at all) or from the custom image itself; flash
   via WebUI local update, else Ethernet multicast.
   *Trades:* depends on a soft entry path existing (verified in Phase 0/1);
   zero hardware risk; fully reversible; LTE preserved. Nothing here is
   unprecedented — every ingredient is community-proven on this exact model.
2. **Hardware USB flash (`balong-usbdload` + `balongflash`).** Guaranteed to
   work on V7R11, but requires opening the case and soldering to internal USB
   pads + test point. **Rejected as primary** per owner preference; retained
   as the documented last resort with a fresh approval gate.
3. **Literal OpenWrt port.** Rejected in conversation: no OpenWrt/mainline
   target exists for Hi6921; a 6.x port of an undocumented 2012-era platform
   with no Wi-Fi/modem drivers would take months and end with no LTE, maybe no
   Wi-Fi. Community (years, dozens of models) has produced zero mainline
   ports. Rejected — with a time-boxed "boot 6.x to UART" spike kept in the
   backlog as an optional toy.

## The how (phases — expanded into an execution plan after approval)

**Phase 0 — Safety net & offline recon.**
WebUI config export; full API dump; record IMEI/serial/MAC in the local secret
file. Acquire: exact/near stock B310s-22 image(s) and the community toolchain;
store under `firmware/` (gitignored). Unpack the image: partition map
(`balongflash -m`), extract `system`/`app`, locate the webserver binary and
its endpoint tables for Phase 1. Confirm or rule out WebUI local-update page.

**Phase 1 — Soft root attempt (read-only probing first).**
Audit the unpacked WebUI/webserver + live API for 21.333 attack surface:
hidden endpoints (developer/log/input_event family), unauthenticated config
paths (CVE-2018-7921 family), anything the community documented for
21.333/Play units. If a telnet/ADB/root vector works: root achieved, decide
with owner whether to stop there or continue to the custom image for Entware.

**Phase 2 — Build the custom image.**
ModFW Kitchen V7R11 base + B310 overlay: root telnet/ADB + dropbear (key
auth), Entware bootstrap, stock WebUI retained for LTE management, SIM/NVRAM
untouched. Version-spoof to exactly `21.333.01.00.264`; sign with the leaked
keypair; verify partition set excludes anything NVRAM-like; offline-parse.
Existing wild modified images (e.g. `21.333…_M_AT_04.10.bin`) are a fallback
base if the kitchen path stalls — provenance checked before use.

**Phase 3 — Flash (soft routes only, staged recovery first).**
Order: WebUI local update → Ethernet multicast. Before each attempt: stage the
stock image for rollback and write the runbook. After: verify boot, LAN, Wi-Fi,
SIM/LTE status, root login. If both soft routes fail → stop, report, and ask
the owner about the last-resort hardware route (fresh approval).

**Phase 4 — Harden, extend, document.**
Entware installed; essential packages; optional extras (band selection,
de-brand) only if free from the kitchen; optional GPL-kernel rebuild with
extra modules (TUN/TAP, ext4) if V7R11 kernel sources check out [TODO].
Rollback runbook + full build docs committed.

## What is left to the builder (execution-time decisions)

- The concrete 21.333 exploit/vector chosen in Phase 1 (outcome-dependent).
- Exact firmware image sources and checksums.
- Kitchen overlay details, Entware partition placement, dropbear provisioning.
- Multicast tool specifics (it ships as a Windows exe; WINE or a Linux
  equivalent to be sorted at execution time).
- Whether root-on-stock alone satisfies the owner or the custom image proceeds.

## Open questions (owner's, non-blocking unless flagged)

- **Decision gate only if needed:** approve hardware flashing if all soft
  routes fail (expected answer: re-evaluate then; the design treats it as
  out-of-scope unless explicitly re-approved).
- **My call (correct me if wrong):** if the exact Play image can't be sourced,
  a generic EU B310s-22 `21.333.x` image is acceptable, with NVRAM untouched
  and the staged-rollback rule still applying.
