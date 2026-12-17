# Phase 1 community / vulnerability research

Date: 2026-12-17. External sources collected via web search and cross-checked
against Phase 1 static audit (`recon/phase1-static-audit.md`) and live read-only
probes (`recon/phase1-live-probes.md`). The config/token/page checks below are
implemented in `scripts/phase1/probe_readonly.py` (`CVE_CONFIG_PATHS`,
`TOKEN_GET_PATHS`, `PAGE_PATHS`) with raw responses under gitignored
`recon/private/phase1/raw/`.

## 1. CVE-2018-7921 — unauthenticated config files + token generation

Sources:

- Exploit-DB 45971 (2018-12-11), "Huawei B315s-22 - Information Disclosure":
  <https://www.exploit-db.com/exploits/45971>
- NVD: <https://nvd.nist.gov/vuln/detail/CVE-2018-7921>
- Huawei PSIRT notice: <https://www.huawei.com/en/psirt/security-notices/2018/huawei-sn-20180903-01-b315s-en>

Documented behavior [doc] (original affected: B315s-22 `21.318.01.00.26`):

1. Unauthenticated `GET /config/.../config.xml` returns configuration XML files
   (`config/deviceinformation/config.xml`, `config/dialup/config.xml`,
   `config/global/config.xml`, `config/global/net-type.xml`,
   `config/lan/config.xml`, `config/pcassistant/config.xml`,
   `config/voice/config.xml`, `config/wifi/configure.xml`).
2. Unauthenticated `GET /api/webserver/SesTokInfo` returns a valid `SesInfo`
   (`SessionID`) and `TokInfo` (`__RequestVerificationToken`); using those
   tokens can access restricted endpoints such as `/api/cradle/status-info`.

**Live verification on this unit [live], 2026-12-17, GET-only, no writes:**

- All 8 listed `/config/...` XML files return HTTP 200 unauthenticated on
  `21.333.01.00.264` (plain config XML; no credentials recorded here).
- Unauthenticated `SesTokInfo` returns fresh session/token values (expected
  Huawei login flow; matches Phase 1 probe).
- Using only those unauthenticated tokens as `Cookie: SessionID=...` +
  `__RequestVerificationToken` header, the following GETs returned 200 response
  XML instead of `125002`/`100003` errors:
  - `api/cradle/status-info` (cradle/connect status)
  - `api/monitoring/status` (LTE/Wi-Fi status)
  - `api/syslog/querylog` (system log list)
  - `api/device/device-feature-switch` (feature switch flags)
  - `api/global/module-switch` (module switch flags, e.g. local update)
- Still rejected with `100003`/`125002` in that token-only session:
  `api/device/information`, `api/security/acls`,
  `api/online-update/configuration`.

Applicability: **confirmed unpatched information disclosure on `.264`**.
Not directly root, but relevant because:
- It leaks device/config/status/log data unauthenticated, and confirms the
  old WebUI auth/token model is still present on `.264`.
- Whether the same token-only session is accepted by **state-changing POST**
  endpoints is not tested (read-only phase). A controlled POST test is the
  highest-value next step; owner approval required because it may mutate
  config or trigger modes.

## 2. `device/mode` telnet/AT toggle (blocked on 21.333)

Sources:

- huawei-lte-api issue #193 (2023): B310s-22 `21.333.01.00.00` returns
  `100002 No support` for `device.mode(ENABLE_TELNET)`, while `21.311.06.03.55`
  works: <https://github.com/Salamek/huawei-lte-api/issues/193>
- huawei-lte-api discussion #165: on working versions this opens an AT
  command interface on port 23, not a root shell:
  <https://github.com/Salamek/huawei-lte-api/discussions/165>
- Arabic unlock guide for 21.300/21.311/21.316 uses
  `POST /api/device/mode` with `<request><mode>2</mode></request>` then AT
  commands (`at^sfm=1`, `at^reset`) for factory/multicast flashing:
  <https://www.salasnetwork.com/2018/06/Unlock-Huawei-B310s-927-And-B310s-22-Without-usb.html>

Cross-reference: **confirmed blocked on `.264`** (Phase 0 live `100002`), same
as community report for `.00`. Would require a downgrade or another vector to
reuse; not a root path as-is.

## 3. `/CGI` `switchMode` debug-mode XML (candidate, mutating)

Sources:

- balong-toolkit docs "Enabling debugging mode":
  <https://github.com/balong-toolkit/docs> — POST XML to
  `http://192.168.8.1/CGI` with `<function>switchMode</function>` and
  `<switchType>1</switchType>`.
- 2018 Chinese guide states the debug/telnet-via-`/CGI` route works on
  `21.316.x`, not on versions above `21.316` (e.g. B310As-852/B315):
  <https://qyyd5g.top/华为B310-B315等机器免拆机-免焊接刷机方法教程>
- 2018 Spanish/Arabic unlock guides use similar debug-mode flows only on older
  firmware.

Cross-reference with static audit:

- `webserver` `.00` binary contains `switchMode`, `<switchType>`,
  `<function>switchMode</function>`, and response templates near
  `/data/coredebug`, so the code path exists in the WebUI server binary.
- Live WebUI JS (`main.js`) still references `switchDebugMode` and
  `switchProjectMode` feature flags, but authenticated
  `GET /html/switchDebugMode.html` and `/html/switchProjectMode.html` return
  404 on `.264`; `/html/logsetting.html` exists (200).
- `/CGI` handler in webserver (`FUN_0001403c`) dispatches CGI requests.

Applicability: **candidate requiring a mutating POST test**; community reports
say this route stopped working after ~21.316, and the HTML page is absent on
`.264`, but the `/CGI` endpoint/templates remain in the `.00` server binary.
Combined with the CVE-2018-7921 token issue, worth a controlled test only after
owner approval (it changes device mode).

## 4. `diagd` diagnostic unlock → telnetd port 8023 (static lead)

No public documentation found for `diagd_cversion_check_passwd` /
`TYPE_CPE_TELNET_SWITCH_NVIM_STRU` / port 8023 telnetd command on B310s-22
(search results were generic Huawei telnet docs). This is a repo-local static
finding (see `recon/phase1-static-audit.md`):

- `diagd` is a UDP diagnostic/unlock daemon (`diagd main: start udp server`).
- On successful `diagd_cversion_check_passwd`/datalock path it writes the
  telnet NVRAM switch and runs
  `busybox telnetd -b <lan-ip> -p 8023 -l sh &`.
- It references `atproxy &`, `diagd_cversion_unlock pwd is not %d`, and
  datalock AT commands.

Applicability: **unverified candidate**. Requires reverse-engineering the
`diagd` UDP request/response protocol and confirming the daemon is reachable
on `.264`; may require a valid unlock password/code. If reachable, this would
give a root shell without flashing.

## 5. `api/diagnosis/ping` / `traceroute` command execution

Sources: none specific to B310s-22; internal static audit finding.

Cross-reference:

- Static `.00` `device` binary runs `ping '%s' ...` and
  `%s -n '%s' -m %d -w %d` through `osa_system`.
- Ping handler validates target length and characters against a strict
  allowlist (`a-zA-Z0-9./-:`); traceroute handler shares the binary/strings but
  its validation path was not fully decompiled. Live WebUI `diagnosis.js`
  exists and uses these endpoints.
- Not tested live because these are POST command-execution endpoints outside
  the read-only phase.

Applicability: **candidate only if allowlist can be bypassed or `.264` differs**;
lower priority than the token-only POST question and `diagd`.

## 6. Modified firmware / Phase 2 notes

Sources:

- 4pda/community modified image `B310s-22_Update_21.333.01.00.00_M_AT_04.10.bin`
  mirrored on Capa9:
  <https://www.capa9.net/temas/colecci%C3%B3n-firmware-huawei-b310.1126290/>
- XDA thread for B310s-22 (2026) shows a user flashing that modified image via
  the **hardware USB boot-pin route**; after flash the unit booted with telnet
  but IMEI became all zeros until restored via unlock tools:
  <https://xdaforums.com/t/huawei-b310s-22-4g-modem.4801398>
- ModFW Kitchen README: V7R11 base includes ADB/telnet, Entware, datalock/unlock
  patches; generic device overlay is needed:
  <https://github.com/Huawei-LTE-routers-mods/huawei_balong_modfw_kitchen>
- Kitchen issue #21 (2025) reports a B310s-22 `21.321` build with an empty
  device overlay (system+app from kitchen) booted to a single white light;
  WebUI-only changes worked:
  <https://github.com/Huawei-LTE-routers-mods/huawei_balong_modfw_kitchen/issues/21>

Applicability for later phases: confirms modified images can give telnet/root,
but hardware USB route carries IMEI/NVRAM-erasure risk (anti-goal); soft route
and a B310s-22-specific overlay are required. No exact `.264` stock image was
found in this research; generic `.00` remains the fallback.

## Candidate ranking after Phase 1 read-only work

1. **CVE-2018-7921 token-only session → POST endpoints (needs approval)** —
   confirmed unauth token acceptance for several GET routes on `.264`; next
   test is whether state-changing endpoints (e.g. device control/feature
   switches) accept the same session. If yes, could enable telnet/debug or
   upload without credentials.
2. **`/CGI` `switchMode` debug XML (needs approval)** — code/template present
   in `.00` webserver, but community reports it was removed/blocked above
   `21.316` and the WebUI page 404s on `.264`; quick controlled POST test.
3. **`diagd` UDP unlock → telnetd:8023 (research)** — strongest static root
   path but needs protocol RE and daemon reachability/password check.
4. **`device` diagnosis command injection (needs approval)** — strict ping
   allowlist; only pursue if traceroute or `.264` validation differs.
5. **Custom signed image via WebUI local update (Phase 2/3)** — still the
   designed main path; requires leaked private key + version spoof + B310s-22
   kitchen overlay.

No source found for exact `21.333.01.00.264` image; no public `diagd` protocol
documentation found.
