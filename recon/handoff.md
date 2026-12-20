# Handoff — Huawei B310s-22 custom root project

Date: 2026-12-20. Phase 3 live-flash commit: `16ea2cd`
(`feat: complete Phase 3 live flash with corrected _CPE signing`).
Read this first, then `recon/phase2-summary.md`, `recon/phase1-summary.md`
and the design spec:
`docs/superpowers/specs/2026-12-17-huawei-b310s-custom-firmware-design.md`.

## Goal and owner preferences

- Personal Huawei B310s-22 (Play firmware) — replace stock experience with
  persistent LAN root + Entware/opkg while keeping the device usable and LTE/Wi-Fi
  intact where possible.
- Prefer **no case opening / USB soldering**; hardware flashing only as an
  explicitly re-approved last resort.
- Device is old and privately owned ("expendable-ish"), exploits welcome, but:
  - **Never modify NVRAM/IMEI/RF calibration.**
  - Before any flash, stage and verify a stock rollback path.
  - LTE currently reports `NO SERVICE` (pre-existing; keep working on it as feasible).
- **Never commit secrets, device identifiers, raw API dumps, or firmware.**
  Keep tracked notes sanitized; raw output goes under gitignored paths.

## Environment

- Repo: `/home/wunderwungiel/Projects/huawei`
- Python: use `.venv/bin/python`
- Test command: `.venv/bin/python -m unittest discover -s tests -v`
  (currently **121 tests pass**; includes a tracked-file device-identifier scan)
- Device: `http://192.168.8.1`, running the custom rooted image (reports
  `SoftwareVersion` `21.333.01.00.00` from the generic `.00` payload;
  partition headers spoofed to `21.333.01.00.264`), WebUI `17.100.09.00.03`,
  reachable. TCP 23 telnet root is active; hostname `huawei-b310`. Router has
  no default route currently and LTE remains `NO SERVICE`.
- Local secrets/config (gitignored, do not echo into transcripts or commit):
  `secrets/router.env`, `secrets/device-secrets.md`,
  `secrets/device-snapshot.json`, `secrets/webui-config-backup.bak`.
- Gitignored directories: `secrets/`, `firmware/`, `recon/private/`, `.venv/`,
  `.superpowers/`.

## Current state (completed)

### Phase 3 — live flash succeeded (attempt 2), root active

- **Live attempt 1 (2026-12-20, owner-approved):** failed cleanly
  (`OnlineUpdateStatus=70`, device stayed stock `.264`). Root cause found
  offline: image was signed with wrong WebUI version suffix `_MRE5` instead of
  the B310s-22 `_CPE`. See `recon/phase3-live-attempt-1.md`.
- **Live attempt 2 (2026-12-20, owner-approved):** rebuilt/re-signed custom
  and rollback images with `_CPE`; one authenticated WebUI local-update
  `POST /api/filemanager/upload` returned HTTP 200 `<response>OK</response>`;
  status `60` -> reboot/offline -> returned at t+196.9 s with
  `OnlineUpdateStatus=90` (successful). Device now reports `SoftwareVersion`
  `21.333.01.00.00` (generic `.00` payload; partition headers remain spoofed
  `:BV7R11C:21.333.01.00.264`), WebUI `17.100.09.00.03`.
- **Post-flash verified:** TCP 23 open, telnet login prompt `huawei-b310`,
  kitchen default root password works, `id` = `uid=0(root)`,
  `/proc/sys/kernel/hostname` = `huawei-b310`, `/system/etc/sysctl.conf`
  sets it; `/system/bin/entware`, `busybox`, `curl`, `dnsmasq`, `openvpn`,
  `stubby`, `/system/xbin/atc` present; `entware` reports "not installed"
  (bootstrap present; needs internet for `entware install`; router currently
  has no default route and LTE is `NO SERVICE`). Identity fields
  match baseline; SIM/LTE `NO SERVICE` unchanged; LAN/Wi-Fi work (host on
  Wi-Fi) with `WifiCountry` changed `PL` -> `ALL` (generic base default;
  recorded, not changed back). No NVRAM write or rollback performed. See
  `recon/phase3-live-attempt-2.md`; raw gitignored under
  `recon/private/phase3/`.
- Offline rollback staging and the flash/rollback runbook are complete:
  `scripts/phase3/stage_rollback.py` (tests
  `tests/test_phase3_stage_rollback.py`), `recon/phase3-runbook.md` (tests
  `tests/test_phase3_runbook.py`), and `recon/phase3-staging.md`.
- Staged gitignored rollback artifacts under `firmware/rollback/phase3/`:
  preserved stock `.00` copy `B310s-22_UPDATE_21.333.01.00.00.BIN` (70,731,220
  bytes, SHA-256 `e4a2b471…a299`); preferred `.264`-versioned stock rollback
  `B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN` (70,731,220 bytes, SHA-256
  `90e90530…03e949a`, key hash `778a8d17…`); `manifest.json` and both
  `balong_flash -m` logs (`FW_WEBUI`, 11 partitions, versions `.00`/`.264`).
  Derivation changes only header version/signature; all 11 rollback partition
  payloads are byte-identical to stock after signature stripping.
- Offline verification command:
  `.venv/bin/python scripts/phase3/stage_rollback.py --verify` -> PASS.
- **Live-flash gate remains closed for any further flash/rollback:** attempt 2
  succeeded with fresh in-session owner approval. Any future flash, rollback,
  or restore needs fresh approval using the runbook's approval request
  template.

### Phase 2 — custom image build (offline complete)

- Build pipeline, B310s-22 overlay, signing, and offline validation are in
  `scripts/phase2/` with tests `tests/test_phase2_*.py`; provenance is in
  `recon/phase2-acquisition.md` and build facts in
  `recon/phase2-summary.md`.
- Output (gitignored):
  `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN`, size
  75,614,500 bytes, SHA-256
  `2281f0cc9ebb9a799ed46b8fee1e978fee7b680786163720b1e29c3817940773`;
  manifest and `balong_flash -m` log live alongside it. Re-signed with
  corrected `_CPE` WebUI version after attempt 1.
- Pipeline: kitchen `v7r11` + tracked B310 overlay -> `System`/`APP`/`WEBUI`
  cpios; `sign -r` stock `.00` BIN; replace only those three partitions; set
  all header version strings to `:BV7R11C:21.333.01.00.264`; re-sign with
  `make_pkg_secure_v1_3` (`-sv 1.3 -i WEBUI:WEBUI_17.100.09.00.03_CPE`);
  validate 11-partition set, CRCs, key hash `778A8D17…`, target sizes, and
  byte-identical non-target partitions after stripping signatures.
- `balong_flash -m` reports `FW_WEBUI`, signature 3222 bytes, key hash
  `778A8D17…`, version `21.333.01.00.264`, 11 partitions; built APP cpio
  contains the restored stock B310 `led` and no `led_hijack`.
- **Live-flash gate:** no live upload, reboot, or flash was done in Phase 2
  itself; Phase 3 attempts 1 (failed cleanly) and 2 (succeeded) are recorded
  above. Phase 2 output was re-signed with `_CPE` before successful attempt 2.

### Phase 1 offline follow-up — `diagd` UDP protocol (RE + three approved probes)

- Reverse-engineered `diagd` from the unpacked `.00` binary:
  `recon/phase1-diagd-protocol.md`; offline frame/request helpers in
  `scripts/phase1/diagd_protocol.py`, tests in
  `tests/test_phase1_diagd_protocol.py`.
- Key points: UDP `0.0.0.0:1280`, HDLC/PPP FCS-16 framing, 9-command table,
  unlock types `0x40`/`0x47` with 8-char `AT^DATALOCK` password (at offset
  `0x0b`), success launches `busybox telnetd -b <lan-ip> -p 8023 -l sh &`.
  Type `0x47` with byte 1 == 1 writes **NV item `0x0f`** (persistent NVRAM,
  conflicts with no-NVRAM-write rule); type `0x40` avoids `NV_Write`.
- **Phase 1c owner-approved probe done (no response):** sent one 25-byte
  HDLC UDP datagram to `192.168.8.1:1280`, type `0x40`, subcmd 0, invalid
  placeholder password `ZZZZZZZZ`, no retry, no NV path; waited 3 s — no UDP
  response. HTTP remained reachable; TCP `22`/`23`/`5555`/`8023` stayed
  closed. See `recon/phase1c-diagd-probe.md`; script/test
  `scripts/phase1/probe_diagd_unlock.py`,
  `tests/test_phase1_diagd_probe.py`; raw gitignored under
  `recon/private/phase1c/`.
- **Phase 1d owner-approved TEST probe done (no response):** static `.00`
  handler for type `0x45` (`TEST`, ELF `0x0f0c`) ignores request body and
  returns a fixed 32-byte response (type `0x45`, status `TEST`); no
  password/AT/UNLOCK/NV path. Sent one 5-byte HDLC UDP 1280 frame with
  one-byte payload `0x45`, no retry; waited 3 s — no response. HTTP remained
  reachable; TCP `22`/`23`/`5555`/`8023` stayed closed. See
  `recon/phase1d-diagd-test.md`; script/test
  `scripts/phase1/probe_diagd_test.py`, `tests/test_phase1_diagd_test.py`;
  raw gitignored under `recon/private/phase1d/`.
- **Phase 1f connected-UDP reachability probe done (2026-12-20, approved):**
  one connected-UDP HDLC `0x45` (`TEST`) frame to `192.168.8.1:1280` timed out
  with no UDP response and no ICMP port-unreachable; HTTP reachable and TCP
  `22`/`23`/`5555`/`8023` closed before/after. Script/test
  `scripts/phase1/probe_diagd_reachability.py`,
  `tests/test_phase1_diagd_reachability.py`; note
  `recon/phase1f-diagd-reachability.md`; raw gitignored under
  `recon/private/phase1f/`.
- `.264` parity/reachability of `diagd` on UDP 1280 remains unconfirmed:
  valid HDLC frame types (unlock `0x40` and `TEST` `0x45`) both timed out,
  and connected-UDP `0x45` saw neither a response nor ICMP port-unreachable.
  Possible causes: daemon absent/not running on Play `.264`, different port/
  revision, or a LAN/device filter dropping UDP/ICMP. Exact `.264` image is
  unavailable, so this lead is stalled; any further packet needs separate
  owner approval.

### Phase 1e — controlled traceroute test (offline analysis + live result)

- Offline decompilation of `.00` `device` `traceroute` handler (route pointer
  `0x1d82d` -> ELF `0x1d82c`): parses `target`/`maxhops`/`timeout`, enforces
  strict server-side target allowlist (`a-zA-Z0-9./-:`, length <=0x3f,
  `osa_str_check_postbodyEX`), maxhops 1..100, timeout 2..10, then builds
  `%s -n '%s' -m %d -w %d` and spawns a worker thread; target is inside single
  quotes. No allowlist bypass found offline. See `recon/phase1e-traceroute.md`.
- Owner-approved live `POST api/diagnosis/traceroute` with authenticated
  session: benign `127.0.0.1` accepted (HTTP 200 XML 65 bytes
  `<response>OK</response>`); `tracerouteresult` then showed `result=0`,
  `resultdetail=traceroute: can't find interface` (command executed path, UI
  failed status). Single canary `127.0.0.1;id` was rejected with API error
  `125003` (`ERROR_WRONG_SESSION_TOKEN`) because the first raw POST did not
  carry forward the rotated CSRF token; rejected at token layer, not handler
  validation. Canary was not retried (approval capped at one). Script
  `scripts/phase1/probe_traceroute.py` now rotates token response headers and
  is covered by `tests/test_phase1_traceroute_probe.py`; raw outputs under
  gitignored `recon/private/phase1e/`.
- **Phase 1e retry done (2026-12-20, approved):** benign `127.0.0.1` accepted
  again (result detail `traceroute: can't find interface`); canary
  `127.0.0.1;id` with rotated token returned HTTP 200 API error `100005`
  (`ERROR_FORMAT_ERROR`), no new trace ran, HTTP reachable after. Traceroute
  injection lead closed.

### Phase 0 — safety net / offline recon

- WebUI config backup works via `api/device/control` Control=3 -> `/nvram.bak`.
- Local WebUI update exists and is enabled (`localupdate_enabled=1`,
  `api/filemanager/upload` exists; upload not attempted).
- Generic EU `B310s-22` image `21.333.01.00.00` acquired and unpacked under
  `firmware/unpacked/` (`app/bin/webserver`, `app/bin/device`, `app/bin/diagd`,
  etc.). It is **not** the exact installed `.264` image.
- Image public-key hash matches leaked key id `778a8d17…`.
- **Phase 2 prerequisites:** exact `.264` image remains unavailable (generic
  EU `.00` fallback used); leaked signing keypair / `make_pkg_secure_1.3`
  acquired under gitignored `firmware/`, `qhuaweiflash` built locally, and the
  B310s-22 kitchen overlay plus offline build pipeline are tracked under
  `scripts/phase2/` (see `recon/phase2-summary.md`,
  `recon/phase2-acquisition.md`).
- Details: `recon/phase0-summary.md`, `recon/phase0-*.md`,
  `scripts/phase0/`.

### Phase 1 — read-only findings

- Confirmed live on `.264`: CVE-2018-7921 family:
  - 8 unauthenticated `/config/...` XML files return 200.
  - Unauthenticated `GET /api/webserver/SesTokInfo` returns valid
    `SesInfo`/`TokInfo`.
  - Token-only GETs work for `api/cradle/status-info`,
    `api/monitoring/status`, `api/syslog/querylog`,
    `api/device/device-feature-switch`, `api/global/module-switch`.
  - No read-only GC/root surface found; `api/device/mode` returns `100002`
    (documented as unsupported on 21.333+); `api/security/acls` returns
    `100002` via plain GET.
- Static leads in generic `.00` binaries:
  - `diagd` UDP unlock path that can start
    `busybox telnetd -b <lan-ip> -p 8023 -l sh &`; gated by
    `diagd_cversion_check_passwd` / datalock; also strings
    `TYPE_CPE_TELNET_SWITCH_NVIM_STRU`, `diagd_cversion_unlock pwd is not %d`,
    `atproxy &`.
  - `/CGI` `switchMode` debug XML in `.00` webserver; hidden WebUI pages 404
    live.
  - `device` binary diagnosis ping/traceroute construct shell commands from
    XML fields; both ping and traceroute enforce a strict server-side target
    allowlist (traceroute confirmed offline in Phase 1e). Live benign
    `127.0.0.1` traceroute was accepted; the first injection canary got CSRF
    error `125003`, and the 2026-12-20 refreshed-token retry returned `100005`
    (`ERROR_FORMAT_ERROR`) with no new trace run — lead closed.
- Details: `recon/phase1-summary.md`, `recon/phase1-static-audit.md`,
  `recon/phase1-live-probes.md`, `recon/phase1-research.md`,
  `scripts/phase1/`.

### Phase 1b — owner-approved live mutation probes (both failed cleanly)

1. **Token-only `POST api/device/mode`** with
   `<request><mode>2</mode></request>` using unauth `SesTokInfo` tokens:
   HTTP 200 XML error **`100003`**, port 23 stayed closed, no rollback needed,
   authenticated snapshots unchanged.
   - Script/test: `scripts/phase1/probe_token_post.py`,
     `tests/test_phase1_token_post.py`
   - Note: `recon/phase1b-token-post.md`
2. **`POST /CGI` with documented `switchMode` XML**
   (`<function>switchMode</function>`, `<switchType>1</switchType>`):
   HTTP **404**, empty body; device stayed reachable, `boot_time` unchanged,
   ports `22`/`23`/`5555`/`8023` closed before/after, snapshots unchanged.
   No extra mutating request sent.
   - Script/test: `scripts/phase1/probe_cgi_switchmode.py`,
     `tests/test_phase1_cgi_switchmode.py`
   - Note: `recon/phase1b-cgi-switchmode.md`

Raw Phase 1/1b/1c/1d/1e/1f outputs are gitignored under
`recon/private/phase1/`, `recon/private/phase1b/`, `recon/private/phase1c/`,
`recon/private/phase1d/`, `recon/private/phase1e/`, and
`recon/private/phase1f/`. The device is reachable and checked debug TCP ports
remain closed.

## Next steps

**Next action: Phase 4 — harden, extend, document** — Phase 3 live attempt 2
succeeded; the device runs the custom rooted image with telnet root on TCP 23
(hostname `huawei-b310`, kitchen tools present; `SoftwareVersion` reports
`21.333.01.00.00` from the generic `.00` payload). Suggested next steps:
change the public kitchen default telnet password, install Entware/opkg
(`entware install` needs internet; router has no default route and LTE is
still `NO SERVICE`), verify/decide whether to restore `WifiCountry` from
`ALL` to `PL`, and document Phase 4.
Any future live flash/rollback/restore still needs fresh explicit owner
approval; no hardware route without fresh approval. See
`recon/phase3-live-attempt-2.md`.

Phase 1 follow-ups are complete/stalled:

- Traceroute canary retry returned `100005` (`ERROR_FORMAT_ERROR`) with no new
  trace run — lead closed.
- `diagd` connected-UDP reachability check timed out with no ICMP
  port-unreachable — lead stalled; exact `.264` image unavailable.
- Exact `.264` image/binaries remain unobtainable, so no offline `.264`
  comparison is possible.

**Hard reminder:** Never use `diagd` type `0x47` byte 1 == 1 without explicit
override — it writes NV item `0x0f`. Never read/compute/commit real datalock
code/IMEI unless explicitly approved and kept in gitignored paths.

## Hard rules for the next session

- Do **not** send any state-changing HTTP request, upload, reboot, restore,
  NVRAM write, or firmware flash without explicit owner approval in that
  session. Phase 3 live attempt 2 succeeded; any further flash, rollback, or
  restore needs fresh approval. Read `recon/phase1-summary.md` and list the
  exact request + rollback before asking.
- Do **not** re-run `scripts/phase1/probe_token_post.py`,
  `scripts/phase1/probe_cgi_switchmode.py`,
  `scripts/phase1/probe_diagd_unlock.py`,
  `scripts/phase1/probe_diagd_test.py`,
  `scripts/phase1/probe_diagd_reachability.py`, or
  `scripts/phase1/probe_traceroute.py` unless approved — they mutate/send
  live traffic. `scripts/phase0/device_snapshot.py` also triggers a config
  backup action.
- Do **not** print secrets/tokens/IMEI/serial/MAC or copy them into tracked
  files. Raw data stays in gitignored dirs.
- Run the full test suite after changes; after staging new files, the
  identifier-scan test checks tracked files.
- Keep notes consistent: update `recon/phase1-summary.md` (and spec status when
  appropriate) after any new confirmed `[live]` result.
