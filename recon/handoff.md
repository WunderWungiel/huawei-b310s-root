# Handoff — Huawei B310s-22 custom root project

Date: 2026-12-17. Branch: `main` (see `git log` for latest commit).
Read this first, then `recon/phase1-summary.md` and the design spec:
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
  (currently **36 tests pass**; includes a tracked-file device-identifier scan)
- Device: `http://192.168.8.1`, FW `21.333.01.00.264`,
  WebUI `17.100.09.00.03`, reachable.
- Local secrets/config (gitignored, do not echo into transcripts or commit):
  `secrets/router.env`, `secrets/device-secrets.md`,
  `secrets/device-snapshot.json`, `secrets/webui-config-backup.bak`.
- Gitignored directories: `secrets/`, `firmware/`, `recon/private/`, `.venv/`,
  `.superpowers/`.

## Current state (completed)

### Phase 1 offline follow-up — `diagd` UDP protocol (RE + one approved probe)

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
- `.264` parity/reachability of `diagd` on UDP 1280 remains unconfirmed;
  possible causes: daemon absent/not running on Play `.264`, different port/
  revision, LAN UDP filter, or lost reply. Any further packet needs separate
  owner approval.

### Phase 0 — safety net / offline recon

- WebUI config backup works via `api/device/control` Control=3 -> `/nvram.bak`.
- Local WebUI update exists and is enabled (`localupdate_enabled=1`,
  `api/filemanager/upload` exists; upload not attempted).
- Generic EU `B310s-22` image `21.333.01.00.00` acquired and unpacked under
  `firmware/unpacked/` (`app/bin/webserver`, `app/bin/device`, `app/bin/diagd`,
  etc.). It is **not** the exact installed `.264` image.
- Image public-key hash matches leaked key id `778a8d17…`.
- **Missing for Phase 2:** exact `.264` image, leaked signing private key /
  `make_pkg_secure_1.3`, built `qhuaweiflash` (Qt GUI cloned, not built), and a
  B310s-22 overlay for `huawei_balong_modfw_kitchen` (issue #21 warns an empty
  overlay fail-boots).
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
    XML fields; ping has a strict allowlist, traceroute validation not fully
    confirmed.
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

Raw Phase 1/1b/1c outputs are gitignored under `recon/private/phase1/`,
`recon/private/phase1b/`, and `recon/private/phase1c/`. The device is reachable
and checked debug TCP ports remain closed.

## Next steps

Next action requires **fresh owner approval for any additional live packet**:

- `diagd` offline RE is done and the single approved type `0x40` invalid-password
  probe got **no response** (`recon/phase1c-diagd-probe.md`). Options:
  - one follow-up diagnostic packet (e.g., type `0x45` `TEST`, no AT/NV path)
    to see whether any valid HDLC frame reaches a handler; or
  - a connected-UDP/ICMP port-1280 reachability check (still sends one packet);
  - obtain exact `.264` binary for comparison, or drop `diagd` and proceed to
    Phase 2.
- Never use type `0x47` byte 1 == 1 without explicit override — it writes NV
  item `0x0f`. Never read/compute/commit real datalock code/IMEI unless
  explicitly approved and kept in gitignored paths.

Other options (require explicit owner approval for mutating probes):

- **Controlled `api/diagnosis/traceroute` test** (`127.0.0.1` allowlisted input
  first, then at most one injection canary) only if offline analysis shows the
  validation is worth testing; check `device` binary
  (`osa_system`/`system`,
  `%s -n '%s' -m %d -w %d`, allowlist
  `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./-:`).
- **Phase 2 custom image build**: acquire leaked signing keypair /
  `make_pkg_secure_1.3`, build `qhuaweiflash`, add B310s-22 overlay (non-empty),
  stage generic `.00` source as rollback, then verify WebUI/multicast flashing.

## Hard rules for the next session

- Do **not** send any state-changing HTTP request, upload, reboot, restore,
  NVRAM write, or firmware flash without explicit owner approval in that
  session. Read `recon/phase1-summary.md` and list the exact request + rollback
  before asking.
- Do **not** re-run `scripts/phase1/probe_token_post.py`,
  `scripts/phase1/probe_cgi_switchmode.py`, or
  `scripts/phase1/probe_diagd_unlock.py` unless approved — they mutate/send
  live traffic. `scripts/phase0/device_snapshot.py` also triggers a config
  backup action.
- Do **not** print secrets/tokens/IMEI/serial/MAC or copy them into tracked
  files. Raw data stays in gitignored dirs.
- Run the full test suite after changes; after staging new files, the
  identifier-scan test checks tracked files.
- Keep notes consistent: update `recon/phase1-summary.md` (and spec status when
  appropriate) after any new confirmed `[live]` result.
