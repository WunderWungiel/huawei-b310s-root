# Handoff — Huawei B310s-22 custom root project

Date: 2026-12-17. Branch: `main` (clean at commit `e433b02`).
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
  (currently **19 tests pass**; includes a tracked-file device-identifier scan)
- Device: `http://192.168.8.1`, FW `21.333.01.00.264`,
  WebUI `17.100.09.00.03`, reachable.
- Local secrets/config (gitignored, do not echo into transcripts or commit):
  `secrets/router.env`, `secrets/device-secrets.md`,
  `secrets/device-snapshot.json`, `secrets/webui-config-backup.bak`.
- Gitignored directories: `secrets/`, `firmware/`, `recon/private/`, `.venv/`,
  `.superpowers/`.

## Current state (completed)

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

Raw Phase 1/1b outputs are gitignored under `recon/private/phase1/` and
`recon/private/phase1b/`. The device is currently in its pre-probe state and
reachable.

## Next steps

Recommended **offline first (no device writes/approval needed)**:

- **Reverse-engineer `diagd` UDP protocol** from
  `firmware/unpacked/app/bin/diagd` (14 KB): find UDP port/bind address,
  request/response format, password/datalock check, and exact unlock flow that
  writes the telnet switch and launches `telnetd -p 8023 -l sh`. Produce a
  sanitized report under `recon/`. Then decide whether a controlled live test
  needs owner approval. Remember static binary is `.00`, live device `.264`.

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
- Do **not** re-run `scripts/phase1/probe_token_post.py` or
  `scripts/phase1/probe_cgi_switchmode.py` unless approved — they mutate.
  `scripts/phase0/device_snapshot.py` also triggers a config backup action.
- Do **not** print secrets/tokens/IMEI/serial/MAC or copy them into tracked
  files. Raw data stays in gitignored dirs.
- Run the full test suite after changes; after staging new files, the
  identifier-scan test checks tracked files.
- Keep notes consistent: update `recon/phase1-summary.md` (and spec status when
  appropriate) after any new confirmed `[live]` result.
