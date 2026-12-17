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
  (currently **51 tests pass**; includes a tracked-file device-identifier scan)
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
  gitignored `recon/private/phase1e/`. Follow-up read-only `SesTokInfo` GET
  returned HTTP 200 (the script's immediate post-context check had transiently
  recorded false).

### Phase 1d — `diagd` TEST diagnostic probe (no response)

- Static `.00` handler for type `0x45` (`TEST`) at ELF `0x0f0c` ignores request
  body and returns a fixed 32-byte response (type `0x45`, status `TEST`); no
  password/AT/UNLOCK/NV path.
- Owner-approved single HDLC UDP 1280 frame, one-byte payload `0x45` (5 bytes
  on wire), no retry: **no response within 3 s** (`udp_sent_once=True`,
  `sent_len=5`, `response_len=0`); HTTP reachable before/after, TCP
  `22`/`23`/`5555`/`8023` closed before/after. See
  `recon/phase1d-diagd-test.md`; script/test
  `scripts/phase1/probe_diagd_test.py`, `tests/test_phase1_diagd_test.py`;
  raw under gitignored `recon/private/phase1d/`. Together with Phase 1c type
  `0x40` timeout, protocol parity/reachability on `.264` remains unconfirmed.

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
    XML fields; both ping and traceroute enforce a strict server-side target
    allowlist (traceroute confirmed offline in Phase 1e). Live benign
    `127.0.0.1` traceroute was accepted; the single injection canary got CSRF
    error `125003` and was not retried.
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

Raw Phase 1/1b/1c/1d/1e outputs are gitignored under `recon/private/phase1/`,
`recon/private/phase1b/`, `recon/private/phase1c/`, `recon/private/phase1d/`,
and `recon/private/phase1e/`. The device is reachable and checked debug TCP
ports remain closed.

## Next steps

Next action requires **fresh owner approval for any additional live packet**:

- `diagd`: Phase 1c type `0x40` unlock and Phase 1d type `0x45` (`TEST`) both
  got **no UDP response** from `192.168.8.1:1280`; HTTP stayed reachable and
  debug ports stayed closed. Remaining options: one connected-UDP/ICMP
  port-1280 reachability check (still sends one packet; needs fresh approval),
  obtain exact `.264` binary for comparison, or stop pursuing `diagd`.
- Never use type `0x47` byte 1 == 1 without explicit override — it writes NV
  item `0x0f`. Never read/compute/commit real datalock code/IMEI unless
  explicitly approved and kept in gitignored paths.

Other options (require explicit owner approval for mutating probes):

- **Optional second traceroute injection canary** with the fixed token-rotation
  script: Phase 1e offline analysis found the `.00` handler enforces the strict
  target allowlist (length <=63, `a-zA-Z0-9./-:`, maxhops 1..100, timeout
  2..10) before `%s -n '%s' -m %d -w %d`. Live benign `127.0.0.1` POST was
  accepted (HTTP 200 `<response>OK</response>`, result detail
  `traceroute: can't find interface`); the single canary `127.0.0.1;id` got
  `125003` (`ERROR_WRONG_SESSION_TOKEN`, stale token from unfixed helper, not
  validation) and was not retried. Script now rotates token headers; fresh
  approval would be needed for one properly-authenticated canary, or treat the
  lead as low-value.
- **Phase 2 custom image build**: acquire leaked signing keypair /
  `make_pkg_secure_1.3`, build `qhuaweiflash`, add B310s-22 overlay (non-empty),
  stage generic `.00` source as rollback, then verify WebUI/multicast flashing.

## Hard rules for the next session

- Do **not** send any state-changing HTTP request, upload, reboot, restore,
  NVRAM write, or firmware flash without explicit owner approval in that
  session. Read `recon/phase1-summary.md` and list the exact request + rollback
  before asking.
- Do **not** re-run `scripts/phase1/probe_token_post.py`,
  `scripts/phase1/probe_cgi_switchmode.py`,
  `scripts/phase1/probe_diagd_unlock.py`,
  `scripts/phase1/probe_diagd_test.py`, or
  `scripts/phase1/probe_traceroute.py` unless approved — they mutate/send
  live traffic. `scripts/phase0/device_snapshot.py` also triggers a config
  backup action.
- Do **not** print secrets/tokens/IMEI/serial/MAC or copy them into tracked
  files. Raw data stays in gitignored dirs.
- Run the full test suite after changes; after staging new files, the
  identifier-scan test checks tracked files.
- Keep notes consistent: update `recon/phase1-summary.md` (and spec status when
  appropriate) after any new confirmed `[live]` result.
