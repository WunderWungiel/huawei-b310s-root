# Phase 1 summary — soft root attempt (read-only phase)

Date: 2026-12-17. Device left untouched by this phase: only read-only GETs
(plus the normal login POST) were sent. No config writes, no upload, no
reboot, no NVRAM changes.

## Status

**Phase 1 read-only work complete. No confirmed root vector was found using
read-only methods.** One confirmed authentication/information-disclosure
issue (CVE-2018-7921 family) remains live on `.264`. Phase 1b step 1
(owner-approved token-only POST to `api/device/mode`) is complete and
**failed** (`100003`, no state change; see `recon/phase1b-token-post.md`).
Phase 1b step 2 (owner-approved `POST /CGI` `switchMode`) is also complete
and **failed** (HTTP 404, no state change; see
`recon/phase1b-cgi-switchmode.md`). Offline reverse-engineering of the `diagd`
UDP unlock protocol from the generic `.00` binary is now complete (no device
interaction; `recon/phase1-diagd-protocol.md`); a controlled live test or
Phase 2 needs separate owner approval.

## Completed

1. **Static audit** (`recon/phase1-static-audit.md`, script
   `scripts/phase1/static_audit.py`): webserver route/handler table, `osa_system`
   call site, `input_event`, plus `device` diagnosis shell commands and `diagd`
   telnetd-port-8023 launch.
2. **Live read-only probes** (`recon/phase1-live-probes.md`, script
   `scripts/phase1/probe_readonly.py`): authenticated + unauthenticated +
   token-only GET sweep of syslog/ACL/diagnosis/status/info/token endpoints,
   CVE-2018-7921 config XML and token-only routes, and hidden WebUI page GETs;
   raw responses gitignored under `recon/private/phase1/`. The script disables
   redirect following and parses Huawei `<error><code>` XML separately from
   API data.
3. **Research** (`recon/phase1-research.md`): CVE-2018-7921, blocked
   `device/mode` on 21.333, `/CGI` `switchMode` debug XML, modified firmware
   and ModFW Kitchen notes, plus live cross-checks.
4. **Offline `diagd` protocol RE** (`recon/phase1-diagd-protocol.md`; offline
   framing/request helpers in `scripts/phase1/diagd_protocol.py`, tests in
   `tests/test_phase1_diagd_protocol.py`): UDP 1280 on `0.0.0.0`, HDLC/PPP
   FCS-16 framing, 9-entry command table, unlock types `0x40`/`0x47` requiring
   an 8-char `AT^DATALOCK` password, and `telnetd -b <lan-ip> -p 8023 -l sh &`
   launch on success. Type `0x47` byte 1 == 1 additionally writes NV item
   `0x0f` (persistent NVRAM write) — flagged as conflict with project NVRAM
   rule.

## Key findings

- **CVE-2018-7921 confirmed still present on `21.333.01.00.264`**:
  - 8 unauthenticated `/config/...` XML files return 200.
  - Unauthenticated `/api/webserver/SesTokInfo` returns tokens.
  - Using only those tokens, GETs to `api/cradle/status-info`,
    `api/monitoring/status`, `api/syslog/querylog`,
    `api/device/device-feature-switch`, `api/global/module-switch` return data
    instead of auth errors.
  - Still no direct command/root surface via read-only GETs. Token-only POST
    to `api/device/mode` (mode 2) was tested in Phase 1b and rejected with
    `100003`, with no state change; other POST endpoints remain untested.
- `api/security/acls` is unsupported via the plain GET route (`100002`) and
  `device/mode` remains `100002 No support` (Phase 0), matching community
  reports for 21.333+.
- **Static leads not yet tested live**:
  - `diagd` UDP unlock protocol now reconstructed offline from `.00`
    (`recon/phase1-diagd-protocol.md`): HDLC-framed UDP 1280 unlock types
    `0x40`/`0x47` with 8-char datalock password; success starts
    `telnetd -b <lan-ip> -p 8023 -l sh &`. Reachability/`.264` parity
    unverified; type `0x47` byte 1 == 1 writes NV item `0x0f` (NVRAM).
  - `/CGI` `switchMode` debug XML present in `.00` webserver; WebUI page 404s
    on `.264`; community says debug-mode route stopped working after ~21.316.
  - `device` ping/traceroute constructs shell commands from XML fields; ping
    has a strict target allowlist, traceroute validation not fully confirmed.
- **Known caveats**: static analysis used generic `.00` binaries, not exact
  `.264`; exact `.264` image and leaked signing keypair are still unavailable.

## Proposed next step — approval gate

### Phase 1b step 1 — done (failed)

Token-only `POST /api/device/mode` with tokens from unauth `SesTokInfo` was
approved and executed (`scripts/phase1/probe_token_post.py`). Result: HTTP
200 XML error `100003`, port 23 stayed closed, no rollback was needed, and
authenticated snapshots before/after showed no changed fields. See
`recon/phase1b-token-post.md`. Raw output is gitignored under
`recon/private/phase1b/`.

### Phase 1b step 2 — done (failed)

Owner-approved `POST /CGI` with the documented `sw_debug_mode.xml`
(`<function>switchMode</function>`, `<switchType>1</switchType>`) was executed
with `scripts/phase1/probe_cgi_switchmode.py`. Result: HTTP **404** with empty
body; device stayed reachable, no reboot/boot-time change, ports
`22`/`23`/`5555`/`8023` remained closed, and authenticated snapshots showed no
changed fields. No further mutating request was sent. See
`recon/phase1b-cgi-switchmode.md`; raw output is gitignored under
`recon/private/phase1b/`.

### Remaining probes requiring separate owner approval

1. Controlled `diagd` live probe (details/proposal in
   `recon/phase1-diagd-protocol.md`): first a single type `0x40` HDLC UDP
   packet with a deliberately invalid 8-char password to confirm UDP 1280
   reachability and `Fail` response; then, only with owner-approved real
   datalock code, type `0x40` for root telnetd on 8023. Avoid type `0x47`
   byte 1 == 1 (NV item `0x0f` write). And/or a controlled benign
   `api/diagnosis/traceroute` test after separate approval.

If the owner prefers not to mutate stock state: skip to **Phase 2 (custom
image build)** instead — needs the leaked signing keypair, `qhuaweiflash`, a
B310s-22 overlay (kitchen issue #21 warns empty overlay fail-boots), and
staging the generic `.00` image as rollback.

## Verification

- Phase 1 scripts and tests committed; raw data and firmware remain gitignored.
- Offline `diagd` protocol framing/request tests added; full suite passes
  (**30 tests**).
- Phase 1 notes contain no secrets/IMEI/serial/MAC/token values; a test scans
  tracked files against local `secrets/device-secrets.md` identifiers. (A
  pre-existing Phase 0 script/plan leak was also removed in this branch; old
  commits still contain it if history is ever pushed.)
