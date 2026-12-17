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
`recon/phase1b-cgi-switchmode.md`). Remaining static leads need offline
protocol reverse-engineering and/or a separately approved diagnosis test
before they can be ruled in or out.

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
- **Static candidates not yet tested live**:
  - `diagd` UDP unlock path that can start `telnetd -p 8023 -l sh` (gated by a
    datalock/password check; protocol undocumented publicly).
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

1. Deeper `diagd` protocol RE offline (no device writes) and/or a controlled
   benign `api/diagnosis/traceroute` test (`127.0.0.1` with allowlisted input,
   then a single injection canary) after separate approval.

If the owner prefers not to mutate stock state: skip to **Phase 2 (custom
image build)** instead — needs the leaked signing keypair, `qhuaweiflash`, a
B310s-22 overlay (kitchen issue #21 warns empty overlay fail-boots), and
staging the generic `.00` image as rollback.

## Verification

- Phase 1 scripts and tests committed; raw data and firmware remain gitignored.
- Phase 1 notes contain no secrets/IMEI/serial/MAC/token values; a test scans
  tracked files against local `secrets/device-secrets.md` identifiers. (A
  pre-existing Phase 0 script/plan leak was also removed in this branch; old
  commits still contain it if history is ever pushed.)
