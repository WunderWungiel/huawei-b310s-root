# Phase 1 summary — soft root attempt (read-only phase)

Date: 2026-12-17. Device left untouched by this phase: only read-only GETs
(plus the normal login POST) were sent. No config writes, no upload, no
reboot, no NVRAM changes.

## Status

**Phase 1 read-only work complete. No confirmed root vector was found using
read-only methods.** One confirmed authentication/information-disclosure
issue (CVE-2018-7921 family) remains live on `.264`, and two static code paths
need a controlled mutating test or protocol reverse-engineering before they
can be ruled in or out.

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
  - Still no direct command/root surface via read-only GETs; POST behavior is
    not tested.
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

Testing whether the CVE-2018-7921 token-only session is accepted by
state-changing POST endpoints requires **owner approval** before execution.
The lowest-risk useful probes, in order:

1. **Token-only POST to `/api/device/mode`** (mode enable telnet/AT) with
   tokens from unauth `SesTokInfo`:
   - Request body: `<request><mode>2</mode></request>` (same as Phase 0's
     documented blocked API; authenticated call already returns `100002` with
     no effect).
   - Check: response XML; after request, TCP-connect probe to `192.168.8.1:23`
     only (no login); then disable via mode `0` if it opened.
   - Stop/rollback: if device disconnects or any state changes, power-cycle;
     re-read config/status via normal login and compare with Phase 0 backup;
     do not touch NVRAM/IMEI.
2. **`POST /CGI` with `sw_debug_mode.xml`** (`<function>switchMode</function>`,
   `<switchType>1</switchType>`) because the templates remain in `.00`
   webserver; check if it reboots/changes mode or opens debug/telnet. Stop on
   loss of LAN, power-cycle if needed, re-check status/config. This is
   riskier (community says it may no longer work on 21.333+), so only after
   step 1 or if step 1 is inconclusive.
3. **Only if 1–2 fail**: deeper `diagd` protocol RE offline (no device writes)
   and/or a controlled benign `api/diagnosis/traceroute` test (`127.0.0.1`
   with allowlisted input, then a single injection canary) after separate
   approval.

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
