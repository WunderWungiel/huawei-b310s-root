# Huawei B310s-22 Phase 1 (Soft Root Attempt) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Audit the unpacked firmware binaries and the live WebUI API read-only to identify a working soft-root vector (telnet/ADB/shell/filesystem write) on firmware `21.333.01.00.264`, without mutating device state.

**Architecture:** A Python static-audit script inspects `firmware/unpacked/app/bin/webserver` (and related binaries) for endpoint strings, dangerous imports, and `input_event`/CGI handlers; a separate read-only live probe script exercises GET endpoints authenticated and unauthenticated and stores raw responses under gitignored `recon/private/phase1/`. Web/community research and the synthesized findings go into tracked notes under `recon/`.

**Tech Stack:** Python 3.14 (`.venv` with `requests`, `huawei-lte-api`), `strings`/`readelf`/`objdump`, Ghidra headless (if useful), existing `scripts/phase0` conventions.

**Spec:** `docs/superpowers/specs/2026-12-17-huawei-b310s-custom-firmware-design.md`

## Global Constraints

- No device-mutating operations in this plan: no firmware upload, no config restore, no reboot, no NVRAM write, no endpoint that changes configuration. HTTP probes are GET-only (plus the normal login POST via `huawei-lte-api`).
- Never commit credentials, IMEI, serial, MAC, raw API dumps, or firmware binaries; keep raw output under gitignored `secrets/`, `recon/private/`, `firmware/`.
- Record live values only in local `secrets/`; tracked notes must be sanitized.
- Do not touch NVRAM/IMEI partitions or parameters.
- Static audit source is the generic `21.333.01.00.00` image; live device is `21.333.01.00.264`. Record this limitation in findings and corroborate against live WebUI assets where possible.
- If a mutating exploit step is required to test a candidate vector, stop and request owner approval before running it; read-only probing only in this phase plan.
- Stop if the device becomes unreachable or any probe would alter state; report instead.

## Review Focus

- Static-audit result could be treated as authoritative for `.264` when only `.00` binaries were inspected — note version mismatch and live corroboration.
- Unauthenticated probe loops could accidentally hit a state-changing endpoint with `GET` (e.g. `api/device/control`) — allowlist only read/log/diagnosis/status paths and explicitly exclude control/reboot/reset/restore/upload paths.
- Probe script responses could leak credentials, session tokens, or device identifiers into tracked notes — raw bodies stay in gitignored `recon/private/phase1/`; tracked notes contain only status codes and sanitized summaries.
- A response containing HTML/JS from an auth-bypass probe could be mistaken for an API success — validate response shape/content, not just HTTP 200.
- Binary string matching may over-report endpoints present in libraries or unreachable code — cross-check strings against imports/callers and live endpoint reachability.

---

### Task 1: Static binary audit script + report

**Files:**
- Create: `scripts/phase1/static_audit.py`
- Create (gitignored output): `recon/private/phase1/static-audit.json`
- Create: `recon/phase1-static-audit.md` (tracked, sanitized)

**Interfaces:**
- Consumes: `firmware/unpacked/app/bin/webserver` (path constant), optional `firmware/unpacked/app/bin/*`.
- Produces: JSON inventory with `webserver_sha256`, `imports` (dynamic symbols filtered for `system`/`popen`/`exec`/`osa_*`), `endpoints` (strings matching `/api/...`, `/...cgi`, `/html/...`), `interesting_strings` (`input_event`, `osa_system`, `CGI`, debug/log/developer/shell/password-related), `binaries` list. Report summarizes findings and candidate call sites / handlers.

- [ ] **Step 1:** Create `scripts/phase1/static_audit.py` that reads the webserver ELF with `readelf -Ws`, `strings -a -t x`, hashes it, writes `recon/private/phase1/static-audit.json`, and prints a concise summary (counts + notable matches).
- [ ] **Step 2:** Run it; verify JSON exists, `webserver_sha256` matches `d9f056c308c8c091fc8e9ccad79521621b7a5fd5012ed52ece1883fdd0ee811f`, and endpoints include `/api/filemanager/upload`, `/api/nvramul.cgi`, `/api/syslog/*` if present as literal strings.
- [ ] **Step 3:** Inspect `input_event` and `osa_system` references in the binary (objdump/Ghidra headless or targeted disassembly) and record whether there is a reachable handler/command path; note exact offsets/strings in report.
- [ ] **Step 4:** Write `recon/phase1-static-audit.md` with methodology, endpoint table, dangerous imports/call-site findings, version limitation, and open questions; verify no secrets/private dumps appear.
- [ ] **Step 5:** Commit script + report (not private JSON).

### Task 2: Read-only live API probing script + notes

**Files:**
- Create: `scripts/phase1/probe_readonly.py`
- Create (gitignored output): `recon/private/phase1/probes.json`
- Create: `recon/phase1-live-probes.md` (tracked, sanitized)

**Interfaces:**
- Consumes: `secrets/router.env` via same loader pattern as `scripts/phase0/webui_recon.py`; `requests.Session`.
- Produces: JSON entries `{endpoint, auth, method, status, content_type, length, response_shape, body_sha256, raw_file}` for each probe; tracked notes summarize status/shape and flag anomalies (200 API JSON/XML where auth expected, stack traces, command output, etc.).

- [ ] **Step 1:** Define an explicit allowlist of read-only GET paths: `api/syslog/querylog`, `api/syslog/processlog`, `api/syslog/downlog`, `api/security/acls`, `api/diagnosis/tracerouteresult`, `api/monitoring/status`, `api/device/information`, `api/device/basic_information`, `api/online-update/status`, `api/webserver/SesTokInfo`, plus unauthenticated GET probes of the same/known hidden paths. Never include `api/device/control`, `api/filemanager/upload`, `api/nvramul.cgi`, reboot/reset/restore/upload paths.
- [ ] **Step 2:** Implement `probe_readonly.py` that first makes unauthenticated GETs with a fresh `requests.Session`, then logs in with `huawei-lte-api` `Connection` and performs authenticated GETs; stores raw bodies under `recon/private/phase1/raw/<slug>` and writes `probes.json`; prints status summary only.
- [ ] **Step 3:** Run it; verify exit 0, JSON has entries per endpoint, and no request uses POST except the library login. Record device reachability and whether any unauthenticated endpoint returned non-stub data.
- [ ] **Step 4:** Write `recon/phase1-live-probes.md` sanitized summary table (endpoint, auth, status, response shape/length, notable findings, no raw tokens/identifiers). Commit script + notes (not raw outputs).

### Task 3: Community/docs research on 21.333 / B310s-22 attack surface

**Files:**
- Create: `recon/phase1-research.md` (tracked)

**Interfaces:**
- Consumes: web/community sources + Phase 0 notes + Phase 1 static/live results.
- Produces: cited list of documented vectors (CVE-2018-7921 family, hidden endpoints, `input_event`, developer/log pages, upload/NVRAM restore abuse, telnet/ADB recipes), each marked `[doc]` with applicability to B310s-22 `21.333.01.00.264` and whether read-only verification is possible.

- [ ] **Step 1:** Research documented Huawei Balong/21.333 WebUI vulnerabilities and B310s-22 soft-root methods; record URLs, dates, exact endpoints/parameters, and preconditions (auth required, firmware version, WebUI version).
- [ ] **Step 2:** Cross-reference each vector against static-audit endpoints and live-probe results; mark confirmed / absent / unverified / requires mutating test.
- [ ] **Step 3:** Write `recon/phase1-research.md` with citations and candidate ranking; commit.

### Task 4: Phase 1 summary + decision gate

**Files:**
- Create: `recon/phase1-summary.md`
- Modify: spec status/constraints only with verified `[live]` facts if any new confirmed vector emerges.

**Interfaces:**
- Consumes: Tasks 1–3 outputs.

- [ ] **Step 1:** Synthesize findings: candidate root vectors ranked by likelihood/risk; state clearly whether read-only work found a confirmed vector, a candidate needing a mutating test, or none.
- [ ] **Step 2:** If a mutating test/exploit is the next step, write exact proposed request(s) and rollback/stop conditions and ask the owner for approval; do not execute it.
- [ ] **Step 3:** Verify `git status` clean except intended tracked files; run secret scan (`git grep` for password/IMEI/serial/MAC/token; check `git diff --cached --name-only` excludes private paths); commit report.
