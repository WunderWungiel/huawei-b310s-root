# Huawei B310s-22 Phase 0 (Safety Net & Offline Recon) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Protect the device and repo, capture a complete pre-flash snapshot of the live B310s-22, and acquire/unpack stock `21.333.x` firmware + tooling so Phase 1 can start.

**Architecture:** A small Python/curl toolkit under `scripts/phase0/` talks to the router's HTTP API, writes private output under gitignored `secrets/` and `recon/`, and keeps firmware/tooling under gitignored `firmware/`. No flashing or device-mutating calls happen in Phase 0.

**Tech Stack:** Python 3.14 (`uv` venv), `huawei-lte-api`, curl, shell, `balongflash`/`qhuaweiflash`/kitchen (acquired later in this plan).

**Spec:** `docs/superpowers/specs/2026-12-17-huawei-b310s-custom-firmware-design.md`

## Global Constraints

- Never commit credentials, IMEI, serial, MAC, firmware binaries, or private API dumps; only `secrets/`, `recon/private/`, `firmware/` and local `.venv/` hold these and all are gitignored.
- No device-mutating operations (no flash, no config restore, no reboot) during Phase 0; read-only API calls + config export only.
- Do not touch NVRAM/IMEI partitions or parameters.
- Record live values into the local secret file only (never tracked): IMEI, serial, MAC live in gitignored `secrets/router.env`/`secrets/device-secrets.md`; HW `WL1B310FM03`, FW `21.333.01.00.264`, WebUI `17.100.09.00.03` are recorded in the spec.
- Panel: `http://192.168.8.1`, user `admin`, password stored only in gitignored `secrets/router.env` (source: local prior session, never printed in logs/commits).
- Prefer exact stock B310s-22 `21.333.01.00.264` image; generic EU B310s-22 `21.333.x` fallback is acceptable.
- Stop if the device becomes unreachable or any API call would alter state; report instead.

## Review Focus

- Any script accidentally logging the credential or device identifiers into a tracked path.
- Any "download" endpoint that could trigger a firmware write instead of a read/export.
- Downloading firmware/tooling from an unverified source without recording URL + SHA-256.
- Accidentally modifying the router's running config while exploring WebUI endpoints.
- Assuming WebUI local-update exists without checking the actual static pages/endpoints.

---

### Task 1: Repo guardrails

**Files:**
- Create: `.gitignore`
- Create (gitignored): `secrets/router.env`, `secrets/README.md` (local only)

**Interfaces:**
- Produces: `.gitignore` entries for `secrets/`, `firmware/`, `recon/private/`, `.venv/`; `secrets/router.env` holds `ROUTER_URL`, `ROUTER_USER`, `ROUTER_PASSWORD` for later scripts.

- [ ] **Step 1:** Create `.gitignore` with those paths.
- [ ] **Step 2:** Create local `secrets/` with `router.env` (chmod 600) containing the known credential and URL.
- [ ] **Step 3:** Verify: `git check-ignore -v secrets/router.env firmware/x.bin recon/private/x.json .venv/x` ignores all four; `git status --short` shows only `.gitignore` and plan files.
- [ ] **Step 4:** Commit `.gitignore` only.

### Task 2: Live device snapshot & config export

**Files:**
- Create: `scripts/phase0/device_snapshot.py`
- Create (gitignored output): `secrets/device-snapshot.json`, `secrets/device-secrets.md`, `secrets/webui-config-backup.xml` (or actual export format)
- Create: `scripts/phase0/README.md` (usage, no secrets)

**Interfaces:**
- Consumes: `secrets/router.env` env vars.
- Produces: `device_snapshot.py` prints JSON summary to stdout and writes raw output to `secrets/device-snapshot.json`; exits non-zero if required fields (`deviceInformation`, `device_signal`, `device_information`, etc.) missing or identifiers differ from spec.
- Produces: `secrets/device-secrets.md` populated with HW/FW/WebUI/serial/IMEI/MAC/LTE status + backup filename/checksum.

- [ ] **Step 1:** Set up `.venv` with `uv` and install `huawei-lte-api`; verify import.
- [ ] **Step 2:** Implement `device_snapshot.py` to log in read-only, call read-only endpoints (device information, status/signal, monitoring, dial-up, network, SMS? no need), dump raw JSON, compare identifiers against spec, and write secret markdown.
- [ ] **Step 3:** Run it; verify exit 0 and JSON contains expected IMEI/serial/MAC/FW/WebUI.
- [ ] **Step 4:** Export WebUI config backup via the read-only settings export endpoint (or document blocked/manual path if unavailable); save under `secrets/` and record SHA-256. Verify it is non-empty and gitignored.
- [ ] **Step 5:** Commit script + README (no generated outputs).

### Task 3: WebUI/webserver endpoint recon (read-only)

**Files:**
- Create: `scripts/phase0/webui_recon.sh` or `.py`
- Create: `recon/phase0-webui-notes.md` (sanitized, tracked)

**Interfaces:**
- Consumes: panel at `192.168.8.1`.
- Produces: downloaded static files under gitignored `recon/private/webui/`, a tracked notes markdown listing discovered JS bundles, API endpoint tables, whether a local-update/firmware-update page exists, and candidate Phase 1 surfaces (hidden endpoints, developer/log/input_event, auth/CVE-2018-7921 family).

- [ ] **Step 1:** Fetch `/html/index.html` and its referenced JS/HTML assets into `recon/private/webui/` with curl (GET only, no mutating requests). Record HTTP headers/status.
- [ ] **Step 2:** Grep bundles for update/firmware/upload `api` paths, hidden endpoints, `telnet`, `adbd`, `developer`, `log`, `input_event`, `device/mode`, `config`.
- [ ] **Step 3:** Write sanitized `recon/phase0-webui-notes.md` with findings + exact file/hash references and open questions for Phase 1.
- [ ] **Step 4:** Commit notes + recon script only.

### Task 4: Stock firmware + toolchain acquisition & unpack

**Files:**
- Create: `firmware/` contents (gitignored): stock image(s), checksums file
- Create: `recon/phase0-firmware-notes.md` (tracked): source URLs, SHA-256, unpack results, partition map, extracted paths
- Create: `scripts/phase0/fetch_firmware.sh` (tracked, no binaries)

**Interfaces:**
- Consumes: network/web research.
- Produces: `firmware/*.bin` + `firmware/SHA256SUMS`; `balongflash -m` partition map; extracted `system`/`app`; identified webserver binary path for Phase 1; notes on signing key/version-spoof feasibility.

- [ ] **Step 1:** Research/source B310s-22 `21.333.01.00.264` image (or documented EU `21.333.x` fallback + wild modified image provenance notes). Record URL + SHA-256.
- [ ] **Step 2:** Obtain `huawei_balong_modfw_kitchen` (V7R11), `qhuaweiflash`, `balongflash` from community sources into gitignored `firmware/tooling/`; record URLs + hashes in notes.
- [ ] **Step 3:** Run `balongflash -m` (offline) on image; record partition map; confirm which partitions are NVRAM-like and excluded from future flashing.
- [ ] **Step 4:** Extract `system`/`app`; locate webserver binary and any local-update/web server artefacts; record in notes.
- [ ] **Step 5:** Commit fetch script + notes only.

### Task 5: Phase 0 report & Phase 1 handoff

**Files:**
- Create/Modify: `recon/phase0-summary.md`
- Modify: spec status/constraints if live facts changed (only verified facts, tagged `[live]`)

- [ ] **Step 1:** Summarize backup integrity, WebUI update findings, endpoint leads, firmware/toolchain provenance, partition map, blocked items.
- [ ] **Step 2:** Verify `git status` clean except intended tracked files and no secrets/binaries staged (`git grep` secret scan).
- [ ] **Step 3:** Commit report and note the single next concrete Phase 1 action.
