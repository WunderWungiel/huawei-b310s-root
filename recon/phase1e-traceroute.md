# Phase 1e — controlled `api/diagnosis/traceroute` probe result

Date: 2026-12-17. Owner-approved controlled test of the `device` binary
diagnosis command path. Live actions were limited to authenticated
`POST api/diagnosis/traceroute` once with benign loopback input, then (only
because the benign request was accepted) at most one injection canary, plus
read-only polling of `api/diagnosis/tracerouteresult`. No ping, config write,
upload, reboot, or NVRAM request was sent. Raw responses stay under gitignored
`recon/private/phase1e/`.

## Offline static analysis (`.00` `app/bin/device`)

Analyzed binary is the generic EU B310s-22 `21.333.01.00.00` `app/bin/device`
(ELF 32-bit ARM, stripped). Findings are from manual ad-hoc Ghidra/objdump
analysis; the Ghidra project/scripts are not committed, like the manual notes
in `recon/phase1-static-audit.md`. Live `.264` binaries remain unavailable.

- Diagnosis route table entries in `.data.rel.ro.local`:
  - `ping` -> handler pointer `0x1d181` (ELF `0x1d180`, `FUN_0002d180` in
    Ghidra);
  - `traceroute` -> handler pointer `0x1d82d` (ELF `0x1d82c`, Thumb);
  - `tracerouteresult` -> handler pointer `0x1cce1` (ELF `0x1cce0`).
- The `traceroute` handler at ELF `0x1d82c` was decompiled manually. It:
  1. Requires the POST-style call (`param_1 == 2`) and parses the XML body.
  2. Reads child fields `target`, `maxhops`, and `timeout`.
  3. Checks `target` is present, length `<= 0x3f`, passes
     `osa_str_check_postbodyEX(value, 0, 0)`, and then checks **every byte**
     of the target against the strict allowlist
     `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./-:`
     using `strchr`. Any other character returns the error path before
     command construction.
  4. Checks `maxhops` length `<= 3` and value `1..100`; `timeout` length `<= 2`
     and value `2..10`.
  5. After freeing the XML, resolves/validates IPv4/IPv6/hostname targets,
     builds the shell command with `snprintf` format
     `%s -n '%s' -m %d -w %d` (binary `traceroute` or `traceroute6`, target
     inside single quotes), copies the resolved target to a fixed 0x40-byte
     global, and spawns a worker thread. The `tracerouteresult` handler reads
     `/var/pingres.txt` and reports the result/detail.
- **Offline conclusion:** the `.00` traceroute handler enforces the same
  strict server-side target allowlist as the ping handler, plus numeric range
  checks. Quoting the target inside single quotes adds a second shell layer.
  No bypass or shell metacharacter path was found in `.00`; only the `.264`
  parity question remained, so one bounded live benign check plus one
  injection canary was performed as approved.

## Live probe method

- Script: `scripts/phase1/probe_traceroute.py`
  (tests: `tests/test_phase1_traceroute_probe.py`).
- Allowlist: only `api/diagnosis/traceroute` may be POSTed; the script raises
  before sending to any other endpoint. Request XML:
  `<request><target>...</target><maxhops>1</maxhops><timeout>2</timeout></request>`.
- Session: normal authenticated `huawei_lte_api` `Connection` login using
  secrets from gitignored `secrets/router.env`; raw POST uses
  `Content-Type: application/xml` and `__RequestVerificationToken`, with
  redirects disabled. Tokens are never printed or stored in result JSON.
- Sequence:
  1. Read pre-existing result with read-only
     `GET api/diagnosis/tracerouteresult`.
  2. POST benign target `127.0.0.1`.
  3. If the benign response was accepted, poll the read-only result endpoint
     until not searching (or timeout).
  4. Only then POST one injection canary target `127.0.0.1;id`.
  5. Poll result once/until finished and check HTTP reachability after.
- Expected side effects: the endpoint launches `traceroute` into volatile
  `/var/pingres.txt` and may `killall` diagnostic processes; no persistent
  config/NVRAM/reboot action.

## Results

### Benign `127.0.0.1` request

| Field | Result |
| --- | --- |
| HTTP status / shape / length | `200`, XML, 65 bytes |
| Body | `<?xml version="1.0" encoding="UTF-8"?>` + `<response>OK</response>` |
| API error code | none |
| Accepted by script | true |
| Pre-result | `result=2`, `resultdetail=None` (idle) |
| Result poll | finished after 2 attempts: `result=0`, `resultdetail=traceroute: can't find interface` |

The endpoint accepted the allowlisted loopback target and produced a new
traceroute result detail from running the command. `result=0` is the WebUI
"failed" value; the detail `traceroute: can't find interface` shows the
command ran but loopback/interface lookup failed on this build (not a
validation rejection). No persistent state change is expected or was
requested; device reachability was checked afterward.

### Injection canary `127.0.0.1;id`

| Field | Result |
| --- | --- |
| HTTP status / shape / length | `200`, XML, 101 bytes |
| Body | `<error><code>125003</code><message></message></error>` wrapper |
| API error code | `125003` (`ERROR_WRONG_SESSION_TOKEN` in `huawei-lte-api` enums) |
| New traceroute run | none; result detail stayed `traceroute: can't find interface` |
| Shell injection observed | no |

The single canary was rejected at the **CSRF/session-token layer** with
`125003`, not at the handler's validation logic: the first raw POST did not
carry forward the request-verification token rotated in its response, so the
canary used the stale token. The probe script has since been fixed to extract
`__RequestVerificationToken` / `...one` / `...two` response headers into the
next in-memory token (never recorded in result JSON) with unit tests. Because
the approval was capped at one injection canary, no second canary was sent;
live allowlist parity on `.264` therefore remained **unproven** (offline `.00`
shows the strict allowlist above).

### Refreshed-token canary retry (2026-12-20)

With fresh owner approval, `scripts/phase1/probe_traceroute.py` was run once
with the token-rotation fix in place:

- Benign `127.0.0.1`: HTTP 200 XML 65 bytes, accepted; result poll finished
  with `result=0`, `resultdetail=traceroute: can't find interface`.
- Canary `127.0.0.1;id`: sent after the benign request with the rotated CSRF
  token; HTTP 200 XML **101 bytes**, API error **`100005`**
  (`ERROR_FORMAT_ERROR` in `huawei-lte-api` enums). The result detail stayed
  `traceroute: can't find interface` (no new trace run), and HTTP reachability
  after was true.
- Interpretation: this time the canary was not rejected at the CSRF layer; it
  was rejected by the endpoint/format validation path with no evidence of
  shell injection. Live behavior is consistent with the offline `.00` strict
  allowlist. Treat the traceroute injection lead as closed/low-value.
- Raw outputs updated (gitignored):
  `recon/private/phase1e/traceroute.json` and
  `recon/private/phase1e/raw/`.

### Reachability

The script's immediate unauthenticated GET check after the Connection context
recorded `http_reachable_after=false` (transient false). A follow-up read-only
`GET /api/webserver/SesTokInfo` seconds later returned HTTP 200, confirming the
device remained reachable; no reboot was requested.

Raw outputs (gitignored):
`recon/private/phase1e/raw/benign-127.0.0.1.bin`,
`recon/private/phase1e/raw/canary-injection.bin`,
`recon/private/phase1e/traceroute.json`.

## Interpretation and next options

- The diagnosis traceroute endpoint is live and callable with normal
  authentication; allowlisted `127.0.0.1` was accepted and executed a
  traceroute command path.
- The canary outcome is inconclusive about live validation because it was
  rejected for a stale CSRF token. No evidence of injection was observed.
- Offline `.00` analysis finds a strict server-side allowlist and quoted
  target; no shell injection path is known. A live confirmation would require
  fresh owner approval for one canary sent with the fixed token rotation (and
  capturing whether response is validation error vs accepted); otherwise this
  lead should be considered low-value and Phase 2 custom image work started.

Reproducer/test: `scripts/phase1/probe_traceroute.py`;
`tests/test_phase1_traceroute_probe.py`.
