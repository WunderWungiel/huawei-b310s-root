# Phase 1 live read-only API probes

Date: 2026-12-17. Authenticated and unauthenticated **GET-only** probes against
the live B310s-22 (`21.333.01.00.264`) using `scripts/phase1/probe_readonly.py`.
Login uses the existing `huawei-lte-api` `Connection` flow (the only POST).
Raw responses are gitignored under `recon/private/phase1/raw/`; this note is
sanitized.

## Results summary

All `unauth` rows are fresh-session GETs without cookies. All `auth` rows are
after normal login.

| Endpoint | Unauth status / shape / length | Auth status / shape / length | Notes |
| --- | --- | --- | --- |
| `api/syslog/querylog` | 200 xml 101 | 200 xml 932 | Unauth is `<error><code>125002</code>` (not logged in). Auth returns system log list. |
| `api/syslog/processlog` | 200 xml 101 | 200 xml 101 | Unauth 125002; auth `<error><code>100005</code>` (likely missing/unsupported params). |
| `api/syslog/downlog` | 200 xml 101 | 200 xml 101 | Same as processlog: auth 100005. |
| `api/security/acls` | 200 xml 101 | 200 xml 101 | Unauth 125002; auth `<error><code>100002</code>` (No support via this route/params), despite ACL page existing in WebUI. |
| `api/diagnosis/tracerouteresult` | 200 xml 101 | 200 xml 116 | Auth returns `<result>2</result>` with empty detail (no traceroute result active). |
| `api/monitoring/status` | 200 xml 101 | 200 xml 1065 | Auth returns normal status XML (LTE still NO SERVICE as in Phase 0). |
| `api/device/information` | 200 xml 101 | 200 xml 640 | Auth returns normal device information (version matches `.264`). |
| `api/device/basic_information` | 200 xml 101 | 200 xml 459 | Auth returns normal basic information. |
| `api/online-update/status` | **200 xml 354** | 200 xml 354 | **Unauthenticated returns update status XML** (component status/download progress only; no sensitive fields observed). Low impact info leak. |
| `api/webserver/SesTokInfo` | **200 xml 277** | 200 xml 277 | Returns fresh `SesInfo`/`TokInfo` before login — expected Huawei login challenge flow, not an auth bypass. |

## Findings

- No unauthenticated auth-bypass or command surface confirmed. All protected
  endpoints returned Huawei error code `125002` (Not logged in) or the normal
  login token response.
- `api/online-update/status` is publicly readable without a session; only
  benign update progress fields are exposed.
- `api/syslog/querylog` is authenticated-readable (works) while
  `processlog`/`downlog` return `100005` with no query parameters; further
  parameter probing (if any) would be read-only but is deferred to Phase 1
  candidate validation.
- `api/security/acls` returns `100002` authenticated through this plain GET;
  ACL/TELNET management may use different endpoints/parameters or be disabled
  on this Play firmware (consistent with blocked `device/mode`).
- `api/diagnosis/tracerouteresult` responds normally (`result=2`, idle), but
  the actual `ping`/`traceroute` POST endpoints were **not** called because
  they execute commands and are outside this read-only phase.

## Next checks requiring approval

- Controlled test of `api/diagnosis/ping` / `traceroute` input validation
  against the static finding in `recon/phase1-static-audit.md` (only if the
  traceroute allowlist/validation can be shown to be bypassable or to differ
  from `.00`).
- `diagd` UDP unlock protocol / telnetd port 8023 research and reachability
  check (see static audit).
