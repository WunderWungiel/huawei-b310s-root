# Phase 1 live read-only API probes

Date: 2026-12-17. Authenticated, unauthenticated, and token-only **GET-only**
probes against the live B310s-22 (`21.333.01.00.264`) using
`scripts/phase1/probe_readonly.py`. Login uses the existing `huawei-lte-api`
`Connection` flow (the only POST). Raw responses are gitignored under
`recon/private/phase1/raw/`; this note is sanitized.

The script's allowlist explicitly excludes control/reboot/reset/restore/
upload/password/mode/ping/traceroute endpoints, does not follow redirects, and
classifies Huawei `<error><code>…</code>` XML responses separately from API
data.

## API results summary

All `unauth` rows are fresh-session GETs without cookies. `token` rows use the
`SesInfo`/`TokInfo` values returned by an unauthenticated `SesTokInfo` GET
(CVE-2018-7921 check). `auth` rows are after normal login. Lengths vary as
logs/status change.

| Endpoint | Unauth | Auth | Notes |
| --- | --- | --- | --- |
| `api/syslog/querylog` | 200 xml 101 (`error 125002`) | 200 xml (~1 KB) | Unauth is `<error><code>125002</code>` (not logged in). Auth returns system log list. |
| `api/syslog/processlog` | 200 xml 101 (`error 125002`) | 200 xml 101 (`error 100005`) | Auth `100005` (likely missing/unsupported params). |
| `api/syslog/downlog` | 200 xml 101 (`error 125002`) | 200 xml 101 (`error 100005`) | Same as processlog. |
| `api/security/acls` | 200 xml 101 (`error 125002`) | 200 xml 101 (`error 100002`) | Auth returns No support via this route/params despite ACL page existing in WebUI. |
| `api/diagnosis/tracerouteresult` | 200 xml 101 (`error 125002`) | 200 xml 116 | Auth returns `<result>2</result>` with empty detail (idle). |
| `api/monitoring/status` | 200 xml 101 (`error 125002`) | 200 xml 1065 | Auth returns normal status XML (LTE still NO SERVICE as in Phase 0). |
| `api/device/information` | 200 xml 101 (`error 125002`) | 200 xml 640 | Auth returns normal device information (version matches `.264`). |
| `api/device/basic_information` | 200 xml 101 (`error 125002`) | 200 xml 459 | Auth returns normal basic information. |
| `api/online-update/status` | **200 xml 354 (data)** | 200 xml 354 | **Unauthenticated returns update status XML** (component status/download progress only; no sensitive fields observed). Low-impact info leak. |
| `api/webserver/SesTokInfo` | **200 xml 277 (data)** | 200 xml 277 | Returns fresh `SesInfo`/`TokInfo` before login — expected Huawei login challenge flow; used for the token-only checks. |

## CVE-2018-7921 extended read-only results

- All 8 unauthenticated `/config/...` XML files from `CVE_CONFIG_PATHS`
  (`config/deviceinformation/config.xml`, `config/dialup/config.xml`,
  `config/global/config.xml`, `config/global/net-type.xml`,
  `config/lan/config.xml`, `config/pcassistant/config.xml`,
  `config/voice/config.xml`, `config/wifi/configure.xml`) return HTTP 200
  config XML with no session.
- Token-only GETs (using the fresh unauthenticated tokens) returned data for
  `api/cradle/status-info`, `api/monitoring/status`, `api/syslog/querylog`,
  `api/device/device-feature-switch`, and `api/global/module-switch`.
- Token-only GETs still rejected with `100003`: `api/device/information`,
  `api/security/acls`, `api/online-update/configuration`.
- Authenticated hidden WebUI page checks: `html/switchDebugMode.html` and
  `html/switchProjectMode.html` return 404; `html/logsetting.html` returns
  200.

## Findings

- No unauthenticated auth-bypass or command surface confirmed beyond the
  CVE-2018-7921 information leak. Protected endpoints returned Huawei error
  codes `125002` (not logged in) or `100003`, or the normal login token
  response.
- The token-only session reading several status/config/log/syslog routes is
  the same CVE-2018-7921 family behavior still present on `.264`. Whether
  state-changing POST endpoints accept that session is not tested (read-only
  phase).
- `api/syslog/querylog` is authenticated-readable and token-only-readable
  (read-only); `processlog`/`downlog` return `100005` with no query parameters.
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
- Token-only POST tests proposed in `recon/phase1-summary.md`.
