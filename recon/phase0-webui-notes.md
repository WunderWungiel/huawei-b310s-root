# Phase 0 WebUI / webserver recon (sanitized)

Generated from authenticated GET-only static asset recon using
`scripts/phase0/webui_recon.py`. Raw assets/inventory live under gitignored
`recon/private/webui/` and `recon/private/webui-inventory.json`.

## Summary

- Classic Huawei WebUI (not SPA). Entry `/html/index.html` redirects to
  `/html/home.html`; API calls use `api/...` with
  `__RequestVerificationToken` from `/api/webserver/token` (and `csrf_token`
  meta tags in pages).
- Authenticated recon downloaded 82 HTML pages and 86 JS files and extracted
  236 endpoints/config paths.
- **WebUI local update exists on this Play unit.** `html/update_local.html`
  loads `js/update_local.js`. Live `/api/global/module-switch` reports
  `localupdate_enabled: "1"`. The page uploads a firmware file via
  `POST ../api/filemanager/upload` (multipart form with `csrf_token`,
  `cur_path=OU:<filename>`, file field `uploadfile`), then polls
  `api/monitoring/check-notifications` (`OnlineUpdateStatus`). No upload was
  attempted in Phase 0.
- **Hidden config backup/restore page exists** at `html/configuration.html`
  (loaded only when authenticated; omitted from `config/global/config.xml`
  menu). Backup trigger: `POST api/device/control` with `<request><Control>3
  </Control></request>`, then `GET /nvram.bak` (base64 text). This is what the
  committed snapshot script uses; backup succeeded (78,786 bytes).
- **Restore** is `POST /api/nvramul.cgi` (multipart `.bak` upload with
  `csrf_token`, `page=configuration.html`, date fields). NOT exercised in
  Phase 0 (mutating).
- `device/mode` telnet-switch endpoint is not present in the downloaded WebUI
  assets (consistent with live `100002 No support`); the only `TELNET`/`SSH`
  strings are service names in the ACL page JS.

## Key files and SHA-256

| Asset | SHA-256 |
| --- | --- |
| `index.html` | `12443e0b6b82f6415080618da3d25f93fc826aba85e1c7b1b5a9bacdae0fb104` |
| `home.html` | `b0af7539268b2fd72fe0cf0b144560a9ae4dbbe97ad8528e264e18ef6cdb0677` |
| `update_local.html` | `1f204b3156fe5dce27b7a41f731a181de7bf03551f9efea7acaec6c7ee168fc1` |
| `js/update_local.js` | `8624a07ddcf11bd8f1f50397e2ce4fb0397d9f5a9162faa0ec277ee27e79f718` |
| `configuration.html` | `5ddd8fedd75af012e1fdfc4a89d892d8e25e149e21c10e74ad54e19432e1fdf6` |
| `js/configuration.js` | `64486d56411b5acc82dd31dd3b6c9ab5c601f02f72defff172057b3123f7aafc` |
| `js/acl.js` | `1329893bd1417f1315cb1290a0ee5d8272d68ce0f0c6760cfc5410aec0808a17` |
| `js/logview.js` | `a3893f1db14b28a5ec59e8dc5b1fc95fb924e87802cad4e8d5ad6226b7e4388d` |
| `js/update.js` | `29632fec9b80704f2ff2fa3fbde317df52da5b7ef920f57f0c1c85d64077eaa5` |

## Endpoint leads for Phase 1 (read-only probing)

- Local update: `api/filemanager/upload` (also referenced by phonebook JS),
  `api/online-update/status`, `api/monitoring/check-notifications`,
  `api/device/device-feature-switch`, `api/global/module-switch`.
- Config export/restore: `api/device/control` (`Control=3` backup; 1/2/4 are
  reboot/reset/poweroff — avoid), `/nvram.bak`, `api/nvramul.cgi`.
- Logs: `api/syslog/querylog`, `api/syslog/processlog`, `api/syslog/downlog`
  (`syslog_export.log` download page).
- Diagnostics: `api/diagnosis/ping`, `api/diagnosis/traceroute`,
  `api/diagnosis/tracerouteresult`.
- Firewall/ACL: `api/security/acls` (UI recognizes TELNET/SSH service names),
  `api/security/bridgemode`, `api/security/firewall-switch`.
- Auth/session: `api/user/login`, `api/user/challenge_login`,
  `api/user/authentication_login`, `api/user/password_scram`,
  `api/user/session`, `api/user/state-login`, `api/user/white_list_switch`.
- Update: `api/online-update/check-new-version`, `.../url-list`, `.../status`,
  `.../configuration`, `.../autoupdate-config`.

No unauthenticated endpoint was confirmed in Phase 0; all asset fetches after
login returned real pages whereas unauthenticated/hidden pages returned a
stub index. No Phase 1 exploit probing (e.g. log/ACL/upload abuse) was done.
