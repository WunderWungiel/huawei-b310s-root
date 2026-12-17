# Phase 1b — controlled token-only POST probe (owner-approved)

Date: 2026-12-17. Owner approved testing whether the CVE-2018-7921-style
unauthenticated `SesTokInfo` tokens are accepted by a state-changing endpoint.
This phase tested **only** `api/device/mode` with `<request><mode>2</mode></request>`
(the lowest-risk approved probe). No firmware/NVRAM/config writes, uploads, or
reboots were performed. Raw output stays in gitignored
`recon/private/phase1b/`.

## Method

Script: `scripts/phase1/probe_token_post.py` (tests:
`tests/test_phase1_token_post.py`).

1. Read `port 23` state by TCP connect only (no banner read, no login, no data
   sent), then take authenticated snapshots of `api/device/information`,
   `api/device/basic_information`, and `api/monitoring/status`.
2. Get fresh tokens from unauthenticated `GET /api/webserver/SesTokInfo`.
3. Send token-only `POST /api/device/mode` with
   `<request><mode>2</mode></request>` (`Content-Type: application/xml`, no
   redirect following), using only that session's `SessionID` cookie and
   `__RequestVerificationToken` header.
4. Re-check port 23. If the request appeared accepted or the port opened, the
   script would send token-only mode `0` to disable and re-check.
5. Re-take authenticated snapshots and compare field-level changes.

## Result

| Check | Result |
| --- | --- |
| Unauth token-only `POST api/device/mode` (mode 2) | HTTP 200, XML `<error><code>100003</code>`, 101 bytes |
| TCP port 23 before / after enable | closed / closed |
| Rollback needed | no |
| Auth snapshot changes (`device/information`, `basic_information`, `monitoring/status`) | none |

Response body indicates `100003` (not logged in/no rights): the
unauthenticated token-only session is **not** accepted for this state-changing
POST endpoint. No mode change, reboot, or other device state change was
observed. The static-side caveat remains that the device runs `.264` while the
analyzed webserver binary is `.00`.

## Remaining proposed probes (not executed)

- `POST /CGI` with the `.00` `switchMode` XML (`<function>switchMode</function>`,
  `<switchType>1</switchType>`). This is riskier (may reboot/change mode) and
  remains behind a separate approval gate.
- Only if that fails: offline `diagd` UDP protocol reverse-engineering and/or a
  separately approved controlled `api/diagnosis/traceroute` test.
- Or skip to Phase 2 custom image build.
