# Phase 1b — controlled `/CGI` `switchMode` probe (owner-approved)

Date: 2026-12-17. Owner approved testing the documented `sw_debug_mode.xml`
`POST /CGI` debug-mode switch from balong-toolkit docs:

```xml
<?xml version="1.0" encoding="UTF-8" ?>
<api version="1.0">
  <header>
    <function>switchMode</function>
  </header>
  <body>
    <request>
      <switchType>1</switchType>
    </request>
  </body>
</api>
```

Raw output stays in gitignored `recon/private/phase1b/`.

## Method

Script: `scripts/phase1/probe_cgi_switchmode.py` (tests:
`tests/test_phase1_cgi_switchmode.py`).

1. Check unauthenticated HTTP reachability, TCP port connect state for
   `23`, `8023`, `5555`, `22` (connect-only, no data sent), and take
   authenticated snapshots of `api/device/information`,
   `api/device/basic_information`, `api/device/boot_time`,
   `api/system/deviceinfo`, and `api/monitoring/status`.
2. Send one `POST /CGI` with the XML above (`Content-Type:
   application/x-www-form-urlencoded`, matching the documented `curl -d`
   request, no redirect following).
3. Monitor unauthenticated HTTP reachability for up to 90 s in case of
   reboot/LAN loss, then re-check ports and authenticated snapshots.
4. No additional mutating request was sent (no rollback/`switchType` `0`
   request).

## Result

| Check | Result |
| --- | --- |
| `POST /CGI` | HTTP **404**, empty body, 0 bytes |
| HTTP reachability after post | remained reachable (no reboot observed) |
| TCP ports `22`/`23`/`5555`/`8023` | closed before and after |
| `api/device/boot_time` changed | no |
| Auth snapshot changes (all five endpoints) | none |

`/CGI` does not serve the `switchMode` route on `.264` (404), matching the
community reports that the debug-mode route stopped working after ~21.316 and
the 404s seen for the hidden `switchDebugMode.html`/`switchProjectMode.html`
WebUI pages. No debug/telnet port opened and no device state change was
observed. Static caveat remains: the analyzed webserver binary is `.00`, while
the live device runs `.264`.

## Next options (not executed)

- Offline `diagd` UDP unlock protocol reverse-engineering (no device writes)
  and/or a separately approved controlled `api/diagnosis/traceroute` test.
- Skip to Phase 2 custom image build (needs leaked signing keypair,
  `qhuaweiflash`, non-empty B310s-22 overlay, and staged stock rollback image).
