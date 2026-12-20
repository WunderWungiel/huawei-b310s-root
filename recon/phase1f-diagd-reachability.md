# Phase 1f — `diagd` connected-UDP reachability probe result

Date: 2026-12-20. Owner-approved minimal live probe: **one connected-UDP
datagram** carrying the `diagd` diagnostic `TEST` command (type `0x45`). No
HTTP state changes, no retry, no password/AT/UNLOCK/NV path.

## What was sent

- Target: `192.168.8.1:1280/UDP` (resolved from gitignored
  `secrets/router.env`), from the local LAN host.
- Probe script: `scripts/phase1/probe_diagd_reachability.py`; tests:
  `tests/test_phase1_diagd_reachability.py`.
- Frame: one valid HDLC/PPP FCS-16 frame wrapping payload `45` (5 bytes on the
  wire), same TEST payload as Phase 1d; no password fields or NV path.
- Method: connected UDP socket (`connect()` then one `send()`), then one
  `recv()` waiting up to 3.0 s for either a UDP reply or ICMP
  port-unreachable (`ECONNREFUSED`).

## Checks before/after (connect-only / read-only)

| Check | Before | After |
| --- | --- | --- |
| `GET /api/webserver/SesTokInfo` HTTP reachable | true | true |
| TCP `22`, `23`, `5555`, `8023` | all closed | all closed |

## Result

- **Timeout, no UDP response, and no ICMP port-unreachable observed** within
  3.0 s: `udp_sent_once=True`, `sent_len=5`, `outcome=timeout`,
  `response_len=0`.
- No response to decode; no `TEST` payload and no `Fail`/`Wait` status.
- No visible state change: device stayed HTTP-reachable and all checked debug
  ports stayed closed. The request type had no password/AT/NV path.

Raw bytes/JSON (gitignored):
`recon/private/phase1f/raw/diagd-reachability-request.bin`,
`recon/private/phase1f/diagd-reachability.json` (response file absent).

## Interpretation

Even with a connected UDP socket there was no ICMP port-unreachable. That
means either ICMP is filtered on the path/device, UDP 1280 is silently
filtered, or `diagd` is absent/not listening/different port/protocol revision
on Play `.264`. Combined with Phase 1c/1d timeouts, there is still no evidence
of a reachable `diagd` handler on `.264`. Since the exact `.264` image is
unavailable for offline comparison, no further `diagd` live probe is proposed;
treat this lead as stalled pending a new idea.
