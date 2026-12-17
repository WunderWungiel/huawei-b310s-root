# Phase 1d — `diagd` TEST diagnostic packet result

Date: 2026-12-17. Owner-approved minimal live probe: **one UDP datagram** of
the `diagd` diagnostic `TEST` command. No HTTP state changes, no retry, no
password/AT/UNLOCK/NV path.

## Basis and what was sent

- Static `.00` `diagd` handler for request type `0x45` (ELF `0x0f0c`,
  Ghidra `FUN_00010f0c`) ignores the request body and fills a fixed 32-byte
  response: request-type byte `0x45` at offset `0x00`, status string `TEST` at
  offset `0x0b`, length `0x20`. It does not call AT/datalock or NV code.
- Offline helper: `scripts/phase1/diagd_protocol.py`
  (`TEST_REQUEST_TYPE = 0x45`, `build_test_request()` returns the single byte
  `0x45`).
- Probe script: `scripts/phase1/probe_diagd_test.py`; safety tests:
  `tests/test_phase1_diagd_test.py`.
- Target: `192.168.8.1:1280/UDP` (resolved from gitignored
  `secrets/router.env`), from the local LAN host.
- Frame: one valid HDLC/PPP FCS-16 frame wrapping payload `45`. Frame length
  on the wire: 5 bytes (`0x7e 0x45 <fcs-lo> <fcs-hi> 0x7e`). No password
  fields, no AT command, no NV path.
- Receive timeout: 3.0 s; single send, no retry.

## Checks before/after (connect-only / read-only)

| Check | Before | After |
| --- | --- | --- |
| `GET /api/webserver/SesTokInfo` HTTP reachable | true | true |
| TCP `22`, `23`, `5555`, `8023` | all closed | all closed |

## Result

- **No UDP response** within 3.0 s:
  `udp_sent_once=True`, `sent_len=5`, `response_len=0`, `error=timeout`.
- No response to decode; no `TEST` payload and no `Fail`/`Wait` status.
- No visible state change: device stayed HTTP-reachable and all checked debug
  ports stayed closed. The request type had no password/AT/NV path.

Raw bytes/JSON (gitignored):
`recon/private/phase1d/raw/diagd-test-request.bin`,
`recon/private/phase1d/diagd-test.json` (response file absent).

## Interpretation

This is the second valid HDLC frame type that received no UDP response from
`192.168.8.1:1280` (Phase 1c sent unlock type `0x40` and also timed out). Both
frames were built offline with valid PPP FCS-16 and escape handling, so the
most likely explanations are:

1. `diagd` is absent/not running/not listening on Play `.264`, or
2. `.264` uses a different UDP port or protocol revision, or
3. a LAN/device filter drops UDP 1280 traffic (or replies).

It does not prove the vector is dead, but protocol parity and reachability on
`.264` remain unconfirmed. No further UDP/HTTP probe was sent after this
result.

## Next options

- Obtain the exact `.264` `diagd`/firmware binary to compare availability,
  port, and dispatch behavior offline; or
- if still pursuing a live network check, get fresh owner approval for a
  single connected-UDP/ICMP port-1280 reachability check (still sends one
  packet); or
- stop pursuing `diagd` and proceed to Phase 2 custom image work.

Reproducer/test: `scripts/phase1/probe_diagd_test.py`;
`tests/test_phase1_diagd_test.py`. Full suite after this change: **51 tests
pass** (also includes the Phase 1e traceroute probe/tests).
