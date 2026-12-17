# Phase 1c — `diagd` one-packet probe result

Date: 2026-12-17. Owner-approved minimal live probe described in
`recon/phase1-diagd-protocol.md`. This was the only live action: **one UDP
datagram**, no HTTP state changes, no retry, no NV write path.

## What was sent

- Target: `192.168.8.1:1280/UDP` (resolved from `secrets/router.env`),
  from the local LAN host.
- Frame: one valid HDLC/PPP FCS-16 frame built offline by
  `scripts/phase1/probe_diagd_unlock.py` using
  `scripts/phase1/diagd_protocol.py`.
- Decoded payload: 20 bytes, request type `0x40` (not `0x47`), subcmd `0`,
  bytes 2..10 zero, offset `0x0b` = 8-char intentionally invalid placeholder
  `ZZZZZZZZ` (non-digit), offset `0x13` NUL.
- Framed length: 25 bytes.

## Checks before/after (connect-only / read-only)

| Check | Before | After |
| --- | --- | --- |
| `GET /api/webserver/SesTokInfo` HTTP reachable | true | true |
| TCP `22`, `23`, `5555`, `8023` | all closed | all closed |

## Result

- **No UDP response** within the 3.0 s receive timeout
  (`udp_sent_once=True`, `sent_len=25`, `response_len=0`).
- No response to decode; no `Fail`/`Wait` status was observed.
- No visible state change: device stayed reachable, all checked debug ports
  remained closed. Because the request type was `0x40`, the NV item `0x0f`
  write path was not included. If the packet ever reached the unlock handler,
  the only possible state impact was one AT datalock attempt and/or the RAM
  retry counter; whether it reached the handler is unproven.

Raw bytes/JSON (gitignored):
`recon/private/phase1c/raw/diagd-invalid-pwd-request.bin`,
`recon/private/phase1c/diagd-invalid-pwd.json` (response file absent).

## Interpretation

Static `.00` analysis predicts a 32-byte `Fail` response even for a wrong
password, so a timeout means one of:

1. `diagd` is not running/listening, or was removed/changed on Play `.264`.
2. The live `.264` binary uses a different UDP port or protocol revision.
3. A LAN/device firewall drops UDP 1280 (or the reply).
4. The packet was accepted but its reply was lost / the frame differed from
   `.00` expectations (our frame and FCS table were verified offline only).

This does not prove the vector is dead, but it does not confirm protocol
parity or reachability either. No further UDP/HTTP probe was sent.

## Next approval gate

Options requiring fresh owner approval before any additional packet:

1. One follow-up diagnostic UDP packet using request type `0x45` (`TEST`,
   no password/AT/NV path) to check whether *any* valid HDLC frame reaches a
   handler; either one frame or, if repeated to account for the dispatcher
   state quirk, an explicitly approved count.
2. Test UDP 1280 reachability / listener presence (e.g., connected-UDP send
   to observe ICMP port-unreachable, or broadcast variant if justified).
3. Obtain the exact `.264` image/binary to compare `diagd` port/protocol, or
   stop pursuing `diagd` and move to Phase 2 custom image work.

Reproducer script: `scripts/phase1/probe_diagd_unlock.py`; safety tests:
`tests/test_phase1_diagd_probe.py`. Full suite after this probe: **36 tests
pass**.
