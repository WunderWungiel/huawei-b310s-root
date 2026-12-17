# Phase 1 — `diagd` UDP unlock protocol (offline reverse engineering)

Date: 2026-12-17. Static/offline analysis only: **no packets or HTTP requests
were sent to the device for this report**. Analyzed binary is the generic EU
B310s-22 `21.333.01.00.00` `app/bin/diagd` (14,340 bytes, ELF 32-bit ARM,
stripped; SHA-256 recorded by `scripts/phase1/static_audit.py`). The live unit
runs `21.333.01.00.264`; differences are possible and reachability on `.264`
has not been tested.

Reproducer for the frame math and request layout:
`scripts/phase1/diagd_protocol.py`; tests:
`tests/test_phase1_diagd_protocol.py` (the FCS table test compares against the
unpacked binary when present). Ghidra decompilation used for the control-flow
analysis was ad-hoc, like the manual findings in `recon/phase1-static-audit.md`.

## Executive summary

- `diagd` opens a **UDP socket bound to `0.0.0.0:1280`** and replies to the
  source address/port of the received datagram.
- Packets are **HDLC/PPP-framed**: `0x7e` flags, `0x7d` byte escaping, and a
  standard **PPP FCS-16** (reflected poly `0x8408`, init `0xffff`, final XOR
  `0xffff`, little-endian on the wire, good residue `0xf0b8`).
- Request type is the first decoded byte. The command table at `.data 0x4000`
  has 9 entries: `0x40`-`0x48`. Types **`0x40` and `0x47` are the two unlock
  command variants** handled by `diagd_cversion_unlock` at `0x159c`.
- Unlock requires an **8-character datalock password** at payload offset
  `0x0b`, validated by sending `AT^DATALOCK=<pwd>` (type `0x40`) or
  `AT^DATALOCK=<pwd>,1` (type `0x47`) through `atproxy`/`libwebsdk.so`. The
  kitchen's own scripts derive an 8-digit code with `huaweicalc -3 <IMEI>` for
  `AT^DATALOCK`, so this is almost certainly the unit's flash/datalock code.
  It was not read or computed here.
- On password success the handler runs `system("atproxy &")`, reads
  `lan / config.dhcps.ipaddress`, validates it as an IPv4 address, and runs
  `system("busybox telnetd -b <lan-ip> -p 8023 -l sh &")` — a root shell bound
  to the LAN IP on **TCP 8023**.
- **NVRAM warning:** unlock type `0x47` with payload byte 1 equal to `1` also
  performs `NV_Read`/`NV_Write` of **NV item `0x0f`**
  (`TYPE_CPE_TELNET_SWITCH_NVIM_STRU`) to value `0x0001`. That is a
  persistent NVRAM write and conflicts with the project rule not to modify
  NVRAM; it must not be sent without explicit owner override. Type `0x40`
  (and type `0x47` with byte 1 != `1`) skips that NV write, but still issues
  the AT datalock command and, on success, launches `atproxy` and `telnetd`.

## Static evidence map

ELF virtual addresses (equal to file offsets for `.text` here):

| Address | Role |
| --- | --- |
| `0x0ed4` | `main`: logs `diagd main start`, calls UDP init, starts UDP receive loop (`diagd main: start udp server`). |
| `0x1bc4` | UDP init: `socket(AF_INET, SOCK_DGRAM, 0)`, `bind` to `0.0.0.0:1280` (stores host halfword `5` at `sin_port`, wire bytes `05 00`). Socket fd stored at `.data 0x42e4` (initialized `-1`). |
| `0x1c58` | `recvfrom` wrapper; peer `sockaddr` stored at `.bss 0x42f4`. |
| `0x1c88` | `sendto` wrapper: sends reply to the stored peer address using the same socket. |
| `0x1c54` | UDP-loop init stub (returns 0). |
| `0x0df0` | UDP receive/dispatch loop: `recvfrom` up to 1024 bytes, `parse_hdlc_packet`, fallback to raw buffer on parse failure, then `udp_handle_request`. |
| `0x0ca8` | `udp_handle_request`: logs hex dump, decodes/answers via `FUN_11930` + `FUN_119f8` (`gen_hdlc_packet`), then `sendto`. |
| `0x1ac4` | `parse_hdlc_packet`: flag/escape decode + FCS check. |
| `0x19f8` | `gen_hdlc_packet`: appends PPP FCS-16, escapes `0x7d`/`0x7e`, wraps in `0x7e` flags. |
| `.data 0x40e4` | 256-entry little-endian `uint16` CRC table; matches reflected `0x8408` PPP FCS table. |
| `0x11930` | Request decode/dispatch: normalizes type, finds table entry, calls stage handler, copies response. |
| `0x117c4` | Finds command-table entry matching request byte 0. |
| `0x1184c` | Per-entry stage state machine (see caveat below). |
| `.data 0x40d8` | Dispatch context: `{normalized_type=0x32, table_ptr=0x4000, count=9}`. |
| `.data 0x4000` | 9 × 24-byte dispatch entries. |
| `0x159c` | `diagd_cversion_unlock` (request types `0x40`/`0x47`). |
| `0x1488` | `diagd_cversion_check_passwd` wrapper. |
| `0x1440` | Reads/writes NV item `0x0f` = `{1,0}` (telnet switch). |
| `0x1510` | Formats unlock response status (`OK`/`Fail`/`Wait`). |
| `0x14dc` | Initializes 32-byte unlock response from request type. |

Library helpers used by the path:

- `libwebsdk.so` `AT_SetDatalock` (`0x2e418`) formats `AT^DATALOCK=%s` and
  `AT_SetDatalockEx` (`0x2e4b0`) formats `AT^DATALOCK=%s,%d`; both submit via
  the AT-server message queue and treat a parsed response status of `2` as
  success.
- `libwebsdk.so` `cfg_get_config` reads `lan / config.dhcps.ipaddress`.
- `libnetplatform.so` `JudgeValidHostIpAddress` validates a dotted-quad IPv4
  address (max 15 chars, exactly 4 decimal octets, first octet non-zero,
  <= 223 and != 127).
- Static process supervision: `app/bin/syswatch` contains `diagd` in its
  process list; `system/etc/huawei_process_start` starts `syswatch`, so
  `diagd` is expected to be running on stock. Not confirmed live on `.264`.

## Wire format

### UDP/TCP

- UDP, `0.0.0.0:1280` (`sin_port` bytes `05 00` = port 1280; matches public
  reports that older Huawei `diagd` listens on UDP 1280).
- Replies go to the request's source IP/port.
- No TCP listener is present in this binary despite unused TCP-related
  strings/imports.

### HDLC frame

1. `0x7e` start flag.
2. Escaped bytes of `(payload || FCS little-endian)`; any `0x7d` or `0x7e` byte
   is emitted as `0x7d`, `byte ^ 0x20`.
3. `0x7e` end flag.

FCS-16 is PPP/HDLC FCS-16: reflected polynomial `0x8408`, init `0xffff`,
final XOR `0xffff`, sent low byte first. Processing the payload plus its FCS
from init `0xffff` yields residue `0xf0b8`. The parser checks `out_len > 2`
and the `0xf0b8` residue. On parse failure, `udp_server` logs
`parse_hdlc_packet failed, try it anyway` and retries with the raw buffer.

### Command table (type at payload byte 0)

| Byte 0 | Handler | Action |
| --- | --- | --- |
| `0x40` | `0x159c` | Unlock via `AT_SetDatalock(pwd)` -> `AT^DATALOCK=<pwd>` |
| `0x41` | `0x1250` | `AT_QrySimlockStatus` |
| `0x42` | `0x1218` | `AT_QrySimlockData` |
| `0x43` | `0x1060` | `AT_ActiveSimlock` |
| `0x44` | `0x0f74` | `AT_DeactiveSimlock` |
| `0x45` | `0x0f0c` | `TEST` response |
| `0x46` | `0x13b0` | `AT_sn` |
| `0x47` | `0x159c` | Unlock via `AT_SetDatalockEx(pwd)`; byte 1 == 1 additionally writes NV `0x0f` |
| `0x48` | `0x1320` | `AT_Authver` |

Normalization (`0x116fc`): byte 0 values `0x01..0x32` and `0x40..0x48`
normalize to protocol `0x32`; `0xf5` normalizes to `0x36`; others pass
through. Only normalized `0x32` matches the dispatch context, and only the
nine table types above are present.

### Unlock request (`0x159c`)

Decoded payload layout (20 bytes minimum; no explicit length check in the
handler, but `strlen(payload + 0x0b)` must equal 8):

| Offset | Size | Meaning |
| --- | --- | --- |
| `0x00` | 1 | Request type: `0x40` or `0x47` |
| `0x01` | 1 | Subcommand byte; only used by `0x47`: must be `1` to trigger NV `0x0f` write |
| `0x02` | 9 | Unused by the unlock handler (zeros in tested framing) |
| `0x0b` | 8 | 8-char datalock password (ASCII; no NUL inside) |
| `0x13` | 1 | NUL terminator so `strlen(payload + 0x0b) == 8` |

`scripts/phase1/diagd_protocol.py` builds this layout and frames it offline.

### Unlock response

Handler `0x1510` writes a fixed 32-byte response (`0x14dc` copies request
byte 0 to response byte 0, zeroes the rest, and sets response length `0x20`):

| Offset | Meaning |
| --- | --- |
| `0x00` | Echo of request type (`0x40` or `0x47`) |
| `0x01` | `0` (`0x14dc` zeroes the header) |
| `0x05` | `0` |
| `0x0b` | NUL-terminated status string: `OK`, `Fail`, or `Wait` |
| rest | zero padding to 32 bytes |

Status semantics in `0x159c`:

- **`OK`** (internal result 0): password length was 8, `diagd_cversion_check_passwd`
  returned 0, and the handler proceeded to `atproxy &` and the telnetd launch
  block; it also resets the RAM retry counter. `OK` does **not** guarantee
  port 8023 opened: if `cfg_get_config` or the IPv4 check fails, the handler
  skips `telnetd` but still returns `OK`.
- **`Fail`** (internal result 1): password length != 8, or the AT datalock
  check failed (the check-failure path increments the RAM retry counter;
  wrong length does not).
- **`Wait`** (internal result 2): retry counter already > 2 at entry
  (0-based counter `.bss 0x42f0`; three failed check-passwd attempts allowed).
  Counter is reset on success or reboot.

Unlock side effects on password success:

1. `system("atproxy &")`.
2. `cfg_get_config("lan", "config.dhcps.ipaddress", buf, &len)`.
3. `JudgeValidHostIpAddress` must return 1.
4. `snprintf`/`system("busybox telnetd -b <lan-ip> -p 8023 -l sh &")`.
5. Reset retry counter; send 32-byte `OK` response.

Type `0x47` with byte 1 == `1` additionally calls `0x1440` before the
telnetd launch: `NV_Read(0x0f, buf, 2)`, then sets `buf[0]=1` and calls
`NV_Write(0x0f, buf, 2)`. Static strings confirm item `0x0f` is
`TYPE_CPE_TELNET_SWITCH_NVIM_STRU`. **That is a persistent NVRAM write.**
Type `0x40` does not call `0x1440`; type `0x47` with byte 1 != `1` returns
success from `0x1488` before calling `0x1440`.

## Static caveats

- **Live `.264` binary unavailable.** All findings are from generic
  `.00`. The live device may have a rebuilt/patched `diagd`; exact behavior
  must be confirmed by an approved live probe.
- **Per-type dispatch state machine quirk:** table entries start with stage
  state `+4 = 0`; `0x1184c` sets it to 1 and calls callback `+8` (all entries
  have only callback `+8`; `+0xc`/`+0x10` are zero). Subsequent packets of
  the same type hit empty stages: stage 1 returns without response, stage 2
  returns error and cycles state back to 0. The practical implication is to
  send a single unlock packet per attempt and not assume rapid retries reach
  the handler; verify on `.264`.
- **Datalock password is not in the `diagd` binary.** It is passed through to
  `AT^DATALOCK` and checked by the modem/AT service. The kitchen's
  `patchblocked.sh` uses `huaweicalc -3 <IMEI>` only on rooted images; no
  code was computed, read, or committed here. Keep any real code out of git.
- **NVRAM rule conflict:** do not use the `0x47` + byte 1 = `1` path without
  an explicit owner override of the no-NVRAM-write rule. Type `0x40` avoids
  `NV_Write` but still changes runtime state (AT command, `atproxy`, and on
  success a root `telnetd` on 8023) and therefore still needs separate
  approval before any live packet.

## Proposed approval-gated live tests (not executed)

Update 2026-12-17: the first minimal test below was subsequently approved and
executed once; it timed out with no UDP response (HTTP reachable, TCP
22/23/5555/8023 closed before/after). See `recon/phase1c-diagd-probe.md`.
A separately approved follow-up sent one type `0x45` (`TEST`) HDLC frame and
also got no UDP response; see `recon/phase1d-diagd-test.md`. No further live
packet was sent after those probes.

1. **Protocol confirmation only (minimal mutation):** one UDP datagram to
   `192.168.8.1:1280` containing one valid HDLC frame of type `0x40`, with an
   eight-character intentionally invalid/placeholder password (no real
   datalock code). Expect an HDLC-framed 32-byte response with type `0x40`
   and status `Fail` (or `Wait` if the RAM counter was already saturated).
   State change: one `AT^DATALOCK=<wrong>` AT attempt and one RAM counter
   increment; no `NV_Write`, no expected telnetd. Rollback: none persistent;
   reboot clears RAM counter if desired. If an unexpected `OK` occurs (e.g.,
   datalock effectively disabled), check TCP `8023` and close/reboot using the
   approved rollback plan.
2. **Only after step 1 succeeds and the owner approves the valid code:**
   one type `0x40` frame with the real 8-character datalock code (derived
   locally from the device's IMEI or supplied by owner; never committed).
   Expect `OK`, TCP `8023` listening on the LAN IP, and root `sh`; rollback by
   terminating `telnetd`/rebooting from the shell. This path does not call
   `NV_Write`.
3. **Do not send type `0x47` with byte 1 == `1`** unless the owner explicitly
   approves the persistent NV item `0x0f` write. Do not send repeated probe
   packets because of the dispatch state-machine quirk above.

## Verification

- Offline module: `scripts/phase1/diagd_protocol.py` (no network code).
- Tests: `tests/test_phase1_diagd_protocol.py` (FCS check vector, escape/
  roundtrip, bad-FCS rejection, request layout, response parse, plus a
  conditional assertion that the extracted CRC table at `.data 0x40e4`
  matches the Python table).
- Full suite: `.venv/bin/python -m unittest discover -s tests -v` — 30 tests
  passed after adding this.
