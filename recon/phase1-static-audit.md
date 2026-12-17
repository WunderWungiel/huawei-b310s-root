# Phase 1 static binary audit (unpacked stock image)

Date: 2026-12-17. Read-only analysis of `firmware/unpacked/` from the generic
EU B310s-22 `21.333.01.00.00` image (Phase 0 fallback). The live device runs
`21.333.01.00.264`; findings from `.00` binaries are leads, not proof about
`.264`. No device interaction was performed for this report.

Raw inventory (gitignored): `recon/private/phase1/static-audit.json`, produced
by `scripts/phase1/static_audit.py`.

## Artifacts audited

- `app/bin/webserver` — ELF 32-bit ARM, stripped, 134,768 bytes, SHA-256
  `d9f056c308c8c091fc8e9ccad79521621b7a5fd5012ed52ece1883fdd0ee811f`.
- `app/bin/device`, `app/bin/diagd`, and other `app/bin/*` ELF binaries
  scanned for dangerous symbols and keywords.
- `app/lib/libwebsdk*.so`, `libplatform.so`, `libnetplatform.so` scanned for
  endpoint/command strings.

## Webserver: imports and sinks

Dangerous/relevant dynamic symbols in `webserver`:

- `osa_system` (imported; one Thumb call site found at file offset `0xb22a`
  inside `FUN_0001b134`, Ghidra address `0x1b22a`).
- `osa_strncat_s`, `osa_str_check_postbody`, `osa_str_check_postbodyEX`,
  `osa_str_check_post_special`, `osa_str_html_encode`.
- XML helpers (`cl_xmlParse`, `cl_xmlGetNodeChildByName`, ...), `dlopen`.

### `osa_system` call site

`FUN_0001b134` (caller `FUN_0001b4b4`) is reached for requests whose URL
contains both `updataredirect=` and `/html/redirect.html`. It:

1. Extracts digits after `?randid=` (max 10 chars) and parses with `strtoul`.
2. Opens `/proc/app_proc/prsite/rand` read-only and checks whether that number
   is listed there.
3. If found, builds `echo -n %u >%s 2>/dev/null` with a numeric value and a
   fixed path (`/proc/app_proc/prsite/rand`) and calls `osa_system`.
4. Stores an `updataredirect=` value in a fixed-size array.

The `osa_system` format uses a numeric argument and a constant path, so this
specific call is not an obvious command-injection sink. It is a write path to
`/proc/app_proc/prsite/rand` gated by a value already present in that file.

## Webserver: route dispatch table and handlers

A route dispatch table exists in `.data.rel.ro` at ELF vaddr `0x20958`
(file offset `0x1f958`): pairs of string pointer + handler pointer. Entries
observed (handler file offsets are Thumb entry addresses; Ghidra shows `+0x10000`):

| Route key | Handler (file offset) |
| --- | --- |
| `login` | `0x5fe1` |
| `logout` | `0x6d39` |
| `state-login` | `0x4fe1` |
| `password` | `0x64c5` |
| `challenge_login` | `0x5495` |
| `authentication_login` | `0x7cd9` |
| `password_scram` | `0x46cd` |
| `remind` | `0x44ed` |
| `hilink_login` | `0x4e15` |
| `input_event` | `0x6c71` |
| `screen_state` | `0x4419` |
| `white_list_switch` | `0x8499` |
| `pwd` | `0x76e5` |
| `SesTokInfo` | `0x4205` |
| `publickey` | `0x7bad` (approx.; table entry at `0x1f9d0`) |
| `converged-status` | `0x12de9` (table at `0x1f9e0`) |
| `current-language` | `0x12cb9` |
| `homepage` | `0x12f39` |
| `storage-setitem` | `0x14505` |
| `storage-getitem` | `0x1305d` |
| `module-switch` | `0x132bd` |

### `input_event` handler

`FUN_00016c70` (file offset `0x16c70`, route `input_event`) requires an
authenticated-ish context pointer (`param_1` / session struct), accepts
`param_2 == 2` (POST-style) and an XML body, reads one child node, requires
its value to be a single character `'0'` or `'1'`, calls `atoi`, then calls
`FUN_00016be4()`. No shell/system call is visible in this handler. It looks
like a screen/input-event state setter, not a root vector by itself.

## `device` binary: diagnosis command execution (high-interest lead)

`app/bin/device` contains ping/traceroute handlers and imports `osa_system`
and `system`. Relevant strings:

- `ping '%s' -s %d -c 3 -W %d %s`
- `%s 1>/var/pingres.txt 2>>/var/pingres.txt&& echo __finished__ >>/var/pingres.txt ||  echo __error__ >>/var/pingres.txt`
- `echo traceroute to \"%s\" >/var/pingres.txt`
- `%s -n '%s' -m %d -w %d`
- allowlist: `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./-:`
- endpoint/keyword strings: `diagnosis`, `tracerouteresult`, `ping`, `traceroute`

`FUN_0002d180` (ping path, Ghidra address; file offset `~0x1d180`) parses XML
fields `target`, `packetsize`, `timeout`, `fragment`, then:

- Checks the target length (`<= 0x3f`) and every character against the
  allowlist above before constructing and running the `ping ...` command.
- Validates packet size (1..9000), timeout (1..9), fragment length (<=1).
- Writes results to `/var/pingres.txt` via `osa_system`.

The `traceroute` command strings and handler exist in the same binary and use
a similar `%s -n '%s' -m %d -w %d` format; the allowlist is referenced from
the ping function, and traceroute validation/allowlist sharing was not fully
confirmed from the `.00` binary. Because the shell command embeds the target
inside single quotes, any bypass of the allowlist (or a different validation
path in `.264`) would be a command-injection candidate. Do not send diagnosis
requests until the traceroute handler and live `.264` validation are checked.

## `diagd` binary: hidden telnet launch (high-interest lead)

`app/bin/diagd` (14 KB, UDP diagnostic/unlock server) contains:

- `busybox telnetd -b %s -p 8023 -l sh &`
- `NV_Read  TYPE_CPE_TELNET_SWITCH_NVIM_STRU failed`
- `NV_Write  TYPE_CPE_TELNET_SWITCH_NVIM_STRU failed`
- `diagd_cversion_check_passwd open_telnet ERROR!`
- `diagd_cversion_check_passwd AT_SetDatalock ERROR!`
- `diagd_cversion_unlock pwd is not %d`
- `atproxy &`

This indicates a diagnostic unlock flow that can start `telnetd` on port 8023
bound to the LAN IP (`%s`) running `sh` as root if the unlock password/datalock
check succeeds and the telnet NVRAM switch is written. This is the strongest
static root lead found so far, but it is gated by an unlock password protocol
and likely only reachable via the `diagd` UDP interface, not the WebUI alone.
It needs protocol reverse-engineering and a live `.264` reachability check.

## Other binaries with keyword hits

`scripts/phase1/static_audit.py` flagged `osa_system`/`popen`/`telnet`/`shell`
in: `atproxy`, `device`, `diagd`, `led`, `multiupg`, `npdaemon`, `pppd`,
`sysguard`, `syswatch`, `update`, `wl`. `libwebsdk.so` contains `osa_system`
and `TSP_XML_RegDebugFunc`; `libwebsdk_postevent.so` contains `osa_system`.

## Conclusions / Phase 1 static leads

1. **`device` diagnosis ping/traceroute** — user-controlled host passed into
   shell commands; ping validation has a strict allowlist, traceroute path
   needs confirmation; live `.264` may differ. Candidate for controlled test
   only after owner approval.
2. **`diagd` diagnostic unlock / telnetd port 8023** — static root path if the
   UDP unlock protocol/password can be reproduced; requires reverse-engineering
   and live reachability check.
3. **`webserver` route handlers** — no direct shell sink found in `input_event`;
   `osa_system` redirect/randid write is numeric/fixed-path; many API endpoints
   are likely implemented in other binaries (`device`, etc.) or libraries, not
   just `webserver`.
4. **Version caveat** — all static findings come from generic `.00` binaries;
   exact `.264` binaries remain unsourced. Cross-check with live probes and
   WebUI assets before any exploit attempt.

No credentials, device identifiers, or raw dumps are included in this note.
