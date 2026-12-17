# Phase 1 static binary audit (unpacked stock image)

Date: 2026-12-17. Read-only analysis of `firmware/unpacked/` from the generic
EU B310s-22 `21.333.01.00.00` image (Phase 0 fallback). The live device runs
`21.333.01.00.264`; findings from `.00` binaries are leads, not proof about
`.264`. No device interaction was performed for this report.

Raw inventory (gitignored): `recon/private/phase1/static-audit.json`, produced
by `scripts/phase1/static_audit.py`.

## Scope produced by the committed script

`scripts/phase1/static_audit.py` automatically scans:

- `app/bin/webserver` — ELF 32-bit ARM, stripped, 134,768 bytes, SHA-256
  `d9f056c308c8c091fc8e9ccad79521621b7a5fd5012ed52ece1883fdd0ee811f`:
  strings/endpoints/paths/keywords, dynamic symbols, dangerous-import filter,
  and printable route-table pairs from `.data.rel.ro`.
- All other ELF files under `app/bin/` (35 binaries total; 26 with keyword or
  dangerous-import hits) for dangerous imports and a small keyword set.
- All ELF `.so` files under `app/lib/` (28 libraries total; 19 with
  endpoints/keywords/dangerous-import hits).

Ghidra disassembly/decompilation cited below is **manual ad-hoc analysis** of
the `.00` binaries; the Ghidra project/scripts are not committed, so those
specific call-site claims are not reproduced by `static_audit.py`.

## Webserver: imports and sinks (script + manual Ghidra)

Dangerous/relevant dynamic symbols filtered by the script:
`dlopen`, `osa_strncat_s`, `osa_system` (plus the full symbol list in JSON:
`osa_str_check_postbody*`, `osa_str_check_post_special`, `osa_str_html_encode`,
`cl_xmlParse`, etc.).

### Manual Ghidra finding: `osa_system` call site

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

## Webserver: route dispatch table

The committed script extracts 33 printable route pairs from `.data.rel.ro`
(`vaddr 0x20958`, file offset `0x1f958`): string key + code handler pointer.
Handler offsets below are file offsets/ELF virtual addresses (Thumb entry
bit set; Ghidra adds image base `0x10000`).

| Route key | Handler |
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
| `publickey` | `0x7bad` |
| `converged-status` | `0x12de9` |
| `current-language` | `0x12cb9` |
| `homepage` | `0x12f39` |
| `storage-setitem` | `0x14505` |
| `storage-getitem` | `0x1305d` |
| `module-switch` | `0x132bd` |
| `createdir` | `0x14e29` |
| `deletefile` | `0x152e1` |
| `sdcapacity` | `0x15615` |
| `sdcard` | `0x15fa9` |
| `Check_file_exist` | `0x14bf9` |
| `getpath` | `0x1543d` |
| `sdfilestate` | `0x16c61` |
| `uploadflag` | `0x16ee1` |
| `sdcardsamba` | `0x179a5` |
| `share-account` | `0x189c1` |
| `printerlist` | `0x17b75` |
| `dlna-setting` | `0x18dd1` |

### Manual Ghidra finding: `input_event` handler

`FUN_00016c70` (file offset `0x16c70`, route `input_event`) requires an
authenticated-ish context pointer (`param_1` / session struct), accepts
`param_2 == 2` (POST-style) and an XML body, reads one child node, requires
its value to be a single character `'0'` or `'1'`, calls `atoi`, then calls
`FUN_00016be4()`. No shell/system call is visible in this handler. It looks
like a screen/input-event state setter, not a root vector by itself.

## `device` binary: diagnosis command execution (manual static lead)

`app/bin/device` (scanned by script: `osa_system` import hit) contains
ping/traceroute handlers and imports `osa_system` and `system`. Relevant
strings:

- `ping '%s' -s %d -c 3 -W %d %s`
- `%s 1>/var/pingres.txt 2>>/var/pingres.txt&& echo __finished__ >>/var/pingres.txt ||  echo __error__ >>/var/pingres.txt`
- `echo traceroute to \"%s\" >/var/pingres.txt`
- `%s -n '%s' -m %d -w %d`
- allowlist: `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./-:`
- endpoint/keyword strings: `diagnosis`, `tracerouteresult`, `ping`, `traceroute`

`FUN_0002d180` (manual Ghidra; ping path) parses XML fields `target`,
`packetsize`, `timeout`, `fragment`, then:

- Checks the target length (`<= 0x3f`) and every character against the
  allowlist above before constructing and running the `ping ...` command.
- Validates packet size (1..9000), timeout (1..9), fragment length (<=1).
- Writes results to `/var/pingres.txt` via `osa_system`.

Update 2026-12-17: manual decompilation of the `traceroute` handler (route
table pointer `0x1d82d` -> ELF `0x1d82c`) confirmed it enforces the same
strict server-side target allowlist (`a-zA-Z0-9./-:`, length `<=0x3f`,
`osa_str_check_postbodyEX`) after parsing `target`, `maxhops` (1..100), and
`timeout` (2..10), before building `%s -n '%s' -m %d -w %d` and spawning a
worker thread. The target is embedded inside single quotes; no allowlist
bypass was found offline. See `recon/phase1e-traceroute.md` for offline details
and the controlled live probe result (benign `127.0.0.1` accepted; single
canary rejected at CSRF token layer, not retried).

## `diagd` binary: hidden telnet launch (manual static lead)

`app/bin/diagd` (14 KB; script keyword hit) is a UDP diagnostic/unlock server
and contains:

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

## Script scan results: binaries and libraries

The script found dangerous-import/keyword hits in `app/bin`: `atproxy`
(`osa_system`, `popen`), `device`, `diagd`, `led`, `multiupg`, `npdaemon`
(`telnet`, `popen`), `pppd`, `sysguard`, `syswatch`, `update`, `wl` (plus
additional `debug`/`password` keyword-only hits in 26 of 35 binaries).

In `app/lib` (19 of 28 libraries with hits), notable dangerous imports and
keywords include:

- `libwebsdk.so`: `dlopen`, `execv`, `system`, keywords `osa_system`, `debug`,
  `password`, `syslog`, `command`.
- `libwebsdk_postevent.so`: `osa_system`.
- `libwebsdk_syswatchapi.so`: `execl`, `system`.
- `libpublicapi.so`: `dlopen`, `execl`; `libshared.so`: `execvp`.
- `libcradlecall_api.so`, `libnetplatform.so`, `libnvram.so`,
  `libplatform.so`, `libpppcapi.so`: `system`.
- `libwl.so`: `execl`, `execvp`, `osa_strncat_s`, `popen`.
- `libiupnp.so`: `popen`.

The script's library endpoint extraction found no API route strings in the
`.so` files (API routes appear mostly in the front-end assets and in other
binaries).

## Conclusions / Phase 1 static leads

1. **`device` diagnosis ping/traceroute** — user-controlled host passed into
   shell commands; ping and traceroute both enforce a strict allowlist in
   `.00` (traceroute confirmed 2026-12-17 in `recon/phase1e-traceroute.md`).
   Live benign loopback traceroute was accepted; injection canary was rejected
   at the CSRF layer and not retried, so live `.264` validation parity remains
   unproven; low-value lead unless a refreshed-token canary is approved.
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
