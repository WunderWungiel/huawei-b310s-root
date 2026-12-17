# Phase 0 firmware + toolchain notes

All binaries/tooling are stored under gitignored `firmware/` and are not
committed. Fetch/build/unpack is reproducible via
`scripts/phase0/fetch_firmware.sh`.

## Stock image acquired (fallback generic EU, not exact .264)

- Listing/provenance: <https://androiddatahost.com/hu8ft/> —
  `Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA.zip` (41.11 MB,
  uploaded from Spain; original Huawei update file inside).
- Direct ZIP URL:
  `https://androiddatahost.com/wp-content/uploads/Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA.zip`
- ZIP SHA-256: `a6d8e6f30b2358955f25d43b13071cf8628c5d0236065222fa71b16ff63169f2`
- Inside: `B310s-22_UPDATE_21.333.01.00.00.BIN` (70,731,220 bytes)
- BIN SHA-256: `e4a2b4710f577e7cb7e5dc8a945147fe93a480936ca44a1b6239f1616e0fa299`
- The ZIP also contains `Credits.txt` / `How to Flash.txt` pointing at
  huaweistockrom.com (Miracle Box/Volcano Box instructions — not used; soft
  WebUI/multicast route is the plan).
- **Open follow-up:** installed firmware is `21.333.01.00.264`; this image is
  `21.333.01.00.00` (V200R001B333D01SP00C00). Per spec this generic EU
  `21.333.x` image is the accepted fallback, with NVRAM untouched and staged
  rollback; exact `.264` image still to source if possible.

## Toolchain acquired

| Tool | Source | Pinned commit | Notes |
| --- | --- | --- | --- |
| `huawei_balong_modfw_kitchen` | https://github.com/Huawei-LTE-routers-mods/huawei_balong_modfw_kitchen | `65635281685a80d65f2f3b951a87d0b1a98bc8e4` | V7R11 base present; shell builder |
| `balongflash` | https://github.com/forth32/balongflash | `bf43faa4b5f60205a7950b8ecee5fe81a3226239` | Built successfully with `make`; `balong_flash` |
| `qhuaweiflash` | https://github.com/forth32/qhuaweiflash | `54ec963fd3f4b101feb625df3634cf81c6e07ca7` | Qt GUI sources cloned, not built yet |
| `README` (community docs) | https://github.com/Huawei-LTE-routers-mods/README | `58fe0c6e9d55354528e45f8b7e869badff0826a4` | Contains V7R11 flashing/signing guide |

## Offline image parse (`balong_flash -m`)

Output saved to `firmware/balongflash-map.txt`:

- Firmware file code: `d (FW_WEBUI)`
- Signature: 3222 bytes
- Public-key hash: `778A8D175E602B7B779D9E05C330B5279B0661BF2EED99A20445B366D63DD697`
  — **matches the leaked key id `778a8d17…` from the spec** (the image is
  signed with that key id; confirms the signing premise offline).
- Firmware version: `21.333.01.00.00`
- Platform: `BV7R11C`
- Build date: `2018.08.21 04:04:45`
- Header: version 1, compatibility code `HWEW11.1`

| # | Offset | Size | Name |
| --- | --- | --- | --- |
| 00 | `0000005c` | 180,518 | `Fastboot` |
| 01 | `0002c240` | 7,316 | `M3Boot_R11` |
| 02 | `0002df3c` | 2,048 | `M3Boot-ptable` |
| 03 | `0002e7a0` | 5,447,808 | `Kernel_R11` |
| 04 | `005612e8` | 10,592,187 | `VxWorks_R11` |
| 05 | `00f7c73c` | 47,292 | `M3Image_R11` |
| 06 | `00f88074` | 2,376,332 | `DSP_R11` |
| 07 | `011cc7ec` | 2,347,796 | `Nvdload_R11` |
| 08 | `01409fe0` | 25,928,704 | `System` |
| 09 | `02cc75b8` | 10,921,472 | `APP` |
| 10 | `037330f0` | 12,844,032 | `WEBUI` |

**NVRAM-like/excluded partitions:** the image has no explicit `nvram`/`NVD`
partition. `Nvdload_R11` is NVRAM-loader/boot-side and must be excluded from
any future flashing; `Fastboot`, `M3Boot_R11`, `M3Boot-ptable`, `DSP_R11`,
and `VxWorks_R11` are boot/modem components and also outside the Phase 2
modification target. Only `System`, `APP`, and `WEBUI` are modified by the
kitchen (kitchen copies original `system`/`app`/`webui`, overlays changes,
and repacks those three cpio images). Final signed image partition set still
needs verification before flashing.

## Extracted filesystem

`firmware/unpacked/{system,app,webui}` (25 MB / 11 MB / 20 MB):

- `System` and `APP` are SVR4 ASCII cpio; `WEBUI` is cpio containing gzipped
  web assets under `WebApp/common/{html,js,config,...}`.
- **Webserver binary located:** `firmware/unpacked/app/bin/webserver`
  — ELF 32-bit LSB ARM EABI5, stripped, 134,768 bytes,
  SHA-256 `d9f056c308c8c091fc8e9ccad79521621b7a5fd5012ed52ece1883fdd0ee811f`.
  - `strings` shows `/api/filemanager/upload`, `/api/nvramul.cgi`,
    `/api/user/login`, `/api/user/authentication_login`,
    `/api/webserver/SesTokInfo`, `/api/monitoring/status`,
    `/api/online-update/status`, `/nvramul.cgi`, `/system/bin/linker`, etc.
  - `input_event` string is present (Phase 1 candidate to inspect).
  - No `device/mode` / telnet / adbd strings in `webserver` (corresponds to
    blocked live endpoint; kitchen adds adb/telnet separately).
- Other binaries in `app/bin`: `update`, `multiupg`, `nvram`, `notify_server`,
  `router`, etc.; `system/bin` has `busybox`, `mksh`, `toolbox`, `ip`,
  `iptables`, modules `ctf.ko`, `snd_soc_balong.ko`; no telnetd/adbd/dropbear
  in stock.
- `app/config/update/config.xml` has `<localupdate_enabled>1</localupdate_enabled>`
  and `<force_update_enabled>1</force_update_enabled>`.
- Stock WEBUI contains `configuration.html.gz`, `update_local.html.gz`,
  `configuration.js.gz`, `update_local.js.gz` (matching live hidden pages).

## Phase 2 / signing follow-ups left open

- Leaked keypair / `make_pkg_secure_1.3` (4pda link in community README:
  post `p=62139559`, key hash `778a8d17…`) not yet downloaded; public-key
  hash match confirms key id, but private key acquisition is still TODO.
- `qhuaweiflash` Qt GUI not built yet (only needed for version spoof/edit
  later); version-spoof/sign/verify and WebUI/multicast acceptance remain
  [TODO] for Phase 2/3.
- Kitchen requires a B310 device overlay (none in repo yet; existing
  overlays are E-series) — Phase 2 work item.
- Exact installed `.264` image still to source; generic `.00` image is the
  accepted fallback with staged rollback.
