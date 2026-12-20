# Reproduction guide — stock B310s-22 to rooted custom firmware

Everything needed to go from a stock Huawei B310s-22 (tested on the Polish
"Play" unit running `21.333.01.00.264`) to a rooted device running the custom
image, using only soft routes (no case opening, no soldering). Read
`docs/research.md` for background and `docs/flash-and-rollback.md` for the
full safety procedure.

**Read the risks before starting:**

- Flashing always carries brick risk. The WebUI local-update route failed
  *cleanly* in testing (wrong signature was rejected, device unchanged), but
  that is a sample of one device.
- **Never modify NVRAM/IMEI/RF calibration.** This pipeline only replaces the
  `System`/`APP`/`WEBUI` partitions and leaves all boot/modem/NV partitions
  byte-identical; keep it that way.
- The image is version-spoofed (headers say `.264`, payload is generic EU
  `.00`) to pass downgrade checks — a stock Huawei tool may therefore behave
  unexpectedly with it.
- Huawei 21.333 firmware writes an anti-downgrade efuse bit on *some* device
  variants; do not flash Zong/other carrier-specific images onto a global
  device (community-documented, see kitchen issue #1).
- Stage the rollback image (step 3) *before* any live upload.

## 0. What you need

- The router on your LAN (`http://192.168.8.1`) and its WebUI admin
  credentials.
- A Linux box with: `git`, `curl`, `unzip`, `cpio`, `make` + a C compiler,
  `unrar` (or `7z`), and Python 3.
- This repository.
- The one manual download: the **`make_pkg_secure_v1_3` signing kit** (4pda
  forum post `p=62139559`, linked from the pinned
  `Huawei-LTE-routers-mods/README` guide) — it contains the leaked Huawei
  update-signing keypair. Everything else is fetched automatically.

## 1. Fetch and unpack the stock image + tooling

```bash
bash scripts/phase0/fetch_firmware.sh
```

This clones the pinned tooling (`huawei_balong_modfw_kitchen` @
`6563528…`, `balongflash`, `qhuaweiflash`, the community README repo),
downloads the generic EU stock image
`Huawei_B310S-22_TCPU-V200R001B333D01SP00C00_05015KVV_MIRA.zip`
(SHA-256 `a6d8e6f3…69f2`), verifies both ZIP and BIN hashes, builds
`balong_flash`, and unpacks the `System`/`APP`/`WEBUI` cpios into
`firmware/unpacked/{system,app,webui}`.

Then extract the signing kit so that `sign`, `private.key`, and `public.key`
land at `firmware/tooling/make_pkg_secure_v1_3/`:

```bash
unrar x firmware/acquire/make_pkg_secure_v1_3.rar firmware/tooling/
# verify: sha256sum firmware/acquire/make_pkg_secure_v1_3.rar
#   expected 3168b704812f0a8eccc06b316c79eb165fcca22725adafafc549052656ca3c6f
# public key hash must equal:
#   778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697
sha256sum firmware/tooling/make_pkg_secure_v1_3/public.key
```

## 2. Build the custom image (offline)

```bash
uv venv .venv
uv pip install --python .venv/bin/python huawei-lte-api
.venv/bin/python scripts/phase2/build_firmware.py
```

The script installs the tracked B310s-22 overlay
(`scripts/phase2/overlay/b310s-22_21.333.01.00.00/`) into the kitchen's
`v7r11` base, builds the three cpios, splices them into the stock image
(replacing only `System`/`APP`/`WEBUI`), rewrites every partition header
version to `:BV7R11C:21.333.01.00.264`, signs with
`WEBUI_17.100.09.00.03_CPE`, validates the full 11-partition set (CRCs,
sizes, key hash, byte-identical untouched partitions), and writes:

- `firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN`
- `firmware/build/phase2/manifest.json` + `balong_flash -m` log

**Do not** change the `_CPE` sign suffix — a `_MRE5`-signed image was
rejected by the device in the first live attempt.

Sanity check the output yourself:

```bash
firmware/tooling/balongflash/balong_flash -m \
  firmware/build/phase2/B310s-22_UPDATE_21.333.01.00.264_MOD.BIN
```

Expect: file code `FW_WEBUI`, key hash `778A8D17…`, version
`21.333.01.00.264`, all 11 partitions.

## 3. Stage and verify the rollback (offline)

```bash
.venv/bin/python scripts/phase3/stage_rollback.py
.venv/bin/python scripts/phase3/stage_rollback.py --verify   # must print PASS
```

This produces the preferred rollback image (stock payload with header
versions spoofed to `.264`, re-signed) under `firmware/rollback/phase3/`,
plus a preserved byte-identical stock `.00` copy and manifests/logs.

## 4. Flash via WebUI local update

Follow `docs/flash-and-rollback.md` sections 3-4 exactly: record a read-only
preflight baseline (keep it out of git), then in an authenticated session
open `/html/update_local.html`, upload the custom BIN, and poll
`GET /api/monitoring/check-notifications`:

- `60` update progressing → device goes offline (~t+20 s) → back at ~t+200 s
- `90` successful — done
- `70` failed — device stays stock; stop, do not retry blindly

After the reboot, verify: HTTP reachable, LAN/Wi-Fi work, SIM/LTE unchanged,
and identity fields (serial/IMEI/MAC) match the baseline.

## 5. Log in and take stock

The kitchen image starts `telnetd -l login -b 0.0.0.0` on **TCP 23**:

```
telnet 192.168.8.1
login: root
Password: changemerightnow
```

`changemerightnow` is the kitchen's public default (it ships in
`base/v7r11/root/system/usr/default_files/passwd_def`). **Change it after
first login** — the live password is `/data/userdata/passwd`, copied from
`passwd_def` on first boot; replace the root hash there (e.g. generate a
SHA-512-crypt hash and edit the file, or run `passwd` if your busybox
supports it against that file) and reconnect to confirm.

There is **no SSH** in the image — no dropbear/sshd ships with the kitchen
base. Your options:

- **ADB**: present (`/system/xbin/adbd`); start it from the telnet shell with
  the `adb` helper command.
- **dropbear/openssh via Entware**: once the router has internet, run
  `entware install` on the router and `opkg install dropbear`; the bootstrap
  is already on the image.
- Plain telnet over your trusted LAN is the kitchen's intended access
  method; avoid exposing TCP 23 outside the LAN (the stock firewall keeps it
  LAN-side).

Other post-flash notes:

- Hostname is `huawei-b310`; the kitchen toolset (`busybox`, `curl`,
  `dnsmasq`, `openvpn`, `stubby`, `atc` for AT commands) is under
  `/system/bin` and `/system/xbin`.
- `entware install` needs a working WAN route; on the reference unit LTE was
  `NO SERVICE` before and after the flash (pre-existing, unrelated).
- `WifiCountry` may change to `ALL` (generic base default); set it back in
  the WebUI if you care.

## 6. Roll back (if ever needed)

Same WebUI local-update flow with
`firmware/rollback/phase3/B310s-22_UPDATE_21.333.01.00.264_ROLLBACK.BIN` —
full procedure and stop conditions in `docs/flash-and-rollback.md`
section 6. Never restore `nvram.bak` / call `api/nvramul.cgi`.
