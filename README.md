# huawei-b310s-root

Security research and custom firmware for the **Huawei B310s-22** LTE CPE:
how I got persistent root on my own router **without opening the case**, and
every script, probe, and note from the process.

**Status: root achieved.** The device now runs a custom-built firmware image
with root telnet on TCP 23 (login `root`, kitchen default password
`changemerightnow` — change it after first login; no SSH daemon ships with
the image, use ADB or Entware `dropbear` if you need it). Identity
(serial/IMEI/MAC) and NVRAM untouched; a verified stock rollback image stays
staged.

**Want to do this to your own B310s-22?** Follow `docs/reproduce.md`.

## How it works (short version)

1. **Recon** — unpacked a stock `21.333.01.00.00` image, mapped the WebUI
   (local update enabled, config backup), and confirmed the image is signed
   with the long-leaked Huawei update keypair (key id `778a8d17…`).
2. **Tried the soft-exploit routes first** — CVE-2018-7921 (confirmed still
   unpatched, info disclosure only), `device/mode` telnet switch (blocked on
   21.333), `/CGI` debug switch (removed), token-only POST (rejected), the
   hidden `diagd` UDP unlock protocol (fully reverse-engineered, but silent
   on this unit), and ping/traceroute shell injection (server-side allowlist
   holds). None yielded root. Details: `docs/research.md` and
   `docs/diagd-protocol.md`.
3. **Built a custom image instead** — ModFW kitchen `v7r11` base + a
   B310s-22 overlay, only `System`/`APP`/`WEBUI` partitions replaced,
   header versions spoofed to the installed `21.333.01.00.264`, re-signed
   with the leaked keypair. Details: `docs/firmware-build.md`.
4. **Flashed via the authenticated WebUI local update** with a staged,
   verified stock rollback image first. Attempt 1 failed cleanly (wrong
   `_MRE5` sign suffix); attempt 2 with `WEBUI_17.100.09.00.03_CPE`
   succeeded (`OnlineUpdateStatus=90`). Details:
   `docs/flash-and-rollback.md`.

## Repository layout

| Path | Contents |
| --- | --- |
| `docs/research.md` | Full research write-up: recon, attack surface, what failed and why |
| `docs/reproduce.md` | Step-by-step guide: stock B310s-22 to rooted custom firmware |
| `docs/diagd-protocol.md` | Reverse-engineered `diagd` UDP unlock protocol (HDLC/FCS-16 framing, command table, NVRAM hazards) |
| `docs/firmware-build.md` | Custom image build pipeline, signing, provenance, offline validation |
| `docs/flash-and-rollback.md` | Gated flash/rollback runbook + live attempt records |
| `scripts/phase0/` | Device snapshot, WebUI recon, firmware acquisition (read-only except config backup) |
| `scripts/phase1/` | Static audit, read-only/live probes, `diagd` protocol helpers |
| `scripts/phase2/` | Firmware image parser/serializer and build pipeline + B310s-22 overlay |
| `scripts/phase3/` | Offline rollback staging/verification |
| `tests/` | 121 unit tests, including a tracked-file device-identifier scan |

Gitignored by design: `secrets/` (credentials, identifiers, config backup),
`firmware/` (images, signing kit, third-party tooling), `recon/private/`
(raw HTTP/UDP dumps), `.venv/`.

## Safety rules this project follows

- **Never write NVRAM/IMEI/RF calibration.** Only `System`/`APP`/`WEBUI`
  partitions are flashed; `diagd` type `0x47` (writes NV item `0x0f`) is
  prohibited.
- Stage and verify a stock rollback image before any flash.
- Live mutating actions are approval-gated, one-shot, never auto-retried;
  the probe scripts are not safe to re-run casually against a live device.
- No secrets, identifiers, raw dumps, or firmware binaries in git.

## Tests

```bash
uv venv .venv
uv pip install --python .venv/bin/python huawei-lte-api
.venv/bin/python -m unittest discover -s tests -v
```

## License

[MIT](LICENSE) — scripts, tests, and documentation in this repository.
Third-party firmware/tooling (kitchen, balongflash, signing kit, Huawei
images) is not part of this repository's content and remains under its own
respective terms.
