# Phase 0 scripts

All device-facing scripts are read-only except the explicit configuration
backup export. Secrets and raw dumps are written only under gitignored
`secrets/` and never printed in full.

## Setup

```bash
uv venv .venv
uv pip install --python .venv/bin/python huawei-lte-api
cp secrets/router.env.example secrets/router.env  # then fill locally; never commit
chmod 600 secrets/router.env
```

`secrets/router.env` contains:

```ini
ROUTER_URL=http://192.168.8.1
ROUTER_USER=admin
ROUTER_PASSWORD=...
```

## Device snapshot + config backup

```bash
.venv/bin/python scripts/phase0/device_snapshot.py
```

Writes:

- `secrets/device-snapshot.json` — raw responses for read-only API/config calls
- `secrets/device-secrets.md` — identity, radio state, backup checksum
- `secrets/webui-config-backup.bak` — WebUI config backup from `POST api/device/control` `Control=3` + `GET /nvram.bak`

Exit codes: `0` ok, `2` info endpoint failed, `3` identifier mismatch,
`4` config backup failed.
