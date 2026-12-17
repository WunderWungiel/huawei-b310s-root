#!/usr/bin/env python3
"""Phase 1 read-only live API probe (GET-only, authenticated + unauthenticated).

Uses credentials from secrets/router.env, writes raw responses under the
gitignored recon/private/phase1/raw/, and a machine-readable summary to
recon/private/phase1/probes.json. Never sends state-changing requests.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import requests
from huawei_lte_api.Connection import Connection

ROOT = Path(__file__).resolve().parents[2]
SECRETS = ROOT / "secrets"
OUT_DIR = ROOT / "recon" / "private" / "phase1"
RAW_DIR = OUT_DIR / "raw"
ENV_FILE = SECRETS / "router.env"

# Explicit read-only GET allowlist. Do not add control/reboot/reset/restore/
# upload/password/switch-setting endpoints here.
PROBE_PATHS = [
    "api/syslog/querylog",
    "api/syslog/processlog",
    "api/syslog/downlog",
    "api/security/acls",
    "api/diagnosis/tracerouteresult",
    "api/monitoring/status",
    "api/device/information",
    "api/device/basic_information",
    "api/online-update/status",
    "api/webserver/SesTokInfo",
]

STUB_MARKER = b"update_newPage"
STUB_LENGTH = 11467
ANOMALY_PATTERNS = (
    b"stack trace",
    b"traceback",
    b"segmentation fault",
    b"command not found",
    b"/bin/sh",
    b"root:",
    b"exception",
)


def load_env() -> dict[str, str]:
    env = dict(os.environ)
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env.setdefault(key.strip(), value.strip())
    return env


def response_shape(body: bytes, content_type: str) -> str:
    if not body:
        return "empty"
    stripped = body.lstrip()
    if b"<html" in stripped[:200].lower() or STUB_MARKER in body:
        return "html_stub" if STUB_MARKER in body else "html"
    if stripped.startswith(b"<?xml") or stripped.startswith(b"<response"):
        return "xml"
    if stripped[:1] in (b"{", b"["):
        return "json"
    if "application/json" in content_type.lower():
        return "json"
    if "xml" in content_type.lower():
        return "xml"
    try:
        stripped.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def is_stub(body: bytes) -> bool:
    return len(body) == STUB_LENGTH and STUB_MARKER in body


def slug(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", path.strip("/"))


def probe_once(
    session: requests.Session,
    base: str,
    path: str,
    auth: str,
    raw_dir: Path,
) -> dict[str, Any]:
    url = f"{base}/{path}"
    try:
        resp = session.get(url, timeout=30, allow_redirects=True)
        body = resp.content
        status = resp.status_code
        content_type = resp.headers.get("Content-Type", "")
        error = ""
    except requests.RequestException as exc:
        body = b""
        status = 0
        content_type = ""
        error = type(exc).__name__

    shape = response_shape(body, content_type)
    raw_path = raw_dir / f"{auth}-{slug(path)}.bin"
    raw_path.write_bytes(body)
    low = body.lower()
    hits = [p.decode() for p in ANOMALY_PATTERNS if p in low]
    stub = is_stub(body)
    notable = []
    if error:
        notable.append(f"error:{error}")
    if auth == "unauth" and status == 200 and shape in ("xml", "json", "text") and not stub:
        notable.append("unauth_non_stub_200")
    if hits:
        notable.append("patterns:" + ",".join(hits))
    if stub:
        notable.append("index_stub")
    return {
        "endpoint": path,
        "auth": auth,
        "method": "GET",
        "status": status,
        "content_type": content_type,
        "length": len(body),
        "response_shape": shape,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "raw_file": str(raw_path.relative_to(ROOT)),
        "error": error,
        "notable": notable,
    }


def main() -> int:
    env = load_env()
    base = env["ROUTER_URL"].rstrip("/")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []

    # 1) Unauthenticated GET probes.
    anon = requests.Session()
    for path in PROBE_PATHS:
        results.append(probe_once(anon, base, path, "unauth", RAW_DIR))

    # 2) Authenticated GET probes (login is the only POST, inside Connection).
    http = requests.Session()
    with Connection(
        env["ROUTER_URL"],
        username=env["ROUTER_USER"],
        password=env["ROUTER_PASSWORD"],
        requests_session=http,
        timeout=30,
    ):
        for path in PROBE_PATHS:
            results.append(probe_once(http, base, path, "auth", RAW_DIR))

    out_file = OUT_DIR / "probes.json"
    out_file.write_text(json.dumps({"probes": results}, indent=2, ensure_ascii=False) + "\n")

    for item in results:
        extra = ",".join(item["notable"])
        print(
            f"{item['auth']:6} {item['status']:>3} {item['response_shape']:8} "
            f"{item['length']:>6} {item['endpoint']}" + (f" [{extra}]" if extra else "")
        )
    print(f"written: {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
