#!/usr/bin/env python3
"""Phase 1 read-only live API probe (GET-only, auth + unauth + token + CVE checks).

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

# Explicit read-only GET allowlists. Do not add control/reboot/reset/restore/
# upload/password/mode/ping/traceroute endpoints here.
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

# CVE-2018-7921 read-only checks: unauthenticated config XML files.
CVE_CONFIG_PATHS = [
    "config/deviceinformation/config.xml",
    "config/dialup/config.xml",
    "config/global/config.xml",
    "config/global/net-type.xml",
    "config/lan/config.xml",
    "config/pcassistant/config.xml",
    "config/voice/config.xml",
    "config/wifi/configure.xml",
]

# Read-only GET endpoints probed with a token-only (unauthenticated) session.
TOKEN_GET_PATHS = [
    "api/cradle/status-info",
    "api/device/information",
    "api/monitoring/status",
    "api/security/acls",
    "api/syslog/querylog",
    "api/online-update/configuration",
    "api/device/device-feature-switch",
    "api/global/module-switch",
]

# Authenticated hidden WebUI page GET checks.
PAGE_PATHS = [
    "html/switchDebugMode.html",
    "html/switchProjectMode.html",
    "html/logsetting.html",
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
    if stripped.startswith(b"<?xml") or stripped.startswith(b"<response") or stripped.startswith(b"<error"):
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


def error_code(body: bytes, shape: str) -> str:
    """Return Huawei API error code, 'xml_error'/'json_error', or '' for data."""
    if shape == "xml":
        m = re.search(rb"<error>\s*(?:<code>([^<]*)</code>)?", body)
        if m:
            return m.group(1).decode(errors="ignore").strip() if m.group(1) else "xml_error"
        return ""
    if shape == "json":
        try:
            parsed = json.loads(body.decode("utf-8"))
        except Exception:
            return ""
        if isinstance(parsed, dict) and (
            "error" in parsed or "errcode" in parsed or "code" in parsed
        ):
            value = parsed.get("code", parsed.get("errcode"))
            return str(value) if value not in (None, "") else "json_error"
    return ""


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
        resp = session.get(url, timeout=30, allow_redirects=False)
        body = resp.content
        status = resp.status_code
        content_type = resp.headers.get("Content-Type", "")
        location = resp.headers.get("Location", "")
        error = ""
    except requests.RequestException as exc:
        body = b""
        status = 0
        content_type = ""
        location = ""
        error = type(exc).__name__

    shape = response_shape(body, content_type)
    api_error = error_code(body, shape)
    raw_path = raw_dir / f"{auth}-{slug(path)}.bin"
    raw_path.write_bytes(body)
    low = body.lower()
    hits = [p.decode() for p in ANOMALY_PATTERNS if p in low]
    stub = is_stub(body)
    notable = []
    if error:
        notable.append(f"error:{error}")
    if 300 <= status < 400:
        notable.append("redirect")
    if auth in ("unauth", "token") and status == 200 and shape in ("xml", "json") and not stub and not api_error:
        notable.append("unauth_non_error_200")
    if hits:
        notable.append("patterns:" + ",".join(hits))
    if stub:
        notable.append("index_stub")
    try:
        raw_rel = str(raw_path.relative_to(ROOT))
    except ValueError:
        raw_rel = str(raw_path)
    return {
        "endpoint": path,
        "auth": auth,
        "method": "GET",
        "status": status,
        "content_type": content_type,
        "length": len(body),
        "response_shape": shape,
        "api_error": api_error,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "raw_file": raw_rel,
        "final_url": url if status < 300 or status >= 400 else url,
        "redirect_location": location if 300 <= status < 400 else "",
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
    for path in CVE_CONFIG_PATHS:
        results.append(probe_once(anon, base, path, "unauth", RAW_DIR))

    # 2) Token-only GET probes using unauthenticated SesTokInfo (CVE-2018-7921).
    token_session = requests.Session()
    try:
        token_resp = token_session.get(f"{base}/api/webserver/SesTokInfo", timeout=30, allow_redirects=False)
        ses_match = re.search(r"<SesInfo>([^<]+)</SesInfo>", token_resp.text)
        tok_match = re.search(r"<TokInfo>([^<]+)</TokInfo>", token_resp.text)
        if ses_match and tok_match:
            ses = ses_match.group(1)
            cookie_val = ses.split("=", 1)[1] if ses.startswith("SessionID=") else ses
            token_session.headers.update(
                {
                    "Cookie": f"SessionID={cookie_val}",
                    "__RequestVerificationToken": tok_match.group(1),
                    "X-Requested-With": "XMLHttpRequest",
                }
            )
            for path in TOKEN_GET_PATHS:
                results.append(probe_once(token_session, base, path, "token", RAW_DIR))
    except requests.RequestException:
        pass

    # 3) Authenticated GET probes (login is the only POST, inside Connection).
    http = requests.Session()
    with Connection(
        env["ROUTER_URL"],
        username=env["ROUTER_USER"],
        password=env["ROUTER_PASSWORD"],
        requests_session=http,
        timeout=30,
    ):
        for path in PROBE_PATHS + PAGE_PATHS:
            results.append(probe_once(http, base, path, "auth", RAW_DIR))

    out_file = OUT_DIR / "probes.json"
    out_file.write_text(json.dumps({"probes": results}, indent=2, ensure_ascii=False) + "\n")

    for item in results:
        extra_parts = list(item["notable"])
        if item["api_error"]:
            extra_parts.append(f"api_error:{item['api_error']}")
        if item["redirect_location"]:
            extra_parts.append(f"->{item['redirect_location']}")
        extra = ",".join(extra_parts)
        print(
            f"{item['auth']:6} {item['status']:>3} {item['response_shape']:8} "
            f"{item['length']:>6} {item['endpoint']}" + (f" [{extra}]" if extra else "")
        )
    print(f"written: {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
