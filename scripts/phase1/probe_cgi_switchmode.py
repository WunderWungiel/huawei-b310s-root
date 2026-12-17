#!/usr/bin/env python3
"""Phase 1b controlled /CGI switchMode probe (owner-approved).

Sends the documented `sw_debug_mode.xml` payload once to POST /CGI, records
the response, monitors LAN reachability for a possible reboot, checks common
debug ports by TCP connect only (no data sent), and compares authenticated
snapshots before/after. Raw responses stay under gitignored
recon/private/phase1b/. Does not send any additional mutating request.
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
from huawei_lte_api.Connection import Connection

from probe_token_post import changed_fields, load_env, response_shape

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "recon" / "private" / "phase1b"
RAW_DIR = OUT_DIR / "raw"

SWITCH_MODE_ENABLE_XML = (
    b'<?xml version="1.0" encoding="UTF-8" ?>\n'
    b'<api version="1.0">\n'
    b"  <header>\n"
    b"    <function>switchMode</function>\n"
    b"  </header>\n"
    b"  <body>\n"
    b"    <request>\n"
    b"      <switchType>1</switchType>\n"
    b"    </request>\n"
    b"  </body>\n"
    b"</api>\n"
)

SNAPSHOT_ENDPOINTS = (
    "api/device/information",
    "api/device/basic_information",
    "api/device/boot_time",
    "api/system/deviceinfo",
    "api/monitoring/status",
)
CHECK_PORTS = (23, 8023, 5555, 22)
MONITOR_SECONDS = 90
POLL_SECONDS = 2


def cgi_post(
    session: requests.Session,
    base: str,
    body: bytes,
    label: str,
    raw_dir: Path,
) -> dict[str, Any]:
    url = f"{base}/CGI"
    try:
        resp = session.post(
            url,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=10,
            allow_redirects=False,
        )
        content = resp.content
        status = resp.status_code
        content_type = resp.headers.get("Content-Type", "")
        location = resp.headers.get("Location", "")
        error = ""
    except requests.RequestException as exc:
        content = b""
        status = 0
        content_type = ""
        location = ""
        error = type(exc).__name__

    shape = response_shape(content, content_type)
    errcode = ""
    if shape in ("xml", "text"):
        match = re.search(rb"<errcode>\s*([^<]*)\s*</errcode>", content)
        if match:
            errcode = match.group(1).decode(errors="ignore").strip()
    raw_dir.mkdir(parents=True, exist_ok=True)
    raw_path = raw_dir / f"{label}-CGI.bin"
    raw_path.write_bytes(content)
    try:
        raw_rel = str(raw_path.relative_to(ROOT))
    except ValueError:
        raw_rel = str(raw_path)
    return {
        "endpoint": "CGI",
        "method": "POST",
        "label": label,
        "status": status,
        "content_type": content_type,
        "length": len(content),
        "response_shape": shape,
        "errcode": errcode,
        "body_sha256": hashlib.sha256(content).hexdigest(),
        "raw_file": raw_rel,
        "redirect_location": location if 300 <= status < 400 else "",
        "error": error,
    }


def port_states(host: str, ports: tuple[int, ...] = CHECK_PORTS, timeout: float = 1.5) -> dict[str, bool]:
    states: dict[str, bool] = {}
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            states[str(port)] = sock.connect_ex((host, port)) == 0
    return states


def http_reachable(session: requests.Session, base: str, timeout: float = 3.0) -> bool:
    try:
        resp = session.get(
            f"{base}/api/webserver/SesTokInfo",
            timeout=timeout,
            allow_redirects=False,
        )
        return resp.status_code == 200
    except requests.RequestException:
        return False


def take_auth_snapshot(env: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    http = requests.Session()
    with Connection(
        env["ROUTER_URL"],
        username=env["ROUTER_USER"],
        password=env["ROUTER_PASSWORD"],
        requests_session=http,
        timeout=15,
    ) as conn:
        for path in SNAPSHOT_ENDPOINTS:
            try:
                out[path] = {"ok": True, "value": conn.get(path)}
            except Exception as exc:  # noqa: BLE001 - report per-endpoint failure
                out[path] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return out


def compare_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[str]]:
    changes: dict[str, list[str]] = {}
    for path in SNAPSHOT_ENDPOINTS:
        pre_entry = before.get(path, {})
        post_entry = after.get(path, {})
        if pre_entry.get("ok") and post_entry.get("ok"):
            changed = changed_fields(pre_entry["value"], post_entry["value"])
            if changed:
                changes[path] = changed
        elif pre_entry.get("ok") != post_entry.get("ok"):
            changes[path] = ["availability_changed"]
    return changes


def main() -> int:
    env = load_env()
    base = env["ROUTER_URL"].rstrip("/")
    host = urlparse(base).hostname or ""
    if not host:
        raise SystemExit("ROUTER_URL has no hostname")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    session = requests.Session()
    if not http_reachable(session, base):
        raise SystemExit("device not reachable before probe")
    pre_ports = port_states(host)
    pre_snapshot = take_auth_snapshot(env)

    started = time.monotonic()
    cgi = cgi_post(session, base, SWITCH_MODE_ENABLE_XML, "switchmode-enable", RAW_DIR)

    time.sleep(1.0)
    first_reachable = http_reachable(session, base)
    reachable_after = first_reachable
    reconnected_after_seconds: float | None = None
    if reachable_after:
        time.sleep(1.0)
    else:
        deadline = time.monotonic() + MONITOR_SECONDS
        while time.monotonic() < deadline:
            time.sleep(POLL_SECONDS)
            if http_reachable(session, base):
                reachable_after = True
                reconnected_after_seconds = round(time.monotonic() - started, 1)
                break

    post_ports = port_states(host)
    post_snapshot: dict[str, Any] = {}
    if reachable_after:
        post_snapshot = take_auth_snapshot(env)
    changes = compare_snapshots(pre_snapshot, post_snapshot)

    boot_changed = (
        "boot_time" in changes.get("api/device/boot_time", [])
        or "availability_changed" in changes.get("api/device/boot_time", [])
    )

    result = {
        "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cgi_response": cgi,
        "reachability": {
            "before": True,
            "first_check_after_post": first_reachable,
            "after_monitor": reachable_after,
            "reconnected_after_seconds": reconnected_after_seconds,
            "monitor_seconds": MONITOR_SECONDS,
        },
        "ports": {"before": pre_ports, "after": post_ports},
        "snapshot_changed_fields": changes,
        "boot_time_changed": boot_changed,
        "snapshots": {"before": pre_snapshot, "after": post_snapshot},
    }
    out_file = OUT_DIR / "cgi-switchmode.json"
    out_file.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    out_file.chmod(0o600)

    print(
        "cgi status=%s shape=%s errcode=%s length=%s error=%s"
        % (
            cgi["status"],
            cgi["response_shape"],
            cgi["errcode"] or "-",
            cgi["length"],
            cgi["error"] or "-",
        )
    )
    print(
        "reachability first_after_post=%s after_monitor=%s reconnected_after=%s"
        % (first_reachable, reachable_after, reconnected_after_seconds)
    )
    print("ports_before=%s" % json.dumps(pre_ports, sort_keys=True))
    print("ports_after=%s" % json.dumps(post_ports, sort_keys=True))
    print("boot_time_changed=%s" % boot_changed)
    print("changed_fields=%s" % (json.dumps(changes, sort_keys=True) if changes else "{}"))
    print(f"written: {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
