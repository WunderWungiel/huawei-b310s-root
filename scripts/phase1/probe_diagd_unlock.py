#!/usr/bin/env python3
"""Phase 1c owner-approved minimal `diagd` protocol probe.

Sends exactly ONE HDLC-framed UDP datagram to port 1280 containing request
type 0x40 with a deliberately invalid placeholder 8-char password. Does not
use request type 0x47 / no NV write path. Records response, checks common
debug ports by connect-only before/after, and keeps raw bytes under gitignored
recon/private/phase1c/.
"""

from __future__ import annotations

import json
import socket
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

import diagd_protocol

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "recon" / "private" / "phase1c"
RAW_DIR = OUT_DIR / "raw"
ENV_FILE = ROOT / "secrets" / "router.env"

CHECK_PORTS = (22, 23, 5555, 8023)
TARGET_UDP_PORT = diagd_protocol.DIAGD_UDP_PORT
DUMMY_PASSWORD = "ZZZZZZZZ"
RECV_TIMEOUT = 3.0


def load_env() -> dict[str, str]:
    import os

    env = dict(os.environ)
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env.setdefault(key.strip(), value.strip())
    return env


def port_states(
    host: str, ports: tuple[int, ...] = CHECK_PORTS, timeout: float = 1.5
) -> dict[str, bool]:
    states: dict[str, bool] = {}
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            states[str(port)] = sock.connect_ex((host, port)) == 0
    return states


def http_reachable(host: str, timeout: float = 3.0) -> bool:
    try:
        resp = requests.get(
            f"http://{host}/api/webserver/SesTokInfo",
            timeout=timeout,
            allow_redirects=False,
        )
        return resp.status_code == 200
    except requests.RequestException:
        return False


def preflight_ok(pre_ports: dict[str, bool], http_ok: bool) -> bool:
    if not http_ok:
        return False
    if pre_ports.get("8023"):
        return False
    return True


def build_probe_frame() -> bytes:
    return diagd_protocol.frame_unlock_request(0x40, 0, DUMMY_PASSWORD)


def send_single_udp(
    host: str, port: int, frame: bytes, timeout: float = RECV_TIMEOUT
) -> dict[str, Any]:
    """Send exactly one datagram; wait once for a response; never retry."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sent = sock.sendto(frame, (host, port))
        try:
            data, addr = sock.recvfrom(0x400)
        except socket.timeout:
            return {
                "sent_once": sent == len(frame),
                "sent_len": sent,
                "response": b"",
                "source": "",
                "error": "timeout",
            }
    return {
        "sent_once": sent == len(frame),
        "sent_len": sent,
        "response": data,
        "source": f"{addr[0]}:{addr[1]}",
        "error": "",
    }


def decode_response(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {"decoded": False, "error": "no response"}
    try:
        payload = diagd_protocol.decode_frame(raw)
        req_type, status = diagd_protocol.parse_unlock_response(payload)
    except ValueError as exc:
        return {"decoded": False, "error": str(exc), "payload": ""}
    return {
        "decoded": True,
        "request_type": f"0x{req_type:02x}",
        "status": status,
        "payload_len": len(payload),
    }


def main() -> int:
    env = load_env()
    base = env["ROUTER_URL"].rstrip("/")
    host = urlparse(base).hostname or ""
    if not host:
        raise SystemExit("ROUTER_URL has no hostname")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    frame = build_probe_frame()
    pre_http = http_reachable(host)
    pre_ports = port_states(host)
    if not preflight_ok(pre_ports, pre_http):
        print(
            "aborted before send: preflight failed "
            f"http={pre_http} ports={json.dumps(pre_ports, sort_keys=True)}"
        )
        return 2

    (RAW_DIR / "diagd-invalid-pwd-request.bin").write_bytes(frame)
    udp = send_single_udp(host, TARGET_UDP_PORT, frame)
    raw_response = udp.pop("response")
    if raw_response:
        (RAW_DIR / "diagd-invalid-pwd-response.bin").write_bytes(raw_response)
    parsed = decode_response(raw_response)

    time.sleep(1.0)
    post_ports = port_states(host)
    post_http = http_reachable(host)

    result = {
        "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target_udp_port": TARGET_UDP_PORT,
        "request_type": "0x40",
        "password_kind": "intentionally-invalid-placeholder",
        "request_frame_len": len(frame),
        "udp": {k: v for k, v in udp.items() if k != "response"},
        "response_len": len(raw_response),
        "response_parsed": parsed,
        "http_reachable": {"before": pre_http, "after": post_http},
        "ports": {"before": pre_ports, "after": post_ports},
    }
    out_file = OUT_DIR / "diagd-invalid-pwd.json"
    out_file.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    out_file.chmod(0o600)

    print(
        "udp_sent_once=%s sent_len=%s source=%s error=%s response_len=%s"
        % (
            udp["sent_once"],
            udp["sent_len"],
            udp["source"] or "-",
            udp["error"] or "-",
            len(raw_response),
        )
    )
    if parsed.get("decoded"):
        print(
            "decoded type=%s status=%s payload_len=%s"
            % (parsed["request_type"], parsed["status"], parsed["payload_len"])
        )
    else:
        print("decoded=false error=%s" % parsed.get("error", "unknown"))
    print("ports_before=%s" % json.dumps(pre_ports, sort_keys=True))
    print("ports_after=%s" % json.dumps(post_ports, sort_keys=True))
    print("http_reachable before=%s after=%s" % (pre_http, post_http))
    print(f"written: {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
