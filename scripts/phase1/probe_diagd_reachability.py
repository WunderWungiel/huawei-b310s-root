#!/usr/bin/env python3
"""Phase 1f owner-approved `diagd` connected-UDP reachability probe.

Sends exactly ONE HDLC-framed UDP datagram to port 1280 containing request
type 0x45 (TEST, no password/AT/UNLOCK/NV path) over a connected UDP socket,
so an ICMP port-unreachable can be observed as `ECONNREFUSED` instead of only
a silent timeout. Records the outcome, checks common debug ports by
connect-only before/after, and keeps raw bytes under gitignored
recon/private/phase1f/.
"""

from __future__ import annotations

import errno
import json
import socket
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import diagd_protocol
from probe_diagd_unlock import (
    CHECK_PORTS,
    RECV_TIMEOUT,
    TARGET_UDP_PORT,
    decode_response,
    http_reachable,
    load_env,
    port_states,
    preflight_ok,
)

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "recon" / "private" / "phase1f"
RAW_DIR = OUT_DIR / "raw"

REQUEST_TYPE = diagd_protocol.TEST_REQUEST_TYPE


def build_probe_frame() -> bytes:
    return diagd_protocol.encode_frame(diagd_protocol.build_test_request())


def send_connected_udp(
    host: str, port: int, frame: bytes, timeout: float = RECV_TIMEOUT
) -> dict[str, Any]:
    """Send exactly one connected-UDP datagram; classify reply/ICMP/timeout."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, port))
        sent = sock.send(frame)
        try:
            data = sock.recv(0x400)
        except (ConnectionRefusedError, OSError) as exc:
            if isinstance(exc, ConnectionRefusedError) or exc.errno == errno.ECONNREFUSED:
                return {
                    "sent_once": sent == len(frame),
                    "sent_len": sent,
                    "response": b"",
                    "outcome": "icmp_port_unreachable",
                    "error": "connection_refused",
                }
            if isinstance(exc, socket.timeout) or exc.errno == errno.EAGAIN:
                return {
                    "sent_once": sent == len(frame),
                    "sent_len": sent,
                    "response": b"",
                    "outcome": "timeout",
                    "error": "timeout",
                }
            return {
                "sent_once": sent == len(frame),
                "sent_len": sent,
                "response": b"",
                "outcome": "os_error",
                "error": type(exc).__name__,
                "errno": exc.errno,
            }
    return {
        "sent_once": sent == len(frame),
        "sent_len": sent,
        "response": data,
        "outcome": "response",
        "error": "",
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

    (RAW_DIR / "diagd-reachability-request.bin").write_bytes(frame)
    udp = send_connected_udp(host, TARGET_UDP_PORT, frame)
    raw_response = udp.pop("response", b"")
    if raw_response:
        (RAW_DIR / "diagd-reachability-response.bin").write_bytes(raw_response)
    parsed = decode_response(raw_response)

    time.sleep(1.0)
    post_ports = port_states(host)
    post_http = http_reachable(host)

    result: dict[str, Any] = {
        "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target_udp_port": TARGET_UDP_PORT,
        "request_type": f"0x{REQUEST_TYPE:02x}",
        "request_kind": "TEST-connected-udp-reachability-no-password-no-AT-no-NV",
        "request_frame_len": len(frame),
        "udp": udp,
        "response_len": len(raw_response),
        "response_parsed": parsed,
        "http_reachable": {"before": pre_http, "after": post_http},
        "ports": {"before": pre_ports, "after": post_ports},
    }
    out_file = OUT_DIR / "diagd-reachability.json"
    out_file.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    out_file.chmod(0o600)

    print(
        "udp_sent_once=%s sent_len=%s outcome=%s error=%s response_len=%s"
        % (
            udp["sent_once"],
            udp["sent_len"],
            udp["outcome"],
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
