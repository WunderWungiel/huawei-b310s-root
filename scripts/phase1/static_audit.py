#!/usr/bin/env python3
"""Phase 1 read-only static audit of the unpacked Huawei B310s-22 binaries.

Reads firmware/unpacked/app/bin/webserver (and all ELF binaries under
firmware/unpacked/app/bin) and writes a JSON inventory to the gitignored
recon/private/phase1/static-audit.json. Does not touch the device.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP_BIN = ROOT / "firmware" / "unpacked" / "app" / "bin"
OUT = ROOT / "recon" / "private" / "phase1" / "static-audit.json"

DANGEROUS_SYMBOLS = ("system", "popen", "exec", "osa_system", "osa_strncat", "dlopen")
INTERESTING_KEYWORDS = (
    "input_event",
    "osa_system",
    "CGI",
    "telnet",
    "adbd",
    "developer",
    "debug",
    "shell",
    "password",
    "logview",
    "syslog",
    "diagnosis",
    "filemanager",
    "nvramul",
    "online-update",
    "java_script",
    "command",
    "popen",
)
ENDPOINT_RE = re.compile(r"(?:^|/)(?:api/[A-Za-z0-9_./?=&-]+|[A-Za-z0-9_.-]+\.cgi)")
PATH_RE = re.compile(r"^/[A-Za-z0-9_./-]+$")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def run(cmd: list[str]) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def parse_strings(text: str) -> list[dict[str, object]]:
    items: list[dict[str, object]] = []
    for line in text.splitlines():
        m = re.match(r"^\s*([0-9a-fA-F]+)\s+(.*)$", line)
        if not m:
            continue
        items.append({"offset": int(m.group(1), 16), "text": m.group(2)})
    return items


def extract_endpoints(strings: list[dict[str, object]]) -> list[dict[str, object]]:
    found: dict[str, list[int]] = {}
    for item in strings:
        text = str(item["text"])
        for m in ENDPOINT_RE.finditer(text):
            ep = m.group(0).lstrip("/")
            found.setdefault(ep, []).append(int(item["offset"]))
    return [
        {"endpoint": ep, "offsets": sorted(set(offsets))}
        for ep, offsets in sorted(found.items())
    ]


def extract_paths(strings: list[dict[str, object]]) -> list[dict[str, object]]:
    out = []
    for item in strings:
        text = str(item["text"])
        if PATH_RE.match(text):
            out.append({"path": text, "offset": int(item["offset"])})
    return out


def extract_keywords(strings: list[dict[str, object]]) -> dict[str, list[dict[str, object]]]:
    hits: dict[str, list[dict[str, object]]] = {}
    for kw in INTERESTING_KEYWORDS:
        low = kw.lower()
        matches = [
            {"offset": int(item["offset"]), "text": str(item["text"])}
            for item in strings
            if low in str(item["text"]).lower()
        ]
        if matches:
            hits[kw] = matches
    return hits


def dynamic_symbols(binary: Path) -> list[str]:
    out = run(["readelf", "-Ws", str(binary)])
    syms = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[6] == "UND":
            syms.append(parts[7].split("@")[0])
    return sorted(set(syms))


def audit_binary(binary: Path) -> dict[str, object]:
    strings = parse_strings(run(["strings", "-a", "-t", "x", str(binary)]))
    return {
        "path": str(binary.relative_to(ROOT)),
        "sha256": sha256(binary),
        "size": binary.stat().st_size,
        "endpoints": extract_endpoints(strings),
        "paths": extract_paths(strings),
        "keywords": extract_keywords(strings),
        "dynamic_symbols": dynamic_symbols(binary),
    }


def main() -> int:
    webserver = APP_BIN / "webserver"
    result: dict[str, object] = {
        "webserver": audit_binary(webserver),
        "binaries": [],
    }
    for binary in sorted(APP_BIN.iterdir()):
        if not binary.is_file() or binary.name == "webserver":
            continue
        if not binary.read_bytes()[:4] == b"\x7fELF":
            continue
        strings = parse_strings(run(["strings", "-a", "-t", "x", str(binary)]))
        hits = {
            kw: matches
            for kw, matches in extract_keywords(strings).items()
            if kw in ("input_event", "osa_system", "telnet", "adbd", "shell", "popen")
        }
        if hits:
            result["binaries"].append(
                {
                    "path": str(binary.relative_to(ROOT)),
                    "sha256": sha256(binary),
                    "keywords": hits,
                }
            )

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")

    ws = result["webserver"]
    dangerous = [s for s in ws["dynamic_symbols"] if any(d in s for d in DANGEROUS_SYMBOLS)]
    print(f"webserver sha256: {ws['sha256']}")
    print(f"endpoints: {len(ws['endpoints'])}; paths: {len(ws['paths'])}")
    print(f"dangerous imports: {', '.join(dangerous) or 'none'}")
    print(f"keyword hits: {', '.join(sorted(ws['keywords']))}")
    print(f"other binaries with hits: {len(result['binaries'])}")
    print(f"inventory: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
