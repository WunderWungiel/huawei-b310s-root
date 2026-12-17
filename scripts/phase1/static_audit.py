#!/usr/bin/env python3
"""Phase 1 read-only static audit of the unpacked Huawei B310s-22 binaries.

Reads firmware/unpacked/app/bin/webserver, related app binaries, and
app/lib/*.so; writes a JSON inventory to the gitignored
recon/private/phase1/static-audit.json. Does not touch the device.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP_BIN = ROOT / "firmware" / "unpacked" / "app" / "bin"
APP_LIB = ROOT / "firmware" / "unpacked" / "app" / "lib"
OUT = ROOT / "recon" / "private" / "phase1" / "static-audit.json"

DANGEROUS_SYMBOLS = (
    "system",
    "popen",
    "exec",
    "osa_system",
    "osa_strncat",
    "dlopen",
)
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
OTHER_BINARY_KEYWORD_KEYS = ("input_event", "osa_system", "telnet", "adbd", "shell", "popen")
ENDPOINT_RE = re.compile(r"(?:^|/)(?:api/[A-Za-z0-9_./?=&-]+|[A-Za-z0-9_.-]+\.cgi|html/[A-Za-z0-9_./-]+)")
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


def filter_dangerous_symbols(symbols: list[str]) -> list[str]:
    return sorted({s for s in symbols if any(d in s for d in DANGEROUS_SYMBOLS)})


def parse_elf_sections(binary: Path) -> dict[str, dict[str, int]]:
    sections: dict[str, dict[str, int]] = {}
    out = run(["readelf", "-SW", str(binary)])
    for line in out.splitlines():
        m = re.search(
            r"\]\s+(\S+)\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)",
            line,
        )
        if not m:
            continue
        sections[m.group(1)] = {
            "addr": int(m.group(2), 16),
            "offset": int(m.group(3), 16),
            "size": int(m.group(4), 16),
        }
    return sections


def c_string(data: bytes, offset: int, max_len: int = 80) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        return ""
    raw = data[offset:end]
    if not raw:
        return ""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return ""
    if not all(32 <= ord(ch) < 127 for ch in text):
        return ""
    return text


def extract_routes(binary: Path) -> list[dict[str, str]]:
    """Extract printable key -> handler pointer pairs from .data.rel.ro."""
    data = binary.read_bytes()
    sections = parse_elf_sections(binary)
    relro = sections.get(".data.rel.ro")
    rodata = sections.get(".rodata")
    text = sections.get(".text")
    if not relro or not rodata or not text:
        return []
    start, size = relro["offset"], relro["size"]
    ro_start, ro_end = rodata["offset"], rodata["offset"] + rodata["size"]
    tx_start, tx_end = text["offset"], text["offset"] + text["size"]
    routes: list[dict[str, str]] = []
    seen: set[str] = set()
    for off in range(start, start + size - 7, 8):
        key_ptr, handler_ptr = struct.unpack_from("<II", data, off)
        if not (ro_start <= key_ptr < ro_end and tx_start <= handler_ptr < tx_end):
            continue
        key = c_string(data, key_ptr)
        if not key or key in seen:
            continue
        seen.add(key)
        routes.append({"key": key, "handler": f"0x{handler_ptr:x}"})
    return routes


def audit_binary(binary: Path) -> dict[str, object]:
    strings = parse_strings(run(["strings", "-a", "-t", "x", str(binary)]))
    syms = dynamic_symbols(binary)
    return {
        "path": str(binary.relative_to(ROOT)),
        "sha256": sha256(binary),
        "size": binary.stat().st_size,
        "endpoints": extract_endpoints(strings),
        "paths": extract_paths(strings),
        "keywords": extract_keywords(strings),
        "dynamic_symbols": syms,
        "dangerous_imports": filter_dangerous_symbols(syms),
    }


def is_elf(path: Path) -> bool:
    try:
        return path.is_file() and path.read_bytes()[:4] == b"\x7fELF"
    except OSError:
        return False


def main() -> int:
    webserver = APP_BIN / "webserver"
    ws = audit_binary(webserver)
    routes = extract_routes(webserver)

    binaries = []
    binary_files = [p for p in sorted(APP_BIN.iterdir()) if is_elf(p)]
    for binary in binary_files:
        if binary.name == "webserver":
            continue
        strings = parse_strings(run(["strings", "-a", "-t", "x", str(binary)]))
        all_hits = extract_keywords(strings)
        hits = {k: v for k, v in all_hits.items() if k in OTHER_BINARY_KEYWORD_KEYS}
        syms = filter_dangerous_symbols(dynamic_symbols(binary))
        if hits or syms:
            binaries.append(
                {
                    "path": str(binary.relative_to(ROOT)),
                    "sha256": sha256(binary),
                    "dangerous_imports": syms,
                    "keywords": hits,
                }
            )

    libraries = []
    lib_files = [p for p in sorted(APP_LIB.glob("*.so")) if is_elf(p)] if APP_LIB.exists() else []
    for lib in lib_files:
        strings = parse_strings(run(["strings", "-a", "-t", "x", str(lib)]))
        endpoints = extract_endpoints(strings)
        hits = extract_keywords(strings)
        syms = filter_dangerous_symbols(dynamic_symbols(lib))
        if endpoints or hits or syms:
            libraries.append(
                {
                    "path": str(lib.relative_to(ROOT)),
                    "sha256": sha256(lib),
                    "endpoints": endpoints,
                    "dangerous_imports": syms,
                    "keywords": hits,
                }
            )

    result: dict[str, object] = {
        "webserver_sha256": ws["sha256"],
        "webserver_path": ws["path"],
        "webserver_size": ws["size"],
        "imports": ws["dangerous_imports"],
        "endpoints": ws["endpoints"],
        "paths": ws["paths"],
        "interesting_strings": ws["keywords"],
        "routes": routes,
        "dynamic_symbols": ws["dynamic_symbols"],
        "webserver": ws,
        "binaries_scanned": len(binary_files),
        "binaries": binaries,
        "libraries_scanned": len(lib_files),
        "libraries": libraries,
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")

    print(f"webserver sha256: {ws['sha256']}")
    print(f"endpoints: {len(ws['endpoints'])}; routes: {len(routes)}")
    print(f"dangerous imports: {', '.join(ws['dangerous_imports']) or 'none'}")
    print(f"binaries scanned: {len(binary_files)} ({len(binaries)} with hits)")
    print(f"libraries scanned: {len(lib_files)} ({len(libraries)} with hits)")
    print(f"inventory: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
