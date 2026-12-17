#!/usr/bin/env python3
"""Phase 0 authenticated, read-only WebUI static asset recon.

Logs in with the credentials in secrets/router.env, downloads HTML/JS assets
to gitignored recon/private/webui/, and writes an endpoint/keyword inventory to
recon/private/webui-inventory.json. All HTTP requests are GETs.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import requests

from huawei_lte_api.Connection import Connection

ROOT = Path(__file__).resolve().parents[2]
SECRETS = ROOT / "secrets"
OUT = ROOT / "recon" / "private" / "webui"
ENV_FILE = SECRETS / "router.env"

SEED_PAGES = [
    "home.html",
    "deviceinformation.html",
    "systemsettings.html",
    "update.html",
    "update_local.html",
    "updatesettings.html",
    "configuration.html",
    "restore.html",
]

KEYWORDS = [
    "telnet",
    "adbd",
    "adb",
    "developer",
    "input_event",
    "device/mode",
    "nvram",
    "firmware",
    "upload",
    "update_local",
    "backup",
    "restore",
    "logview",
    "syslog",
    "diagnosis",
    "csrf",
    "shell",
    "command",
    "exec",
]


def load_env() -> dict[str, str]:
    env = dict(os.environ)
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env.setdefault(key.strip(), value.strip())
    return env


def fetch(session: requests.Session, base: str, path: str) -> requests.Response | None:
    try:
        resp = session.get(f"{base}/{path}", timeout=30)
        if resp.status_code == 200 and resp.content:
            return resp
    except requests.RequestException:
        return None
    return None


def store(path: str, content: bytes) -> Path:
    dest = OUT / path.lstrip("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(content)
    return dest


def main() -> int:
    env = load_env()
    base = env["ROUTER_URL"].rstrip("/")
    OUT.mkdir(parents=True, exist_ok=True)

    http = requests.Session()
    with Connection(
        env["ROUTER_URL"],
        username=env["ROUTER_USER"],
        password=env["ROUTER_PASSWORD"],
        requests_session=http,
        timeout=30,
    ):
        # Global config menu also lists candidate page names.
        menu_pages: set[str] = set()
        resp = fetch(http, base, "config/global/config.xml")
        if resp is not None:
            store("config/global/config.xml", resp.content)
            menu_pages = {
                f"{m}.html"
                for m in re.findall(r"<[a-z_]+>([A-Za-z0-9_]+)</[a-z_]+>", resp.text)
            }

        pages: dict[str, bytes] = {}
        for page in sorted(set(SEED_PAGES) | menu_pages):
            r = fetch(http, base, f"html/{page}")
            if r is None:
                continue
            # Unauthenticated/missing pages return the 11467-byte index stub.
            if len(r.content) == 11467 and b"update_newPage" in r.content:
                continue
            pages[page] = r.content
            store(f"html/{page}", r.content)

        scripts: set[str] = set()
        for content in pages.values():
            text = content.decode("utf-8", errors="ignore")
            for src in re.findall(r'(?:src|href)="([^"]+\.js[^"]*)"', text):
                local = src.lstrip("../").lstrip("./")
                if not local.startswith("http"):
                    scripts.add(local)

        # Follow one level of JS-referenced pages too (e.g. update_local.js).
        for script in sorted(scripts):
            r = fetch(http, base, script)
            if r is not None:
                store(script, r.content)
                text = r.content.decode("utf-8", errors="ignore")
                for page in re.findall(r"[A-Za-z0-9_]+\.html", text):
                    if page not in pages and page != "index.html":
                        pr = fetch(http, base, f"html/{page}")
                        if pr is not None and not (
                            len(pr.content) == 11467 and b"update_newPage" in pr.content
                        ):
                            pages[page] = pr.content
                            store(f"html/{page}", pr.content)

        endpoints: set[str] = set()
        endpoint_files: dict[str, list[str]] = {}
        keyword_hits: dict[str, list[str]] = {}
        all_text: dict[str, str] = {}
        for path in sorted(OUT.rglob("*")):
            if not path.is_file() or path.suffix not in {".html", ".js", ".xml"}:
                continue
            rel = str(path.relative_to(OUT))
            text = path.read_text(errors="ignore")
            all_text[rel] = text
            for ep in re.findall(r"(?:api/[A-Za-z0-9_./?=&-]+|config/[A-Za-z0-9_./-]+)", text):
                ep = ep.rstrip(".,;)")
                endpoints.add(ep)
                endpoint_files.setdefault(ep, [])
                if rel not in endpoint_files[ep]:
                    endpoint_files[ep].append(rel)
            low = text.lower()
            for kw in KEYWORDS:
                if kw.lower() in low:
                    keyword_hits.setdefault(kw, [])
                    if rel not in keyword_hits[kw]:
                        keyword_hits[kw].append(rel)

        inventory: dict[str, Any] = {
            "pages_downloaded": sorted(pages),
            "scripts_downloaded": sorted(scripts),
            "endpoints": {ep: sorted(files) for ep, files in sorted(endpoint_files.items())},
            "keyword_hits": {kw: sorted(files) for kw, files in sorted(keyword_hits.items())},
        }
        inv_path = ROOT / "recon" / "private" / "webui-inventory.json"
        inv_path.write_text(json.dumps(inventory, indent=2, ensure_ascii=False) + "\n")

    print(f"pages: {len(pages)}; scripts: {len(scripts)}; endpoints: {len(endpoints)}")
    print(f"inventory: {inv_path}")
    interesting = [
        "api/filemanager/upload",
        "api/device/control",
        "api/device/mode",
        "api/online-update/status",
        "api/online-update/check-new-version",
    ]
    for ep in interesting:
        if ep in endpoint_files:
            print(f"{ep}: {', '.join(sorted(endpoint_files[ep]))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
