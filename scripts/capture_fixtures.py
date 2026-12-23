"""Capture real upstream responses into tests/fixtures/ (run once; needs outbound network).

Usage (from the project root):
    python3 scripts/capture_fixtures.py

The pytest suite replays these files through ``httpx.MockTransport`` so the offline tests
never touch the network. Live tests (``@pytest.mark.live``) still hit the real APIs.

Fixtures
--------
deps_version_{eco}_{name}_{version}.json   raw api.deps.dev version record
deps_package_{eco}_{name}.json             raw api.deps.dev package record (all versions)
deps_graph_{eco}_{name}_{version}.json     raw api.deps.dev :dependencies graph
transitive_license_map_{eco}_{name}_{version}.json
                                           {name@version: {licenses, isDeprecated, deprecatedReason}}
                                           for every node of that graph (replayed as version records)
npm_meta_{name}_{version}.json             registry.npmjs.org/{name}/{version} (trimmed to the
                                           fields the API reads)
pypi_meta_{name}_{version}.json            pypi.org/pypi/{name}/{version}/json (trimmed to info.*)
"""

from __future__ import annotations

import json
import re
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"

DEPS = "https://api.deps.dev/v3"
NPM = "https://registry.npmjs.org"
PYPI = "https://pypi.org/pypi"
UA = {"User-Agent": "oss-license-compliance-api-fixtures/1.0"}

VERSION_TARGETS = [
    ("npm", "express", "4.19.2"),
    ("npm", "express", "5.3.0"),
    ("npm", "lodash", "4.17.21"),
    ("npm", "jszip", "3.10.1"),
    ("npm", "request", "2.88.2"),
    ("npm", "@fortawesome/fontawesome-free", "6.7.2"),
    ("pypi", "requests", "2.31.0"),
    ("pypi", "requests", "2.34.2"),
    ("pypi", "mysqlclient", "2.2.7"),
    ("pypi", "pymupdf", "2.3.0"),
    ("cargo", "serde", "1.0.230"),
    ("go", "github.com/gin-gonic/gin", "v1.12.0"),
    ("go", "github.com/minio/minio", "v0.0.0-20260212201848-7aac2a2c5b7c"),
    ("go", "github.com/hashicorp/terraform", "v1.17.3"),
    ("maven", "org.apache.commons:commons-lang3", "3.22.0"),
    ("nuget", "newtonsoft.json", "13.0.4"),
]

PACKAGE_TARGETS = [
    ("npm", "express"),
    ("pypi", "requests"),
    ("pypi", "pymupdf"),
]

GRAPH_TARGETS = [
    ("npm", "express", "4.19.2"),
    ("pypi", "requests", "2.31.0"),
]

NPM_META_TARGETS = [
    ("express", "4.19.2"),
    ("express", "5.3.0"),
    ("request", "2.88.2"),
    ("@fortawesome/fontawesome-free", "6.7.2"),
]

PYPI_META_TARGETS = [
    ("requests", "2.31.0"),
    ("requests", "2.34.2"),
    ("mysqlclient", "2.2.7"),
    ("pymupdf", "2.3.0"),
]


def safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def fetch_json(url: str):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=40) as resp:
        return json.loads(resp.read().decode("utf-8"))


def q(v: str) -> str:
    return urllib.parse.quote(v, safe="")


def write(name: str, payload) -> None:
    path = FIX / name
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {path.relative_to(ROOT)} ({path.stat().st_size} bytes)")


def main() -> None:
    FIX.mkdir(parents=True, exist_ok=True)

    for eco, name, ver in VERSION_TARGETS:
        url = f"{DEPS}/systems/{eco}/packages/{q(name)}/versions/{q(ver)}"
        data = fetch_json(url)
        write(f"deps_version_{eco}_{safe(name)}_{safe(ver)}.json", data)

    for eco, name in PACKAGE_TARGETS:
        url = f"{DEPS}/systems/{eco}/packages/{q(name)}"
        data = fetch_json(url)
        write(f"deps_package_{eco}_{safe(name)}.json", data)

    for eco, name, ver in GRAPH_TARGETS:
        url = f"{DEPS}/systems/{eco}/packages/{q(name)}/versions/{q(ver)}:dependencies"
        graph = fetch_json(url)
        write(f"deps_graph_{eco}_{safe(name)}_{safe(ver)}.json", graph)

        nodes = graph.get("nodes") or []

        def lic(node):
            vk = node["versionKey"]
            s = vk["system"].lower()
            v = fetch_json(f"{DEPS}/systems/{s}/packages/{q(vk['name'])}/versions/{q(vk['version'])}")
            return f"{vk['name']}@{vk['version']}", {
                "licenses": v.get("licenses") or [],
                "isDeprecated": bool(v.get("isDeprecated")),
                "deprecatedReason": v.get("deprecatedReason") or "",
            }

        with ThreadPoolExecutor(max_workers=8) as pool:
            entries = dict(pool.map(lic, nodes))
        write(f"transitive_license_map_{eco}_{safe(name)}_{safe(ver)}.json", entries)
        time.sleep(0.2)

    for name, ver in NPM_META_TARGETS:
        doc = fetch_json(f"{NPM}/{q(name)}/{q(ver)}")
        trimmed = {
            "name": doc.get("name"),
            "version": doc.get("version"),
            "license": doc.get("license"),
            "deprecated": doc.get("deprecated"),
            "maintainers": doc.get("maintainers"),
            "repository": doc.get("repository"),
            "description": doc.get("description"),
        }
        write(f"npm_meta_{safe(name)}_{safe(ver)}.json", trimmed)

    for name, ver in PYPI_META_TARGETS:
        doc = fetch_json(f"{PYPI}/{q(name)}/{q(ver)}/json")
        info = doc.get("info") or {}
        trimmed = {
            "info": {
                "name": info.get("name"),
                "version": info.get("version"),
                "license": info.get("license"),
                "license_expression": info.get("license_expression"),
                "classifiers": info.get("classifiers"),
                "yanked": info.get("yanked"),
                "yanked_reason": info.get("yanked_reason"),
                "requires_python": info.get("requires_python"),
                "author": info.get("author"),
                "maintainer": info.get("maintainer"),
                "home_page": info.get("home_page"),
            }
        }
        write(f"pypi_meta_{safe(name)}_{safe(ver)}.json", trimmed)

    print("fixtures captured:", len(list(FIX.glob('*.json'))), "files")


if __name__ == "__main__":
    sys.exit(main())
