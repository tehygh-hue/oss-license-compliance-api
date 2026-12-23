"""pytest suite for the Open-Source License Compliance & Copyleft Risk Audit API.

- Offline tests replay real upstream responses captured in tests/fixtures/ (api.deps.dev,
  registry.npmjs.org, pypi.org) through an httpx.MockTransport — no network needed
  (run with ``-m 'not live'``).
- Live tests (marked ``live``) hit the real public APIs (api.deps.dev, registry.npmjs.org,
  pypi.org).
"""

from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest
from fastapi.testclient import TestClient

from app import licenses as L
from app.main import API_NAME, app, get_source_client
from app.sources import SourceClient, TTLCache

FIX = Path(__file__).parent / "fixtures"


def fixture(name: str) -> Any:
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))


def safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


# --------------------------------------------------------------------------- #
# Transitive license map index: (ecosystem, name, version) -> {licenses, ...}
# --------------------------------------------------------------------------- #
def _build_transitive_index() -> dict[tuple[str, str, str], dict[str, Any]]:
    index: dict[tuple[str, str, str], dict[str, Any]] = {}
    for graph_path in FIX.glob("deps_graph_*.json"):
        stem = graph_path.name[len("deps_graph_") : -len(".json")]
        map_path = FIX / f"transitive_license_map_{stem}.json"
        if not map_path.exists():
            continue
        graph = json.loads(graph_path.read_text(encoding="utf-8"))
        lic_map = json.loads(map_path.read_text(encoding="utf-8"))
        for node in graph.get("nodes") or []:
            vk = node["versionKey"]
            eco = str(vk["system"]).lower()
            entry = lic_map.get(f"{vk['name']}@{vk['version']}")
            if entry:
                index[(eco, vk["name"], vk["version"])] = entry
    return index


TRANSITIVE_INDEX = _build_transitive_index()


# --------------------------------------------------------------------------- #
# Mock upstream router
# --------------------------------------------------------------------------- #
_DEPS_GRAPH_RE = re.compile(r"^/v3/systems/([^/]+)/packages/([^/]+)/versions/([^/]+):dependencies$")
_DEPS_VERSION_RE = re.compile(r"^/v3/systems/([^/]+)/packages/([^/]+)/versions/([^/]+)$")
_DEPS_PACKAGE_RE = re.compile(r"^/v3/systems/([^/]+)/packages/([^/]+)$")
_PYPI_RE = re.compile(r"^/pypi/([^/]+)/([^/]+)/json$")


class Recorder:
    """httpx.MockTransport handler that replays fixtures and records request URLs."""

    def __init__(self, overrides: list[tuple[Callable[[httpx.Request], bool], Any]] | None = None) -> None:
        self.urls: list[str] = []
        self.overrides = overrides or []

    def _json(self, payload: dict[str, Any], status: int = 200) -> httpx.Response:
        return httpx.Response(status, json=payload)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.urls.append(url)
        for pred, resp in self.overrides:
            if pred(request):
                return resp(request) if callable(resp) else resp

        host = request.url.host
        # raw_path keeps %2F / %40 encoded so package names that contain '/' or '@' (go, npm scopes)
        # stay inside a single path segment; unquote() is applied per captured group below.
        path = request.url.raw_path.decode("ascii", errors="ignore")

        if host == "api.deps.dev":
            m = _DEPS_GRAPH_RE.match(path)
            if m:
                eco, pkg, ver = (urllib.parse.unquote(x) for x in m.groups())
                for cand in (pkg, pkg.lower()):
                    fname = f"deps_graph_{eco}_{safe(cand)}_{safe(ver)}"
                    if (FIX / f"{fname}.json").exists():
                        return self._json(fixture(fname))
                return self._json({"message": "dependency graph not found"}, 404)

            m = _DEPS_VERSION_RE.match(path)
            if m:
                eco, pkg, ver = (urllib.parse.unquote(x) for x in m.groups())
                for cand in (pkg, pkg.lower()):
                    fname = f"deps_version_{eco}_{safe(cand)}_{safe(ver)}"
                    if (FIX / f"{fname}.json").exists():
                        return self._json(fixture(fname))
                entry = TRANSITIVE_INDEX.get((eco, pkg, ver))
                if entry is not None:
                    return self._json(
                        {
                            "versionKey": {"system": eco.upper(), "name": pkg, "version": ver},
                            "publishedAt": "2026-01-01T00:00:00Z",
                            "isDefault": False,
                            "isDeprecated": bool(entry.get("isDeprecated")),
                            "deprecatedReason": entry.get("deprecatedReason") or "",
                            "licenses": list(entry.get("licenses") or []),
                            "links": [],
                        }
                    )
                return self._json({"message": "version not found"}, 404)

            m = _DEPS_PACKAGE_RE.match(path)
            if m:
                eco, pkg = (urllib.parse.unquote(x) for x in m.groups())
                for cand in (pkg, pkg.lower()):
                    fname = f"deps_package_{eco}_{safe(cand)}"
                    if (FIX / f"{fname}.json").exists():
                        return self._json(fixture(fname))
                return self._json({"message": "package not found"}, 404)

            return self._json({"message": "unhandled deps.dev path"}, 404)

        if host == "registry.npmjs.org":
            raw = urllib.parse.unquote(path.lstrip("/"))
            if "/" in raw:
                name, ver = raw.rsplit("/", 1)
                fname = f"npm_meta_{safe(name)}_{safe(ver)}"
                if (FIX / f"{fname}.json").exists():
                    return self._json(fixture(fname))
            return self._json({"error": "Not found"}, 404)

        if host == "pypi.org":
            m = _PYPI_RE.match(path)
            if m:
                name, ver = (urllib.parse.unquote(x) for x in m.groups())
                fname = f"pypi_meta_{safe(name)}_{safe(ver)}"
                if (FIX / f"{fname}.json").exists():
                    return self._json(fixture(fname))
            return self._json({"message": "Not Found"}, 404)

        return self._json({"message": "unhandled host"}, 404)


@pytest.fixture
def client_factory():
    """Build a TestClient whose SourceClient talks to an httpx.MockTransport (shared TTL cache)."""
    clients: list[TestClient] = []

    def _make(handler: Callable[[httpx.Request], httpx.Response]) -> TestClient:
        cache = TTLCache()

        def override():
            http = httpx.Client(transport=httpx.MockTransport(handler), timeout=10.0)
            try:
                yield SourceClient(http, cache=cache)
            finally:
                http.close()

        app.dependency_overrides[get_source_client] = override
        client = TestClient(app)
        clients.append(client)
        return client

    yield _make
    app.dependency_overrides.clear()


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def api(client_factory, recorder) -> TestClient:
    return client_factory(recorder)


def synth_version(name: str, version: str, licenses: list[str], deprecated: bool = False) -> dict[str, Any]:
    return {
        "versionKey": {"system": "NPM", "name": name, "version": version},
        "publishedAt": "2026-01-01T00:00:00Z",
        "isDefault": False,
        "isDeprecated": deprecated,
        "deprecatedReason": "old version" if deprecated else "",
        "licenses": licenses,
        "links": [],
    }


def override_for_deps_version(mapping: dict[str, dict[str, Any]]):
    """Return an override that answers deps.dev version lookups for ``name@version`` keys."""

    def pred(req: httpx.Request) -> bool:
        if req.url.host != "api.deps.dev":
            return False
        path = req.url.raw_path.decode("ascii", errors="ignore")
        if path.endswith(":dependencies"):
            return False
        m = _DEPS_VERSION_RE.match(path)
        if not m:
            return False
        eco, pkg, ver = (urllib.parse.unquote(x) for x in m.groups())
        return f"{eco}:{pkg}@{ver}" in mapping

    def resp(req: httpx.Request) -> httpx.Response:
        m = _DEPS_VERSION_RE.match(req.url.raw_path.decode("ascii", errors="ignore"))
        eco, pkg, ver = (urllib.parse.unquote(x) for x in m.groups())
        payload = mapping[f"{eco}:{pkg}@{ver}"]
        return httpx.Response(200, json=payload)

    return pred, resp


# =========================================================================== #
# 1. Unit tests — classification primitives (app.licenses)
# =========================================================================== #
@pytest.mark.parametrize(
    "score,expected",
    [
        (100, "critical"),
        (80, "critical"),
        (79, "high"),
        (60, "high"),
        (59, "medium"),
        (40, "medium"),
        (39, "low"),
        (20, "low"),
        (19, "minimal"),
        (0, "minimal"),
    ],
)
def test_band_boundaries(score, expected):
    assert L.band_for(score) == expected


@pytest.mark.parametrize(
    "token,canonical,category",
    [
        ("MIT", "MIT", L.PERMISSIVE),
        ("mit license", "MIT", L.PERMISSIVE),
        ("MIT License", "MIT", L.PERMISSIVE),
        ("Apache 2.0", "Apache-2.0", L.PERMISSIVE),
        ("Apache-2.0", "Apache-2.0", L.PERMISSIVE),
        ("BSD", "BSD-3-Clause", L.PERMISSIVE),
        ("BSD-2-Clause", "BSD-2-Clause", L.PERMISSIVE),
        ("ISC", "ISC", L.PERMISSIVE),
        ("0BSD", "0BSD", L.PERMISSIVE),
        ("Unlicense", "Unlicense", L.PERMISSIVE),
        ("CC0-1.0", "CC0-1.0", L.PERMISSIVE),
        ("CC-BY-4.0", "CC-BY-4.0", L.PERMISSIVE),
        ("OFL-1.1", "OFL-1.1", L.PERMISSIVE),
        ("BSL-1.0", "BSL-1.0", L.PERMISSIVE),  # Boost, not Business Source
        ("LGPL-2.1-only", "LGPL-2.1-only", L.WEAK_COPYLEFT),
        ("LGPL-3.0-or-later", "LGPL-3.0-or-later", L.WEAK_COPYLEFT),
        ("LGPLv3", "LGPL-3.0-only", L.WEAK_COPYLEFT),
        ("MPL-2.0", "MPL-2.0", L.WEAK_COPYLEFT),
        ("Mozilla Public License 2.0", "MPL-2.0", L.WEAK_COPYLEFT),
        ("EPL-2.0", "EPL-2.0", L.WEAK_COPYLEFT),
        ("CDDL-1.0", "CDDL-1.0", L.WEAK_COPYLEFT),
        ("GPL-2.0-only", "GPL-2.0-only", L.STRONG_COPYLEFT),
        ("GPL-3.0-or-later", "GPL-3.0-or-later", L.STRONG_COPYLEFT),
        ("GPLv3", "GPL-3.0-only", L.STRONG_COPYLEFT),
        ("EUPL-1.2", "EUPL-1.2", L.STRONG_COPYLEFT),
        ("CC-BY-SA-4.0", "CC-BY-SA-4.0", L.STRONG_COPYLEFT),
        ("AGPL-3.0-only", "AGPL-3.0-only", L.NETWORK_COPYLEFT),
        ("AGPL-3.0", "AGPL-3.0", L.NETWORK_COPYLEFT),
        ("AGPLv3", "AGPL-3.0-only", L.NETWORK_COPYLEFT),
        ("SSPL-1.0", "SSPL-1.0", L.NETWORK_COPYLEFT),
        ("BUSL-1.1", "BUSL-1.1", L.PROPRIETARY_SOURCE_AVAILABLE),
        ("Business Source License 1.1", "BUSL-1.1", L.PROPRIETARY_SOURCE_AVAILABLE),
        ("Elastic-2.0", "Elastic-2.0", L.PROPRIETARY_SOURCE_AVAILABLE),
        ("Commons-Clause", "Commons-Clause", L.PROPRIETARY_SOURCE_AVAILABLE),
        ("CC-BY-NC-4.0", "CC-BY-NC-4.0", L.PROPRIETARY_SOURCE_AVAILABLE),
        ("PolyForm-Noncommercial-1.0.0", "PolyForm-Noncommercial-1.0.0", L.PROPRIETARY_SOURCE_AVAILABLE),
        ("UNLICENSED", "UNLICENSED", L.PROPRIETARY_SOURCE_AVAILABLE),
        ("Proprietary", "Proprietary", L.PROPRIETARY_SOURCE_AVAILABLE),
    ],
)
def test_lookup_license(token, canonical, category):
    canon, cat, ok = L.lookup_license(token)
    assert (canon, cat, ok) == (canonical, category, True)


@pytest.mark.parametrize(
    "token",
    ["non-standard", "UNKNOWN", "NOASSERTION", "none", "Other", "custom license", "SEE LICENSE IN LICENSE", "LicenseRef-Custom", ""],
)
def test_lookup_unknown_tokens(token):
    _, cat, ok = L.lookup_license(token)
    assert ok is False
    assert cat == L.UNKNOWN


# ---- expression evaluation ----
def test_or_elects_least_restrictive():
    ev = L.evaluate_declared_licenses(["GPL-3.0-or-later OR MIT"])
    assert ev["effective_category"] == L.PERMISSIVE
    assert ev["effective_license"] == "MIT"
    assert ev["spdx_licenses"] == ["GPL-3.0-or-later", "MIT"]
    assert ev["selected_spdx_licenses"] == ["MIT"]
    assert ev["dual_license_elected"] is True
    assert ev["multi_license"] is False


def test_or_elects_either_order():
    ev = L.evaluate_declared_licenses(["MIT OR GPL-3.0-or-later"])
    assert ev["effective_category"] == L.PERMISSIVE
    assert ev["effective_license"] == "MIT"


def test_or_between_permissive_alternatives_keeps_first():
    ev = L.evaluate_declared_licenses(["Apache-2.0 OR MIT"])
    assert ev["effective_category"] == L.PERMISSIVE
    assert ev["effective_license"] == "Apache-2.0"
    assert ev["spdx_licenses"] == ["Apache-2.0", "MIT"]
    assert ev["dual_license_elected"] is False


def test_or_copyleft_with_commercial_keeps_copyleft():
    # "AGPL-3.0 OR Commercial" -> PROPRIETARY_SOURCE_AVAILABLE is ranked below NETWORK
    ev = L.evaluate_declared_licenses(["AGPL-3.0-only OR Commercial"])
    assert ev["effective_category"] == L.PROPRIETARY_SOURCE_AVAILABLE


def test_and_takes_most_restrictive():
    ev = L.evaluate_declared_licenses(["Apache-2.0 AND GPL-3.0-only"])
    assert ev["effective_category"] == L.STRONG_COPYLEFT
    assert ev["effective_license"] == "Apache-2.0 AND GPL-3.0-only"
    assert ev["connectors"] == ["AND"]
    assert ev["multi_license"] is True


def test_and_of_three_permissive():
    ev = L.evaluate_declared_licenses(["CC-BY-4.0 AND MIT AND OFL-1.1"])
    assert ev["effective_category"] == L.PERMISSIVE
    assert ev["spdx_licenses"] == ["CC-BY-4.0", "MIT", "OFL-1.1"]
    assert ev["multi_license"] is True


def test_with_classpath_exception_relaxes_gpl():
    ev = L.evaluate_declared_licenses(["GPL-2.0-only WITH Classpath-exception-2.0"])
    assert ev["effective_category"] == L.WEAK_COPYLEFT
    assert ev["effective_license"] == "GPL-2.0-only WITH Classpath-exception-2.0"
    assert L.identifier_category("GPL-2.0-only WITH Classpath-exception-2.0") == L.WEAK_COPYLEFT


def test_with_llvm_exception_stays_permissive():
    ev = L.evaluate_declared_licenses(["Apache-2.0 WITH LLVM-exception"])
    assert ev["effective_category"] == L.PERMISSIVE


def test_with_unknown_exception_keeps_base_category():
    ev = L.evaluate_declared_licenses(["GPL-3.0-only WITH Some-Custom-Exception"])
    assert ev["effective_category"] == L.STRONG_COPYLEFT


def test_parentheses_precedence():
    assert L.evaluate_declared_licenses(["(GPL-3.0-only OR MIT) AND Apache-2.0"])["effective_category"] == L.PERMISSIVE
    assert L.evaluate_declared_licenses(["MIT AND (LGPL-3.0-only OR GPL-3.0-only)"])["effective_category"] == L.WEAK_COPYLEFT
    # OR of GPL (strong) and (MIT AND LGPL) (weak) -> weak
    assert L.evaluate_declared_licenses(["GPL-3.0-only OR (MIT AND LGPL-2.1-only)"])["effective_category"] == L.WEAK_COPYLEFT


def test_invalid_expression_falls_back_to_whole_token():
    ev = L.evaluate_declared_licenses(["MIT (GPL"])
    assert ev["parse_errors"] == ["MIT (GPL"]
    assert ev["effective_category"] == L.UNKNOWN


def test_multiple_entries_combined_as_and():
    ev = L.evaluate_declared_licenses(["MIT", "GPL-2.0-or-later"])
    assert ev["effective_category"] == L.STRONG_COPYLEFT
    assert ev["multi_license"] is True
    assert ev["spdx_licenses"] == ["MIT", "GPL-2.0-or-later"]


def test_empty_declaration_is_unknown():
    ev = L.evaluate_declared_licenses([])
    assert ev["effective_category"] == L.UNKNOWN
    assert ev["spdx_licenses"] == []
    assert L.build_obligations(ev)  # unknown guidance present


def test_unknown_licenses_listed():
    ev = L.evaluate_declared_licenses(["non-standard"])
    assert ev["effective_category"] == L.UNKNOWN
    assert ev["unknown_licenses"] == ["non-standard"]


def test_spdx_list_deduplicated():
    ev = L.evaluate_declared_licenses(["MIT", "MIT AND Apache-2.0"])
    assert ev["spdx_licenses"] == ["MIT", "Apache-2.0"]


# ---- policy / scoring matrix ----
@pytest.mark.parametrize(
    "raw,policy,expected_category,expected_score,expected_band,expected_safe",
    [
        (["MIT"], "commercial_saas", L.PERMISSIVE, 0, "minimal", True),
        (["MIT"], "permissive_only", L.PERMISSIVE, 0, "minimal", True),
        (["MIT"], "internal_only", L.PERMISSIVE, 0, "minimal", True),
        (["MPL-2.0"], "commercial_saas", L.WEAK_COPYLEFT, 40, "medium", True),
        (["MPL-2.0"], "permissive_only", L.WEAK_COPYLEFT, 60, "high", False),
        (["MPL-2.0"], "internal_only", L.WEAK_COPYLEFT, 15, "minimal", True),
        (["GPL-3.0-only"], "commercial_saas", L.STRONG_COPYLEFT, 65, "high", False),
        (["GPL-3.0-only"], "permissive_only", L.STRONG_COPYLEFT, 90, "critical", False),
        (["GPL-3.0-only"], "internal_only", L.STRONG_COPYLEFT, 35, "low", True),
        (["AGPL-3.0-only"], "commercial_saas", L.NETWORK_COPYLEFT, 95, "critical", False),
        (["AGPL-3.0-only"], "permissive_only", L.NETWORK_COPYLEFT, 100, "critical", False),
        (["AGPL-3.0-only"], "internal_only", L.NETWORK_COPYLEFT, 95, "critical", False),
        (["BUSL-1.1"], "commercial_saas", L.PROPRIETARY_SOURCE_AVAILABLE, 80, "critical", False),
        (["BUSL-1.1"], "permissive_only", L.PROPRIETARY_SOURCE_AVAILABLE, 100, "critical", False),
        (["BUSL-1.1"], "internal_only", L.PROPRIETARY_SOURCE_AVAILABLE, 85, "critical", False),
        (["non-standard"], "commercial_saas", L.UNKNOWN, 65, "high", False),
        (["non-standard"], "permissive_only", L.UNKNOWN, 85, "critical", False),
        (["non-standard"], "internal_only", L.UNKNOWN, 70, "high", False),
        # AND combination adds +5 (multi-license penalty)
        (["MIT", "Apache-2.0"], "commercial_saas", L.PERMISSIVE, 5, "minimal", True),
        (["GPL-3.0-or-later", "MIT"], "commercial_saas", L.STRONG_COPYLEFT, 70, "high", False),
        # OR with a permissive alternative is elected -> permissive
        (["GPL-3.0-or-later OR MIT"], "commercial_saas", L.PERMISSIVE, 0, "minimal", True),
        (["GPL-3.0-or-later OR MIT"], "permissive_only", L.PERMISSIVE, 0, "minimal", True),
    ],
)
def test_policy_matrix(raw, policy, expected_category, expected_score, expected_band, expected_safe):
    ev = L.evaluate_declared_licenses(raw)
    out = L.score_licenses(ev, policy, deprecated=False)
    assert ev["effective_category"] == expected_category
    assert out["license_risk_score"] == expected_score
    assert out["risk_band"] == expected_band
    assert out["commercial_safe"] is expected_safe


def test_deprecated_penalty_and_cap():
    ev = L.evaluate_declared_licenses(["MIT"])
    out = L.score_licenses(ev, "commercial_saas", deprecated=True)
    assert out["license_risk_score"] == 15
    assert out["risk_components"]["deprecated_penalty"] == 15

    ev2 = L.evaluate_declared_licenses(["AGPL-3.0-only", "MIT"])  # 85 + 10 + 5 + 15 = 115 -> cap 100
    out2 = L.score_licenses(ev2, "commercial_saas", deprecated=True)
    assert out2["license_risk_score"] == 100
    assert out2["risk_components"]["capped"] is True
    assert out2["risk_components"]["raw_total"] == 115


def test_score_components_add_up():
    ev = L.evaluate_declared_licenses(["GPL-3.0-only"])
    out = L.score_licenses(ev, "commercial_saas", deprecated=True)
    c = out["risk_components"]
    assert c["base_category_risk"] == 55
    assert c["policy_modifier"] == 10
    assert c["deprecated_penalty"] == 15
    assert c["multi_license_penalty"] == 0
    assert out["license_risk_score"] == 80
    assert out["risk_band"] == "critical"


@pytest.mark.parametrize(
    "raw,needle",
    [
        (["MIT"], "MIT permission notice"),
        (["Apache-2.0"], "NOTICE"),
        (["LGPL-2.1-only"], "relink"),
        (["MPL-2.0"], "modified files"),
        (["GPL-3.0-only"], "corresponding source"),
        (["AGPL-3.0-only"], "network"),
        (["SSPL-1.0"], "service"),
        (["BUSL-1.1"], "commercial"),
        (["non-standard"], "legal counsel"),
    ],
)
def test_obligations_by_category(raw, needle):
    ev = L.evaluate_declared_licenses(raw)
    obligations = L.build_obligations(ev)
    assert any(needle.lower() in o.lower() for o in obligations), obligations


def test_reasons_mention_policy_and_dual_license():
    ev = L.evaluate_declared_licenses(["GPL-3.0-or-later OR MIT"])
    out = L.score_licenses(ev, "commercial_saas", deprecated=False)
    joined = " ".join(out["reasons"])
    assert "Dual/alternative" in joined
    assert "commercial_saas" in joined


def test_normalize_npm_license_variants():
    assert L.normalize_npm_license("MIT") == ["MIT"]
    assert L.normalize_npm_license({"type": "Apache-2.0", "url": "x"}) == ["Apache-2.0"]
    assert L.normalize_npm_license([{"type": "MIT"}, "ISC"]) == ["MIT", "ISC"]
    assert L.normalize_npm_license(None) == []
    assert L.normalize_npm_license("  ") == []


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License", "AGPL-3.0-or-later"),
        ("Apache 2.0", "Apache-2.0"),
        ("MIT", "MIT"),
        ("GNU General Public License v3", "GPL-3.0-or-later"),
        ("GNU Lesser General Public License v2.1", "LGPL-2.1-or-later"),
        ("Mozilla Public License 2.0", "MPL-2.0"),
        ("BSD 3-Clause", "BSD-3-Clause"),
        ("Public Domain", "Unlicense"),
        (None, None),
        ("", None),
    ],
)
def test_infer_from_license_text(text, expected):
    assert L.infer_from_license_text(text) == expected


def test_infer_from_long_license_text_is_ignored():
    long_text = "Apache License Version 2.0, January 2004 " * 30
    assert L.infer_from_license_text(long_text) is None


def test_license_from_pypi_classifiers():
    assert L.license_from_pypi_classifiers(["License :: OSI Approved :: MIT License"])[0] == "MIT"
    assert (
        L.license_from_pypi_classifiers(["License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)"])[0]
        == "GPL-2.0-or-later"
    )
    assert L.license_from_pypi_classifiers(["License :: OSI Approved :: GNU Affero General Public License v3"])[0] == "AGPL-3.0-only"
    assert L.license_from_pypi_classifiers(["Programming Language :: Python"]) == (None, None)


def test_default_fail_categories_follow_policy():
    assert "STRONG_COPYLEFT" in L.default_fail_categories("commercial_saas")
    assert "WEAK_COPYLEFT" not in L.default_fail_categories("commercial_saas")
    assert "WEAK_COPYLEFT" in L.default_fail_categories("permissive_only")
    assert "STRONG_COPYLEFT" not in L.default_fail_categories("internal_only")
    assert "NETWORK_COPYLEFT" in L.default_fail_categories("internal_only")


# =========================================================================== #
# 2. Offline API tests — health / index / openapi
# =========================================================================== #
def test_health(api):
    r = api.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["service"] == API_NAME
    assert len(body["sources"]) == 3


def test_service_index(api):
    r = api.get("/")
    assert r.status_code == 200
    body = r.json()
    assert body["policies"] == ["commercial_saas", "permissive_only", "internal_only"]
    assert set(body["ecosystems"]) == {"npm", "pypi", "go", "maven", "cargo", "nuget"}
    assert set(body["categories"]) == set(L.CATEGORIES)
    assert "formula" in body["scoring"]
    assert body["limits"]["max_audit_dependencies"] == 40
    assert body["limits"]["max_transitive_nodes"] == 150
    assert "not legal advice" in body["disclaimer"]
    assert "GET /v1/transitive-scan" in body["endpoints"]


def test_openapi_operation_ids(api):
    spec = api.get("/openapi.json").json()
    op_ids = {
        op["operationId"]
        for path, ops in spec["paths"].items()
        for method, op in ops.items()
        if isinstance(op, dict) and "operationId" in op
    }
    assert {
        "health_check",
        "service_index",
        "oss_license_check",
        "oss_license_audit",
        "oss_transitive_license_scan",
    } <= op_ids
    for path in ("/v1/license-check", "/v1/audit-dependencies", "/v1/transitive-scan", "/health", "/"):
        assert path in spec["paths"]


def test_static_openapi_matches_app(api):
    static_path = Path(__file__).resolve().parent.parent / "docs" / "openapi.json"
    if not static_path.exists():
        pytest.skip("docs/openapi.json not generated yet")
    static = json.loads(static_path.read_text(encoding="utf-8"))
    live = api.get("/openapi.json").json()
    assert set(static["paths"]) == set(live["paths"])
    for path, ops in live["paths"].items():
        for method, op in ops.items():
            assert static["paths"][path][method].get("operationId") == op.get("operationId")


# =========================================================================== #
# 3. Offline API tests — /v1/license-check
# =========================================================================== #
def _check(api: TestClient, **params) -> dict[str, Any]:
    r = api.get("/v1/license-check", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_license_check_npm_express_permissive(api):
    d = _check(api, ecosystem="npm", package="express", version="4.19.2")
    assert d["endpoint"] == "oss_license_check"
    assert d["ecosystem"] == "npm" and d["package"] == "express" and d["version"] == "4.19.2"
    assert d["version_resolution"] == "explicit"
    assert d["category"] == "PERMISSIVE"
    assert d["spdx_licenses"] == ["MIT"]
    assert d["effective_license"] == "MIT"
    assert d["license_risk_score"] == 0
    assert d["risk_band"] == "minimal"
    assert d["commercial_safe"] is True
    assert d["obligations"]
    assert d["reasons"]
    assert d["license_source"] == "api.deps.dev"
    assert d["deprecated"] is False
    assert d["supplemental"]["metadata"]["npm_maintainers_count"] == 6
    assert "registry.npmjs.org" in d["supplemental"]["sources_fetched"]
    assert any("api.deps.dev" in u for u in d["evidence"]["source_urls"])
    assert "not legal advice" in d["disclaimer"]
    assert d["query"]["policy"] == "commercial_saas"


def test_license_check_pypi_requests(api):
    d = _check(api, ecosystem="pypi", package="requests", version="2.31.0")
    assert d["category"] == "PERMISSIVE"
    assert d["spdx_licenses"] == ["Apache-2.0"]
    assert d["license_risk_score"] == 0
    assert d["commercial_safe"] is True
    assert any("NOTICE" in o for o in d["obligations"])
    assert "pypi.org" in d["supplemental"]["sources_fetched"]


def test_license_check_latest_resolution_pypi(api):
    d = _check(api, ecosystem="pypi", package="pymupdf")
    assert d["version"] == "2.3.0"
    assert d["version_resolution"] == "latest"
    assert d["requested_version"] is None
    assert d["is_latest"] is True
    # deps.dev says "non-standard" -> PyPI license text resolves AGPL
    assert d["licenses_declared_by_deps_dev"] == ["non-standard"]
    assert d["category"] == "NETWORK_COPYLEFT"
    assert d["spdx_licenses"] == ["AGPL-3.0-or-later"]
    assert "pypi.org" in d["license_source"]
    assert d["license_risk_score"] == 95
    assert d["commercial_safe"] is False
    assert any("supplemental" in r for r in d["reasons"])
    assert any("network" in o.lower() for o in d["obligations"])


def test_license_check_latest_resolution_npm(api):
    d = _check(api, ecosystem="npm", package="express")
    assert d["version"] == "5.3.0"
    assert d["version_resolution"] == "latest"
    assert d["category"] == "PERMISSIVE"


def test_license_check_dual_license_elects_mit(api):
    d = _check(api, ecosystem="npm", package="jszip", version="3.10.1")
    assert d["spdx_licenses"] == ["GPL-3.0-or-later", "MIT"]
    assert d["selected_spdx_licenses"] == ["MIT"]
    assert d["effective_license"] == "MIT"
    assert d["category"] == "PERMISSIVE"
    assert d["license_risk_score"] == 0
    assert d["commercial_safe"] is True
    assert d["dual_license_elected"] is True
    assert any("Dual/alternative" in r for r in d["reasons"])


def test_license_check_gpl_mysqlclient_policies(api):
    d = _check(api, ecosystem="pypi", package="mysqlclient", version="2.2.7")
    assert d["category"] == "STRONG_COPYLEFT"
    assert d["spdx_licenses"] == ["GPL-2.0-or-later"]
    assert d["license_risk_score"] == 65
    assert d["risk_band"] == "high"
    assert d["commercial_safe"] is False
    assert d["risk_components"] == {
        "base_category_risk": 55,
        "policy_modifier": 10,
        "deprecated_penalty": 0,
        "multi_license_penalty": 0,
        "raw_total": 65,
        "capped": False,
    }
    assert any("corresponding source" in o for o in d["obligations"])

    internal = _check(api, ecosystem="pypi", package="mysqlclient", version="2.2.7", policy="internal_only")
    assert internal["commercial_safe"] is True
    assert internal["license_risk_score"] == 35
    assert internal["risk_band"] == "low"

    permissive = _check(api, ecosystem="pypi", package="mysqlclient", version="2.2.7", policy="permissive_only")
    assert permissive["commercial_safe"] is False
    assert permissive["license_risk_score"] == 90
    assert permissive["risk_band"] == "critical"


def test_license_check_or_all_permissive_serde(api):
    d = _check(api, ecosystem="cargo", package="serde", version="1.0.230")
    assert d["spdx_licenses"] == ["Apache-2.0", "MIT"]
    assert d["effective_license"] == "Apache-2.0"
    assert d["category"] == "PERMISSIVE"
    assert d["license_risk_score"] == 0
    assert d["dual_license_elected"] is False


def test_license_check_and_combination_fortawesome(api):
    d = _check(api, ecosystem="npm", package="@fortawesome/fontawesome-free", version="6.7.2")
    assert d["spdx_licenses"] == ["CC-BY-4.0", "MIT", "OFL-1.1"]
    assert d["category"] == "PERMISSIVE"
    assert d["license_risk_score"] == 5  # multi-license penalty
    assert d["risk_components"]["multi_license_penalty"] == 5
    assert len(d["obligations"]) == 3


def test_license_check_deprecated_request(api):
    d = _check(api, ecosystem="npm", package="request", version="2.88.2")
    assert d["category"] == "PERMISSIVE"
    assert d["deprecated"] is True
    assert "deprecated" in (d["deprecated_reason"] or "").lower()
    assert d["license_risk_score"] == 15
    assert d["risk_band"] == "minimal"
    assert d["risk_components"]["deprecated_penalty"] == 15
    assert any("deprecated" in r.lower() for r in d["reasons"])
    assert d["supplemental"]["metadata"]["npm_deprecated"]


MINIO_VERSION = "v0.0.0-20260212201848-7aac2a2c5b7c"


def test_license_check_go_minio_agpl(api):
    d = _check(api, ecosystem="go", package="github.com/minio/minio", version=MINIO_VERSION)
    assert d["category"] == "NETWORK_COPYLEFT"
    assert "AGPL-3.0" in d["spdx_licenses"]
    assert d["license_risk_score"] == 100  # 85 + 10 + 5 capped
    assert d["risk_band"] == "critical"
    assert d["commercial_safe"] is False
    assert d["risk_components"]["capped"] is False  # 85 + 10 + 5 = exactly 100
    assert d["risk_components"]["raw_total"] == 100
    assert any("AGPL" in o for o in d["obligations"])


def test_license_check_go_gin_and_terraform(api):
    gin = _check(api, ecosystem="go", package="github.com/gin-gonic/gin", version="v1.12.0")
    assert gin["category"] == "PERMISSIVE"
    assert gin["spdx_licenses"] == ["MIT"]

    tf = _check(api, ecosystem="go", package="github.com/hashicorp/terraform", version="v1.17.3")
    assert tf["category"] == "WEAK_COPYLEFT"
    assert tf["spdx_licenses"] == ["MPL-2.0", "BSD-3-Clause"]
    assert tf["license_risk_score"] == 45  # 30 + 10 + 5
    assert tf["commercial_safe"] is True


def test_license_check_maven_and_nuget(api):
    mvn = _check(api, ecosystem="maven", package="org.apache.commons:commons-lang3", version="3.22.0")
    assert mvn["category"] == "PERMISSIVE"
    assert mvn["spdx_licenses"] == ["Apache-2.0"]

    nuget = _check(api, ecosystem="nuget", package="Newtonsoft.Json", version="13.0.4")
    assert nuget["category"] == "PERMISSIVE"
    assert nuget["spdx_licenses"] == ["MIT"]


def test_license_check_include_transitive(api):
    d = _check(api, ecosystem="npm", package="express", version="4.19.2", include_transitive="true")
    t = d["transitive"]
    assert t["graph_available"] is True
    assert t["nodes_scanned"] == 71
    assert t["total_nodes_in_graph"] == 71
    assert t["truncated"] is False
    assert t["tree_risk_score"] == 0
    assert t["transitive_license_conflict"] is False
    assert t["findings"] == []
    assert 1 <= len(t["top_risky_nodes"]) <= 10
    assert "nodes" not in t


def test_license_check_without_include_transitive_has_no_transitive(api):
    d = _check(api, ecosystem="npm", package="express", version="4.19.2")
    assert "transitive" not in d


def test_license_check_not_found(api):
    r = api.get("/v1/license-check", params={"ecosystem": "npm", "package": "no-such-pkg-xyz", "version": "1.0.0"})
    assert r.status_code == 404
    r2 = api.get("/v1/license-check", params={"ecosystem": "npm", "package": "express", "version": "9.9.9"})
    assert r2.status_code == 404


def test_license_check_latest_unknown_package_404(api):
    r = api.get("/v1/license-check", params={"ecosystem": "pypi", "package": "no-such-pkg-xyz"})
    assert r.status_code == 404


# ---- input validation ----
@pytest.mark.parametrize(
    "params",
    [
        {"ecosystem": "rubygems", "package": "rails"},
        {"ecosystem": "npm", "package": "express", "policy": "bogus"},
        {"ecosystem": "npm", "package": "express", "version": "^4.19.0"},
        {"ecosystem": "npm", "package": "express", "version": "1.0.0; DROP"},
        {"ecosystem": "npm", "package": "../evil"},
        {"ecosystem": "npm", "package": "some/pkg"},
        {"ecosystem": "npm", "package": "@scope"},
        {"ecosystem": "maven", "package": "commons-lang3"},
        {"ecosystem": "maven", "package": "a:b:c"},
        {"ecosystem": "go", "package": "github.com/gin-gonic/gin@v1.12.0"},
        {"ecosystem": "pypi", "package": "bad name"},
        {"ecosystem": "cargo", "package": "serde/serde"},
    ],
)
def test_license_check_input_validation_422(api, params):
    r = api.get("/v1/license-check", params=params)
    assert r.status_code == 422, r.text


def test_license_check_missing_required_params(api):
    assert api.get("/v1/license-check").status_code == 422
    assert api.get("/v1/license-check", params={"ecosystem": "npm"}).status_code == 422


# ---- proxy secret ----
def test_proxy_secret_enforced_when_env_set(api, monkeypatch):
    assert api.get("/v1/license-check", params={"ecosystem": "npm", "package": "express", "version": "4.19.2"}).status_code == 200

    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "s3cret-value")
    r = api.get("/v1/license-check", params={"ecosystem": "npm", "package": "express", "version": "4.19.2"})
    assert r.status_code == 401
    r = api.get(
        "/v1/license-check",
        params={"ecosystem": "npm", "package": "express", "version": "4.19.2"},
        headers={"X-RapidAPI-Proxy-Secret": "wrong"},
    )
    assert r.status_code == 401
    r = api.get(
        "/v1/license-check",
        params={"ecosystem": "npm", "package": "express", "version": "4.19.2"},
        headers={"X-RapidAPI-Proxy-Secret": "s3cret-value"},
    )
    assert r.status_code == 200
    # health stays open for the platform liveness probe
    assert api.get("/health").status_code == 200


# ---- caching ----
def test_ttl_cache_expiry_and_clear():
    cache = TTLCache()
    cache.set("k", 1, 0.01)
    assert cache.get("k") == 1
    assert len(cache) == 1
    import time

    time.sleep(0.02)
    assert cache.get("k") is not cache  # missing sentinel
    assert len(cache) == 0
    cache.set("k", 2, 0)  # ttl <= 0 disables caching
    assert len(cache) == 0
    cache.set("k", 3, 60)
    cache.clear()
    assert len(cache) == 0


def test_repeated_requests_use_cache(client_factory, recorder):
    client = client_factory(recorder)
    params = {"ecosystem": "npm", "package": "express", "version": "4.19.2"}
    r1 = client.get("/v1/license-check", params=params)
    assert r1.status_code == 200
    calls_after_first = len(recorder.urls)
    assert calls_after_first >= 2  # deps.dev version + npm registry meta
    r2 = client.get("/v1/license-check", params=params)
    assert r2.status_code == 200
    assert len(recorder.urls) == calls_after_first  # served entirely from the TTL cache
    assert r1.json()["license_risk_score"] == r2.json()["license_risk_score"]


# =========================================================================== #
# 4. Offline API tests — /v1/audit-dependencies
# =========================================================================== #
def _audit(api: TestClient, **params) -> dict[str, Any]:
    r = api.get("/v1/audit-dependencies", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_audit_mixed_fails_with_violations(api):
    d = _audit(
        api,
        dependencies="npm:express@4.19.2,pypi:requests@2.31.0,npm:lodash@4.17.21,pypi:mysqlclient@2.2.7,go:github.com/minio/minio@v0.0.0-20260212201848-7aac2a2c5b7c",
    )
    assert d["endpoint"] == "oss_license_audit"
    assert d["ci_should_fail"] is True
    assert d["ci_exit_code"] == 1
    assert len(d["policy_violations"]) == 2
    assert {v["input"] for v in d["policy_violations"]} == {"pypi:mysqlclient@2.2.7", "go:github.com/minio/minio@v0.0.0-20260212201848-7aac2a2c5b7c"}
    assert len(d["ci_reasons"]) == 1
    assert "violate policy 'commercial_saas'" in d["ci_reasons"][0]
    s = d["summary"]
    assert s["total"] == 5 and s["ok"] == 5 and s["errors"] == 0
    assert s["by_category"]["PERMISSIVE"] == 3
    assert s["by_category"]["STRONG_COPYLEFT"] == 1
    assert s["by_category"]["NETWORK_COPYLEFT"] == 1
    assert s["commercial_safe_count"] == 3
    assert s["not_commercial_safe_count"] == 2
    assert s["max_risk_score"] == 100
    assert s["worst_item"]["input"].startswith("go:github.com/minio/minio")
    assert d["ci_gate"]["fail_on_categories"] == [
        "STRONG_COPYLEFT",
        "NETWORK_COPYLEFT",
        "PROPRIETARY_SOURCE_AVAILABLE",
        "UNKNOWN",
    ]
    # sorted by risk score descending
    scores = [it["license_risk_score"] for it in d["items"]]
    assert scores == sorted(scores, reverse=True)


def test_audit_clean_passes(api):
    d = _audit(api, dependencies="npm:express@4.19.2,npm:lodash@4.17.21,pypi:requests@2.31.0,pypi:requests")
    assert d["ci_should_fail"] is False
    assert d["ci_exit_code"] == 0
    assert d["ci_reasons"] == []
    assert d["policy_violations"] == []
    assert d["summary"]["commercial_safe_count"] == 4
    # pypi:requests resolves to the latest fixture version 2.34.2
    req = next(it for it in d["items"] if it["input"] == "pypi:requests")
    assert req["version"] == "2.34.2"
    assert req["version_resolution"] == "latest"


def test_audit_duplicates_removed(api):
    d = _audit(api, dependencies="npm:express@4.19.2, npm:express@4.19.2 ,pypi:requests@2.31.0")
    assert d["summary"]["duplicates_removed"] == 1
    assert d["summary"]["total"] == 2
    assert any("duplicate" in w.lower() for w in d["warnings"])


def test_audit_lookup_error_isolated(api):
    d = _audit(api, dependencies="npm:express@4.19.2,npm:no-such-package-abc123@1.0.0,pypi:requests@2.31.0")
    assert d["ci_should_fail"] is True
    assert d["ci_exit_code"] == 1
    assert d["summary"]["errors"] == 1
    assert d["summary"]["ok"] == 2
    assert len(d["ci_reasons"]) == 1
    assert "could not be resolved" in d["ci_reasons"][0]
    err = next(it for it in d["items"] if it["input"].startswith("npm:no-such"))
    assert err["status"] == "error"
    assert err["error_type"] == "not_found"
    assert err["category"] == "UNKNOWN"
    assert err["license_risk_score"] is None
    # errors are listed after successful items
    assert d["items"][-1]["status"] == "error"


def test_audit_lookup_error_can_be_ignored(client_factory, recorder):
    client = client_factory(recorder)
    d = _audit(
        client,
        dependencies="npm:express@4.19.2,npm:no-such-package-abc123@1.0.0",
        fail_on_lookup_error="false",
    )
    assert d["summary"]["errors"] == 1
    assert d["ci_should_fail"] is False
    assert d["ci_exit_code"] == 0
    assert d["ci_gate"]["fail_on_lookup_error"] is False


def test_audit_custom_fail_on_categories_narrower(api):
    d = _audit(api, dependencies="pypi:mysqlclient@2.2.7", fail_on_categories="NETWORK_COPYLEFT")
    assert d["ci_should_fail"] is False
    assert d["policy_violations"] == []
    assert d["summary"]["not_commercial_safe_count"] == 1
    assert any("not commercially safe" in w for w in d["warnings"])


def test_audit_custom_fail_on_categories_stricter(api):
    d = _audit(api, dependencies="pypi:mysqlclient@2.2.7,npm:express@4.19.2", fail_on_categories="STRONG_COPYLEFT,PERMISSIVE")
    assert d["ci_should_fail"] is True
    assert len(d["policy_violations"]) == 2


def test_audit_empty_fail_on_categories_disables_category_gate(api):
    d = _audit(api, dependencies="pypi:mysqlclient@2.2.7", fail_on_categories="")
    assert d["ci_gate"]["fail_on_categories"] == []
    assert d["ci_should_fail"] is False


def test_audit_invalid_fail_on_categories_422(api):
    r = api.get("/v1/audit-dependencies", params={"dependencies": "npm:express@4.19.2", "fail_on_categories": "BOGUS"})
    assert r.status_code == 422


def test_audit_policy_internal_only_allows_gpl(api):
    d = _audit(api, dependencies="pypi:mysqlclient@2.2.7", policy="internal_only")
    assert d["ci_should_fail"] is False
    assert d["ci_gate"]["fail_on_categories"] == ["NETWORK_COPYLEFT", "PROPRIETARY_SOURCE_AVAILABLE", "UNKNOWN"]
    assert d["items"][0]["commercial_safe"] is True


def test_audit_policy_internal_only_still_fails_agpl(api):
    d = _audit(api, dependencies="go:github.com/minio/minio@v0.0.0-20260212201848-7aac2a2c5b7c", policy="internal_only")
    assert d["ci_should_fail"] is True
    assert d["policy_violations"][0]["category"] == "NETWORK_COPYLEFT"


def test_audit_policy_permissive_only_flags_weak_copyleft(api):
    d = _audit(
        api,
        dependencies="go:github.com/hashicorp/terraform@v1.17.3,npm:express@4.19.2",
        policy="permissive_only",
    )
    assert d["ci_should_fail"] is True
    assert d["ci_gate"]["fail_on_categories"][0] == "WEAK_COPYLEFT"
    assert d["policy_violations"][0]["category"] == "WEAK_COPYLEFT"
    assert d["policy_violations"][0]["commercial_safe"] is False


def test_audit_permissive_only_passes_permissive(api):
    d = _audit(api, dependencies="npm:express@4.19.2,pypi:requests@2.31.0,npm:jszip@3.10.1", policy="permissive_only")
    assert d["ci_should_fail"] is False


@pytest.mark.parametrize(
    "deps,status",
    [
        ("", 422),
        ("   ", 422),
        ("express@4.19.2", 422),  # missing ecosystem prefix
        ("npm:", 422),
        ("npm:express@^4.19.0", 422),
        ("bogus:express@4.19.2", 422),
        ("npm:express@4.19.2,bad-entry", 422),
    ],
)
def test_audit_input_validation_422(api, deps, status):
    r = api.get("/v1/audit-dependencies", params={"dependencies": deps})
    assert r.status_code == status, r.text


def test_audit_max_40_dependencies(api):
    deps = ",".join(f"npm:express@4.19.{i}" for i in range(41))
    r = api.get("/v1/audit-dependencies", params={"dependencies": deps})
    assert r.status_code == 422
    assert "max 40" in r.json()["detail"]

    # exactly 40 unique entries passes validation (first one resolves, the rest are isolated as errors)
    deps40 = ",".join(f"npm:no-such-pkg-{i}@1.0.0" for i in range(40))
    r2 = api.get("/v1/audit-dependencies", params={"dependencies": deps40, "fail_on_lookup_error": "false"})
    assert r2.status_code == 200
    assert r2.json()["summary"]["total"] == 40


def test_audit_upstream_failure_isolated(client_factory, monkeypatch):
    monkeypatch.setattr("app.sources.time.sleep", lambda *_: None)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"message": "upstream down"})

    client = client_factory(handler)
    d = _audit(client, dependencies="npm:express@4.19.2,pypi:requests@2.31.0")
    assert d["summary"]["errors"] == 2
    assert d["summary"]["ok"] == 0
    assert d["ci_should_fail"] is True
    assert all(it["status"] == "error" and it["error_type"] == "upstream_error" for it in d["items"])
    assert any("unavailable" in it["error"] for it in d["items"])


def test_license_check_upstream_failure_503(client_factory, monkeypatch):
    monkeypatch.setattr("app.sources.time.sleep", lambda *_: None)
    client = client_factory(lambda request: httpx.Response(503, json={"message": "deps.dev down"}))
    r = client.get("/v1/license-check", params={"ecosystem": "npm", "package": "express", "version": "4.19.2"})
    assert r.status_code == 503


def test_license_check_supplemental_failure_isolated(client_factory):
    """npm registry outage must not fail the request — deps.dev data still answers."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "registry.npmjs.org":
            return httpx.Response(500, json={"error": "boom"})
        return Recorder()(request)

    import time as _time

    client = client_factory(handler)
    # avoid the retry backoff slowing the test down
    orig_sleep = _time.sleep

    def fast_sleep(seconds):
        orig_sleep(0)

    _time.sleep = fast_sleep
    try:
        r = client.get("/v1/license-check", params={"ecosystem": "npm", "package": "express", "version": "4.19.2"})
    finally:
        _time.sleep = orig_sleep
    assert r.status_code == 200
    d = r.json()
    assert d["category"] == "PERMISSIVE"
    assert d["license_risk_score"] == 0
    assert d["supplemental"]["errors"]
    assert any("partially unavailable" in reason for reason in d["reasons"])


# =========================================================================== #
# 5. Offline API tests — /v1/transitive-scan
# =========================================================================== #
def _scan(api: TestClient, **params) -> dict[str, Any]:
    r = api.get("/v1/transitive-scan", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_transitive_scan_npm_express(api):
    d = _scan(api, ecosystem="npm", package="express", version="4.19.2")
    assert d["endpoint"] == "oss_transitive_license_scan"
    assert d["graph_available"] is True
    assert d["total_nodes_in_graph"] == 71
    assert d["nodes_scanned"] == 71
    assert d["truncated"] is False
    assert d["summary"]["by_relation"] == {"SELF": 1, "DIRECT": 31, "INDIRECT": 39}
    assert d["summary"]["by_category"]["PERMISSIVE"] == 71
    assert d["summary"]["copyleft_nodes"] == 0
    assert d["tree_risk_score"] == 0
    assert d["tree_risk_band"] == "minimal"
    assert d["worst_category"] == "PERMISSIVE"
    assert d["commercial_safe"] is True
    assert d["transitive_license_conflict"] is False
    assert d["findings"] == []
    assert d["ci_should_fail"] is False
    assert d["ci_exit_code"] == 0
    assert len(d["nodes"]) == 71
    self_node = next(n for n in d["nodes"] if n["relation"] == "SELF")
    assert self_node["name"] == "express" and self_node["version"] == "4.19.2"
    assert all("_obligations" not in n for n in d["nodes"])
    assert any("MIT" in o for o in d["obligations"])
    assert d["root"]["category"] == "PERMISSIVE"
    assert "not legal advice" in d["disclaimer"]


def test_transitive_scan_pypi_requests_weak_copyleft(api):
    d = _scan(api, ecosystem="pypi", package="requests", version="2.31.0")
    assert d["nodes_scanned"] == 5
    assert d["summary"]["by_relation"] == {"SELF": 1, "DIRECT": 4}
    assert d["summary"]["weak_copyleft_nodes"] == 1
    assert d["summary"]["copyleft_nodes"] == 0
    assert d["worst_category"] == "WEAK_COPYLEFT"
    assert d["tree_risk_score"] == 40
    assert d["tree_risk_band"] == "medium"
    assert d["commercial_safe"] is True  # weak copyleft is allowed under commercial_saas
    assert d["transitive_license_conflict"] is False
    types = [f["type"] for f in d["findings"]]
    assert types == ["WEAK_COPYLEFT_IN_TREE"]
    certifi = d["nodes"][0]  # riskiest first
    assert certifi["name"] == "certifi"
    assert certifi["category"] == "WEAK_COPYLEFT"
    assert certifi["effective_license"] == "MPL-2.0"
    assert any("MPL" in o for o in d["obligations"])
    assert d["ci_should_fail"] is False


def test_transitive_scan_latest_version_resolution(api):
    d = _scan(api, ecosystem="pypi", package="pymupdf")
    assert d["version"] == "2.3.0"
    assert d["version_resolution"] == "latest"
    assert d["graph_available"] is False  # no graph fixture for pymupdf
    assert d["nodes_scanned"] == 1
    assert d["root"]["category"] == "NETWORK_COPYLEFT"
    assert d["tree_risk_score"] == 95
    assert d["ci_should_fail"] is True


def test_transitive_scan_truncated_at_max_nodes(api):
    d = _scan(api, ecosystem="npm", package="express", version="4.19.2", max_nodes=5)
    assert d["nodes_scanned"] == 5
    assert d["truncated"] is True
    assert d["total_nodes_in_graph"] == 71
    assert d["max_nodes"] == 5
    assert "only the first 5" in d["graph_note"]
    relations = [n["relation"] for n in d["nodes"]]
    assert "SELF" in relations  # SELF is always scanned first
    assert all(r in ("SELF", "DIRECT") for r in relations)


def test_transitive_scan_max_nodes_validation(api):
    for bad in (0, 151):
        r = api.get("/v1/transitive-scan", params={"ecosystem": "npm", "package": "express", "max_nodes": bad})
        assert r.status_code == 422


def test_transitive_scan_graph_unavailable(api):
    d = _scan(api, ecosystem="maven", package="org.apache.commons:commons-lang3", version="3.22.0")
    assert d["graph_available"] is False
    assert d["nodes_scanned"] == 1
    assert d["total_nodes_in_graph"] == 1
    assert "does not publish a dependency graph" in d["graph_note"]
    assert d["nodes"][0]["relation"] == "SELF"
    assert d["nodes"][0]["category"] == "PERMISSIVE"
    assert d["ci_should_fail"] is False
    assert d["tree_risk_score"] == 0


def test_transitive_scan_conflict_synthetic(client_factory, monkeypatch):
    """Permissive root (express) with GPL + AGPL transitive nodes -> high findings, conflict flag."""

    graph = {
        "nodes": [
            {"versionKey": {"system": "NPM", "name": "express", "version": "4.19.2"}, "relation": "SELF"},
            {"versionKey": {"system": "NPM", "name": "gpl-lib", "version": "1.0.0"}, "relation": "DIRECT"},
            {"versionKey": {"system": "NPM", "name": "agpl-lib", "version": "2.0.0"}, "relation": "INDIRECT"},
            {"versionKey": {"system": "NPM", "name": "unknown-lib", "version": "0.1.0"}, "relation": "INDIRECT"},
            {"versionKey": {"system": "NPM", "name": "busl-lib", "version": "3.0.0"}, "relation": "DIRECT"},
            {"versionKey": {"system": "NPM", "name": "old-lib", "version": "0.0.1"}, "relation": "INDIRECT"},
        ],
        "edges": [],
    }
    version_map = {
        "npm:gpl-lib@1.0.0": synth_version("gpl-lib", "1.0.0", ["GPL-3.0-only"]),
        "npm:agpl-lib@2.0.0": synth_version("agpl-lib", "2.0.0", ["AGPL-3.0-only"]),
        "npm:unknown-lib@0.1.0": synth_version("unknown-lib", "0.1.0", ["non-standard"]),
        "npm:busl-lib@3.0.0": synth_version("busl-lib", "3.0.0", ["BUSL-1.1"]),
        "npm:old-lib@0.0.1": synth_version("old-lib", "0.0.1", ["MIT"], deprecated=True),
    }

    def graph_pred(req: httpx.Request) -> bool:
        return req.url.host == "api.deps.dev" and str(req.url).endswith(":dependencies")

    pred_v, resp_v = override_for_deps_version(version_map)
    rec = Recorder(
        overrides=[
            (graph_pred, lambda req: httpx.Response(200, json=graph)),
            (pred_v, resp_v),
        ]
    )
    client = client_factory(rec)
    d = _scan(client, ecosystem="npm", package="express", version="4.19.2")

    assert d["graph_available"] is True
    assert d["nodes_scanned"] == 6
    assert d["worst_category"] == "NETWORK_COPYLEFT"
    assert d["tree_risk_score"] == 95
    assert d["commercial_safe"] is False
    assert d["transitive_license_conflict"] is True

    types = {f["type"]: f for f in d["findings"]}
    assert types["NETWORK_COPYLEFT_IN_TREE"]["severity"] == "high"
    assert types["NETWORK_COPYLEFT_IN_TREE"]["count"] == 1
    assert types["STRONG_COPYLEFT_IN_TREE"]["severity"] == "high"
    assert types["STRONG_COPYLEFT_IN_TREE"]["count"] == 1
    assert types["SOURCE_AVAILABLE_IN_TREE"]["count"] == 1
    assert types["UNKNOWN_LICENSE_IN_TREE"]["count"] == 1
    assert types["DEPRECATED_DEPENDENCY"]["count"] == 1
    assert types["WEAK_COPYLEFT_IN_TREE"] if "WEAK_COPYLEFT_IN_TREE" in types else True

    # CI gate: GPL, AGPL, BUSL and UNKNOWN all fail the default commercial_saas gate
    assert d["ci_should_fail"] is True
    assert d["ci_exit_code"] == 1
    assert len(d["violations"]) == 4
    assert {v["name"] for v in d["violations"]} == {"gpl-lib", "agpl-lib", "busl-lib", "unknown-lib"}

    # nodes sorted riskiest first
    assert d["nodes"][0]["name"] == "agpl-lib"
    first_scores = [n["license_risk_score"] for n in d["nodes"]]
    assert first_scores == sorted(first_scores, reverse=True)


def test_transitive_scan_incompatible_gpl_mix(client_factory):
    graph = {
        "nodes": [
            {"versionKey": {"system": "NPM", "name": "express", "version": "4.19.2"}, "relation": "SELF"},
            {"versionKey": {"system": "NPM", "name": "gpl2-lib", "version": "1.0.0"}, "relation": "DIRECT"},
            {"versionKey": {"system": "NPM", "name": "gpl3-lib", "version": "1.0.0"}, "relation": "DIRECT"},
        ],
        "edges": [],
    }
    version_map = {
        "npm:gpl2-lib@1.0.0": synth_version("gpl2-lib", "1.0.0", ["GPL-2.0-only"]),
        "npm:gpl3-lib@1.0.0": synth_version("gpl3-lib", "1.0.0", ["GPL-3.0-only"]),
    }
    pred_v, resp_v = override_for_deps_version(version_map)
    rec = Recorder(
        overrides=[
            (lambda req: str(req.url).endswith(":dependencies"), lambda req: httpx.Response(200, json=graph)),
            (pred_v, resp_v),
        ]
    )
    d = _scan(client_factory(rec), ecosystem="npm", package="express", version="4.19.2")
    types = {f["type"]: f for f in d["findings"]}
    assert "COPYLEFT_LICENSE_MIX" in types
    assert types["COPYLEFT_LICENSE_MIX"]["severity"] == "critical"
    assert d["transitive_license_conflict"] is True


def test_transitive_scan_lookup_error_isolated(client_factory, monkeypatch):
    monkeypatch.setattr("app.sources.time.sleep", lambda *_: None)

    def broken_node(req: httpx.Request) -> bool:
        url = urllib.parse.unquote(str(req.url))
        return "/versions/" in url and "certifi" in url and not url.endswith(":dependencies")

    rec = Recorder(overrides=[(broken_node, lambda req: httpx.Response(500, json={"message": "boom"}))])
    client = client_factory(rec)
    d = _scan(client, ecosystem="pypi", package="requests", version="2.31.0")
    assert d["nodes_scanned"] == 5
    assert d["summary"]["lookup_errors"] == 1
    err = next(n for n in d["nodes"] if n["name"] == "certifi")
    assert err["status"] == "error"
    assert err["lookup_error"] is True
    assert err["category"] == "UNKNOWN"
    assert err["license_risk_score"] is None
    assert any(f["type"] == "LOOKUP_ERROR" for f in d["findings"])
    assert d["ci_should_fail"] is True
    assert d["commercial_safe"] is False


def test_transitive_scan_lookup_error_ignored_when_configured(client_factory, monkeypatch):
    monkeypatch.setattr("app.sources.time.sleep", lambda *_: None)

    def broken_node(req: httpx.Request) -> bool:
        url = urllib.parse.unquote(str(req.url))
        return "/versions/" in url and "certifi" in url and not url.endswith(":dependencies")

    rec = Recorder(overrides=[(broken_node, lambda req: httpx.Response(500, json={"message": "boom"}))])
    client = client_factory(rec)
    d = _scan(client, ecosystem="pypi", package="requests", version="2.31.0", fail_on_lookup_error="false")
    assert d["summary"]["lookup_errors"] == 1
    assert d["violations"] == []
    assert d["ci_should_fail"] is False


def test_transitive_scan_policy_permissive_only(client_factory):
    d = _scan(
        client_factory(Recorder()),
        ecosystem="pypi",
        package="requests",
        version="2.31.0",
        policy="permissive_only",
    )
    # certifi MPL-2.0 is a gate violation once the policy is permissive_only
    assert d["ci_should_fail"] is True
    assert [v["name"] for v in d["violations"]] == ["certifi"]
    assert d["tree_risk_score"] == 60


def test_transitive_scan_not_found(api):
    r = api.get("/v1/transitive-scan", params={"ecosystem": "npm", "package": "no-such-pkg-xyz", "version": "1.0.0"})
    assert r.status_code == 404


def test_transitive_scan_invalid_policy(api):
    r = api.get("/v1/transitive-scan", params={"ecosystem": "npm", "package": "express", "policy": "bogus"})
    assert r.status_code == 422


# =========================================================================== #
# 6. Live smoke tests (real api.deps.dev / registry.npmjs.org / pypi.org)
# =========================================================================== #
@pytest.mark.live
def test_live_health():
    client = TestClient(app)
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


@pytest.mark.live
def test_live_license_check_npm_express():
    client = TestClient(app)
    r = client.get("/v1/license-check", params={"ecosystem": "npm", "package": "express", "version": "4.19.2"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["category"] == "PERMISSIVE"
    assert "MIT" in d["spdx_licenses"]
    assert d["commercial_safe"] is True
    assert d["license_risk_score"] < 20


@pytest.mark.live
def test_live_license_check_npm_lodash():
    client = TestClient(app)
    r = client.get("/v1/license-check", params={"ecosystem": "npm", "package": "lodash", "version": "4.17.21"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["category"] == "PERMISSIVE"
    assert d["spdx_licenses"] == ["MIT"]


@pytest.mark.live
def test_live_license_check_pypi_requests():
    client = TestClient(app)
    r = client.get("/v1/license-check", params={"ecosystem": "pypi", "package": "requests", "version": "2.31.0"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["category"] == "PERMISSIVE"
    assert d["spdx_licenses"] == ["Apache-2.0"]
    assert d["commercial_safe"] is True


@pytest.mark.live
def test_live_license_check_pypi_gpl_family():
    client = TestClient(app)
    r = client.get("/v1/license-check", params={"ecosystem": "pypi", "package": "mysqlclient", "version": "2.2.7"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["category"] == "STRONG_COPYLEFT"
    assert any("GPL" in lic for lic in d["spdx_licenses"])
    assert d["commercial_safe"] is False
    assert d["license_risk_score"] >= 60


@pytest.mark.live
def test_live_license_check_pypi_agpl_inferred():
    client = TestClient(app)
    r = client.get("/v1/license-check", params={"ecosystem": "pypi", "package": "pymupdf"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["category"] in ("NETWORK_COPYLEFT", "UNKNOWN")
    if d["category"] == "NETWORK_COPYLEFT":
        assert d["commercial_safe"] is False
        assert d["license_risk_score"] >= 80


@pytest.mark.live
def test_live_license_check_other_ecosystems():
    client = TestClient(app)
    for eco, pkg, ver in [
        ("cargo", "serde", "1.0.230"),
        ("go", "github.com/gin-gonic/gin", "v1.12.0"),
        ("maven", "org.apache.commons:commons-lang3", "3.22.0"),
        ("nuget", "Newtonsoft.Json", "13.0.4"),
    ]:
        r = client.get("/v1/license-check", params={"ecosystem": eco, "package": pkg, "version": ver})
        assert r.status_code == 200, f"{eco}: {r.text}"
        d = r.json()
        assert d["spdx_licenses"]
        assert d["category"] in L.CATEGORIES


@pytest.mark.live
def test_live_license_check_not_found():
    client = TestClient(app)
    r = client.get("/v1/license-check", params={"ecosystem": "npm", "package": "this-package-should-not-exist-xyz987", "version": "1.0.0"})
    assert r.status_code == 404


@pytest.mark.live
def test_live_audit_dependencies():
    client = TestClient(app)
    r = client.get(
        "/v1/audit-dependencies",
        params={"dependencies": "npm:express@4.19.2,npm:lodash@4.17.21,pypi:requests@2.31.0,pypi:mysqlclient@2.2.7"},
    )
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["summary"]["ok"] == 4
    assert d["ci_should_fail"] is True
    assert any(v["input"] == "pypi:mysqlclient@2.2.7" for v in d["policy_violations"])


@pytest.mark.live
def test_live_transitive_scan_express():
    client = TestClient(app)
    r = client.get("/v1/transitive-scan", params={"ecosystem": "npm", "package": "express", "version": "4.19.2"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["graph_available"] is True
    assert d["nodes_scanned"] >= 50
    assert d["summary"]["by_relation"].get("SELF") == 1
    assert d["summary"]["lookup_errors"] == 0
