"""Open-Source License Compliance & Copyleft Risk Audit API — FastAPI entry point.

API.market / RapidAPI / Zyla ready: every business endpoint is a plain JSON GET with query
parameters, and the OpenAPI 3.1 schema is served at /openapi.json (a static copy lives in
docs/openapi.json with stable operationIds that become MCP tool names).
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from typing import Any, Iterator

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request

from . import API_NAME, __version__
from . import licenses as L
from .engine import (
    DISCLAIMER,
    ECOSYSTEMS,
    InputError,
    MAX_AUDIT_DEPS,
    MAX_TRANSITIVE_NODES,
    NotFoundError,
    audit_dependencies_core,
    license_check_core,
    transitive_scan_core,
)
from .sources import USER_AGENT, SourceClient, SourceError

SOURCES = [
    "api.deps.dev/v3 (licenses, versions, dependency graph)",
    "registry.npmjs.org (license / deprecated / maintainers meta)",
    "pypi.org/pypi (license / license_expression / classifiers / yanked meta)",
]

DESCRIPTION = """
**Audit any open-source package for license risk in one call — deterministic 0–100 `license_risk_score`,
a typed `category` (permissive → AGPL / SSPL / BUSL → unknown), a `commercial_safe` verdict for your policy,
obligations and a CI gate — across npm, PyPI, Go, Maven, Cargo and NuGet.**

Open-Source License Compliance & Copyleft Risk Audit API sits on top of the **official, keyless
deps.dev API** (`api.deps.dev`, Google Open Source Insights) with registry metadata from
**registry.npmjs.org** and **pypi.org**. You pass an `ecosystem`, a `package` and optionally a
`version`; the API resolves the license expression, classifies it and tells you what to do:

- **`category`** — `PERMISSIVE` · `WEAK_COPYLEFT` (LGPL, MPL, EPL, CDDL) · `STRONG_COPYLEFT` (GPL, EUPL,
  OSL) · `NETWORK_COPYLEFT` (AGPL, SSPL, RPL) · `PROPRIETARY_SOURCE_AVAILABLE` (BUSL, Elastic, Commons
  Clause, PolyForm, CC-BY-NC, UNLICENSED) · `UNKNOWN` (missing / non-standard).
- **`spdx_licenses[]`** — every canonical SPDX identifier declared (e.g. `["GPL-3.0-or-later", "MIT"]`),
  plus **`effective_license`** — the license that actually applies after electing the least restrictive
  branch of an `OR` expression (dual-license aware) and applying `WITH <exception>` clauses.
- **`license_risk_score` (0–100)** + **`risk_band`** (`critical` 80–100 · `high` 60–79 · `medium` 40–59 ·
  `low` 20–39 · `minimal` 0–19) with an auditable `risk_components` breakdown:
  `score = clamp(0, 100, base_category_risk + policy_modifier + deprecated_penalty + multi_license_penalty)`
  - `base_category_risk` (0–85): PERMISSIVE 0 · WEAK_COPYLEFT 30 · STRONG_COPYLEFT 55 · UNKNOWN 50 ·
    PROPRIETARY_SOURCE_AVAILABLE 70 · NETWORK_COPYLEFT 85
  - `policy_modifier` (−20…+35): how the category is treated under the selected `policy`
  - `deprecated_penalty` 15: version marked deprecated / unlisted / yanked
  - `multi_license_penalty` 5: more than one license term applies together (AND)
- **`commercial_safe`** (bool) — whether the category is acceptable under the chosen `policy`:
  - `commercial_saas` (default): PERMISSIVE + WEAK_COPYLEFT allowed; GPL / AGPL / SSPL / source-available /
    unknown are not commercial-safe
  - `permissive_only`: only PERMISSIVE is allowed
  - `internal_only`: PERMISSIVE + WEAK + STRONG allowed (no distribution); network copyleft,
    source-available and unknown stay flagged
- **`obligations[]`** — concrete duties for the elected license(s) (retain notices, share LGPL/MPL file
  modifications, GPL source disclosure, AGPL network source offer, commercial license needed, ...).
- **`reasons[]`** — why the score is what it is (category, policy modifier, dual-license election, deprecation,
  supplemental license resolution).
- **`deprecated` / `deprecated_reason`** — version deprecation from deps.dev, the npm registry and PyPI yanks.

### Endpoints

| Method | Path | operationId (MCP tool name) | Purpose |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | Liveness probe |
| GET | `/` | `service_index` | Service metadata, scoring model, taxonomy, endpoint list |
| GET | `/v1/license-check` | `oss_license_check` | License verdict for one `ecosystem:package[@version]` (+ optional transitive overview) |
| GET | `/v1/audit-dependencies` | `oss_license_audit` | Batch-audit up to 40 dependencies + CI/CD gate (`ci_should_fail`) |
| GET | `/v1/transitive-scan` | `oss_transitive_license_scan` | Scan a package's dependency tree (max 150 nodes) for copyleft / unknown licenses and conflicts |

### Transitive scan & license conflicts

`/v1/transitive-scan` pulls the dependency graph from deps.dev
(`/v3/systems/{system}/packages/{pkg}/versions/{version}:dependencies`, nodes with relation
`SELF` / `DIRECT` / `INDIRECT`), looks up each node's license and returns every node with its
category, score and obligations — capped at **150 nodes** (SELF → DIRECT → INDIRECT). `findings[]`
reports `NETWORK_COPYLEFT_IN_TREE`, `STRONG_COPYLEFT_IN_TREE` (a copyleft dependency under a permissive
root), `SOURCE_AVAILABLE_IN_TREE`, `WEAK_COPYLEFT_IN_TREE`, `UNKNOWN_LICENSE_IN_TREE`,
`COPYLEFT_LICENSE_MIX` (GPL-2.0-only together with GPL-3.0-only), `DEPRECATED_DEPENDENCY` and
`LOOKUP_ERROR`. `transitive_license_conflict` is true when a high/critical finding exists.
deps.dev publishes dependency graphs for npm and PyPI packages; for other ecosystems the endpoint
returns HTTP 200 with `graph_available: false` and the root assessment only.

### Notes and honest limits

- **Informational only — not legal advice.** Classifications are deterministic heuristics over public
  registry metadata. Dual licenses, custom exceptions, per-version license changes and bundled
  third-party code can make the registry metadata incomplete. Verify with counsel before shipping.
- Independent service, not affiliated with Google (deps.dev), npm or the Python Packaging Authority.
- Every response carries `disclaimer`. Versions must be exact (`4.19.2`, `v1.12.0`); ranges are rejected.
- Data is live from the keyless public APIs and cached in-process for 5 minutes (configurable).
- An unknown package/version returns **HTTP 404** (batch: the item is isolated with `status: "error"`).
"""

from .openapi_examples import RESPONSE_EXAMPLES


app = FastAPI(
    title="Open-Source License Compliance & Copyleft Risk Audit API",
    version=__version__,
    description=DESCRIPTION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    contact={"name": "Open-Source License Compliance & Copyleft Risk Audit API"},
    license_info={"name": "Commercial API - API.market listing"},
    servers=[{"url": "/", "description": "Current host (API.market gateway or direct deployment)"}],
    openapi_tags=[
        {"name": "health", "description": "Liveness and service info"},
        {"name": "license-check", "description": "License classification and copyleft risk for one package version"},
        {"name": "audit-dependencies", "description": "Batch dependency audit with a CI/CD gate decision"},
        {"name": "transitive-scan", "description": "Dependency-tree license scan for copyleft and unknown licenses"},
    ],
)

def _install_openapi_examples(application: FastAPI) -> None:
    """Attach media-type-level 200 response examples (trimmed real live responses, 2026-12-25)."""
    base_openapi = application.openapi

    def custom_openapi():
        if application.openapi_schema:
            return application.openapi_schema
        schema = base_openapi()
        paths = schema.get("paths", {})
        for key, example in RESPONSE_EXAMPLES.items():
            method, _, path = key.partition(" ")
            operation = (paths.get(path) or {}).get(method.lower())
            if operation is None:
                continue
            responses = operation.setdefault("responses", {})
            content = responses.setdefault("200", {}).setdefault("content", {}).setdefault("application/json", {})
            content.setdefault("example", example)
        return schema

    application.openapi = custom_openapi


_install_openapi_examples(app)



def verify_proxy_secret(request: Request) -> None:
    """Optional RapidAPI gateway check.

    When ``RAPIDAPI_PROXY_SECRET`` is set in the environment, business endpoints require the
    matching ``X-RapidAPI-Proxy-Secret`` header (RapidAPI sends it automatically).
    When the variable is unset the check is disabled. The header is read from the raw
    request so it does not appear as an input parameter in the public OpenAPI schema.
    """
    expected = os.environ.get("RAPIDAPI_PROXY_SECRET")
    if not expected:
        return
    supplied = request.headers.get("X-RapidAPI-Proxy-Secret")
    if not supplied or supplied != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-RapidAPI-Proxy-Secret header.")


def get_source_client() -> Iterator[SourceClient]:
    """FastAPI dependency: an httpx-backed client scoped to one request.

    Tests override this dependency with an ``httpx.MockTransport`` client.
    """
    timeout = httpx.Timeout(30.0, connect=10.0)
    with httpx.Client(
        timeout=timeout,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        follow_redirects=True,
    ) as http:
        yield SourceClient(http)


def _envelope(endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "api_version": __version__,
        "service": API_NAME,
        "endpoint": endpoint,
        "request_id": uuid.uuid4().hex[:12],
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        **payload,
    }


def _handle_errors(fn, *args, **kwargs) -> dict[str, Any]:
    try:
        return fn(*args, **kwargs)
    except InputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except NotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SourceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


def _split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.replace("\n", ",").split(",") if part.strip()]


@app.get(
    "/",
    tags=["health"],
    summary="Service index",
    operation_id="service_index",
    description="Service metadata, version, endpoint list, license taxonomy, scoring model and usage notes.",
)
def root() -> dict[str, Any]:
    return {
        "service": API_NAME,
        "name": "Open-Source License Compliance & Copyleft Risk Audit API",
        "version": __version__,
        "description": (
            "Open-source license compliance and copyleft risk audit across npm, PyPI, Go, Maven, Cargo and "
            "NuGet: per-package spdx_licenses, category (PERMISSIVE / WEAK_COPYLEFT / STRONG_COPYLEFT / "
            "NETWORK_COPYLEFT / PROPRIETARY_SOURCE_AVAILABLE / UNKNOWN), 0-100 license_risk_score, "
            "commercial_safe verdict per policy, obligations, batch dependency audit with a CI gate and a "
            "transitive dependency-tree license scan."
        ),
        "docs": "/docs",
        "openapi": "/openapi.json",
        "endpoints": [
            "GET /health",
            "GET /v1/license-check",
            "GET /v1/audit-dependencies",
            "GET /v1/transitive-scan",
        ],
        "sources": SOURCES,
        "ecosystems": list(ECOSYSTEMS),
        "policies": list(L.POLICIES),
        "policy_descriptions": dict(L.POLICY_DESCRIPTIONS),
        "categories": list(L.CATEGORIES),
        "category_descriptions": dict(L.CATEGORY_DESCRIPTIONS),
        "scoring": L.SCORING_MODEL,
        "limits": {
            "max_audit_dependencies": MAX_AUDIT_DEPS,
            "max_transitive_nodes": MAX_TRANSITIVE_NODES,
            "cache_ttl_seconds_default": 300,
        },
        "disclaimer": DISCLAIMER,
    }


@app.get(
    "/health",
    tags=["health"],
    summary="Health check",
    operation_id="health_check",
    description="Liveness probe. Returns status, service name, version and the live source list.",
)
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": API_NAME,
        "version": __version__,
        "sources": SOURCES,
    }


@app.get(
    "/v1/license-check",
    tags=["license-check"],
    summary="License category, copyleft risk score and obligations for one package version",
    operation_id="oss_license_check",
    description=(
        "Classify the license of one package version and score its copyleft risk under a policy. "
        "Pass `ecosystem` (npm, pypi, go, maven, cargo, nuget), `package` (e.g. `express`, `requests`, "
        "`github.com/gin-gonic/gin`, `org.apache.commons:commons-lang3`) and optionally `version` "
        "(exact version; omit to analyze the latest release — `version_resolution` says which was used). "
        "Returns `spdx_licenses[]`, `effective_license`, `category`, `license_risk_score` (0-100), "
        "`risk_band`, `commercial_safe` (bool), `obligations[]`, `reasons[]` and `risk_components`. "
        "`OR` dual licenses elect the least restrictive alternative (e.g. `GPL-3.0-or-later OR MIT` -> MIT); "
        "`AND` combines obligations; `WITH <exception>` relaxes the base license. Deprecated / unlisted / "
        "yanked versions add +15. With `include_transitive=true` a compact dependency-tree overview "
        "(copyleft findings, worst node, conflict flag) is attached as `transitive`."
    ),
    dependencies=[Depends(verify_proxy_secret)],
    response_description="Full license assessment for one package version.",
)
def license_check(
    ecosystem: str = Query(
        ...,
        min_length=1,
        max_length=20,
        description="Package ecosystem: npm, pypi, go, maven, cargo or nuget (lower-case).",
        examples=["npm"],
    ),
    package: str = Query(
        ...,
        min_length=1,
        max_length=214,
        description=(
            "Package name: `express`, `@scope/name`, `requests`, `github.com/gin-gonic/gin`, "
            "`org.apache.commons:commons-lang3` (maven: groupId:artifactId), `serde`, `Newtonsoft.Json`."
        ),
        examples=["express"],
    ),
    version: str | None = Query(
        None,
        max_length=64,
        description="Exact version to check (e.g. `4.19.2`, `v1.12.0`). Omit to analyze the latest release.",
        examples=["4.19.2"],
    ),
    policy: str = Query(
        "commercial_saas",
        max_length=30,
        description=(
            "Usage policy that drives `commercial_safe` and the policy modifier: "
            "`commercial_saas` (default), `permissive_only`, `internal_only`."
        ),
        examples=["commercial_saas"],
    ),
    include_transitive: bool = Query(
        False,
        description="When true, attach a compact dependency-tree overview (`transitive`) from the deps.dev dependency graph.",
    ),
    sc: SourceClient = Depends(get_source_client),
) -> dict[str, Any]:
    payload = _handle_errors(
        license_check_core,
        sc,
        ecosystem,
        package,
        version,
        policy,
        include_transitive,
    )
    payload["query"] = {
        "ecosystem": payload["ecosystem"],
        "package": payload["package"],
        "version": version,
        "policy": payload["policy"],
        "include_transitive": include_transitive,
    }
    payload["disclaimer"] = DISCLAIMER
    return _envelope("oss_license_check", payload)


@app.get(
    "/v1/audit-dependencies",
    tags=["audit-dependencies"],
    summary="Batch dependency license audit with a CI/CD gate",
    operation_id="oss_license_audit",
    description=(
        "Audit up to 40 dependencies in one call. Pass `dependencies` as a comma- or newline-separated "
        "list of `ecosystem:package[@version]` entries (e.g. `npm:express@4.19.2,pypi:requests,npm:lodash`). "
        "Every item gets the full `/v1/license-check` assessment, sorted by risk score (highest first). "
        "The response carries a CI gate: `ci_should_fail` is true when any item's `category` is in "
        "`fail_on_categories` (default: the categories that are not commercial-safe under the selected "
        "`policy`) or when a dependency could not be resolved and `fail_on_lookup_error=true`. "
        "`ci_exit_code` (0/1), `ci_reasons[]`, `policy_violations[]` and `summary` make branching trivial "
        "for pipelines and AI agents. A lookup failure is isolated per item (`status: \"error\"`)."
    ),
    dependencies=[Depends(verify_proxy_secret)],
    response_description="Risk-ranked dependency assessments, summary counts, policy violations and the CI gate decision.",
)
def audit_dependencies(
    dependencies: str = Query(
        ...,
        min_length=1,
        max_length=6000,
        description=(
            "Comma- or newline-separated `ecosystem:package[@version]` entries. Up to 40 unique entries; "
            "exact duplicates are removed and counted in `summary.duplicates_removed`."
        ),
        examples=["npm:express@4.19.2,pypi:requests,npm:lodash@4.17.21,pypi:mysqlclient@2.2.7"],
    ),
    policy: str = Query(
        "commercial_saas",
        max_length=30,
        description="Usage policy: `commercial_saas` (default), `permissive_only`, `internal_only`.",
        examples=["commercial_saas"],
    ),
    fail_on_categories: str | None = Query(
        None,
        max_length=200,
        description=(
            "Comma-separated categories that fail the gate: PERMISSIVE, WEAK_COPYLEFT, STRONG_COPYLEFT, "
            "NETWORK_COPYLEFT, PROPRIETARY_SOURCE_AVAILABLE, UNKNOWN. Omit to use the policy default "
            "(the categories that are not commercial-safe under the policy). An empty string disables the "
            "category gate."
        ),
        examples=["STRONG_COPYLEFT,NETWORK_COPYLEFT,PROPRIETARY_SOURCE_AVAILABLE,UNKNOWN"],
    ),
    fail_on_lookup_error: bool = Query(
        True,
        description="When true (default), a dependency that cannot be resolved upstream also fails the gate.",
    ),
    sc: SourceClient = Depends(get_source_client),
) -> dict[str, Any]:
    fail_cats = _split_csv(fail_on_categories) if fail_on_categories is not None else None
    payload = _handle_errors(
        audit_dependencies_core,
        sc,
        dependencies,
        policy,
        fail_cats,
        fail_on_lookup_error,
    )
    payload["query"] = {
        "dependencies": dependencies,
        "policy": payload["policy"],
        "fail_on_categories": payload["ci_gate"]["fail_on_categories"],
        "fail_on_lookup_error": fail_on_lookup_error,
    }
    payload["disclaimer"] = DISCLAIMER
    return _envelope("oss_license_audit", payload)


@app.get(
    "/v1/transitive-scan",
    tags=["transitive-scan"],
    summary="Scan a package's dependency tree for copyleft and unknown licenses",
    operation_id="oss_transitive_license_scan",
    description=(
        "Resolve the full dependency graph of one package version from deps.dev "
        "(`SELF` / `DIRECT` / `INDIRECT` nodes), look up the license of every node and report copyleft, "
        "source-available and unknown licenses plus license conflicts. Capped at `max_nodes` "
        "(default and maximum 150; SELF -> DIRECT -> INDIRECT order; `truncated` and `total_nodes_in_graph` "
        "say whether the tree was cut). Returns `nodes[]` (sorted by risk), `tree_risk_score`, "
        "`tree_risk_band`, `worst_category`, `commercial_safe`, `findings[]` and "
        "`transitive_license_conflict`. Findings: NETWORK_COPYLEFT_IN_TREE, STRONG_COPYLEFT_IN_TREE "
        "(copyleft dependency under a permissive root), SOURCE_AVAILABLE_IN_TREE, WEAK_COPYLEFT_IN_TREE, "
        "UNKNOWN_LICENSE_IN_TREE, COPYLEFT_LICENSE_MIX (GPL-2.0-only with GPL-3.0-only), "
        "DEPRECATED_DEPENDENCY, LOOKUP_ERROR. Also returns the CI gate (`ci_should_fail`, `ci_exit_code`, "
        "`ci_reasons`, `violations[]`) using the same `fail_on_categories` / `fail_on_lookup_error` rules "
        "as `/v1/audit-dependencies`. deps.dev publishes dependency graphs for npm and PyPI; for other "
        "ecosystems the response is HTTP 200 with `graph_available: false` and the root only."
    ),
    dependencies=[Depends(verify_proxy_secret)],
    response_description="Per-node license assessment, tree-level risk, findings/conflicts and the CI gate decision.",
)
def transitive_scan(
    ecosystem: str = Query(
        ...,
        min_length=1,
        max_length=20,
        description="Package ecosystem: npm, pypi, go, maven, cargo or nuget (lower-case).",
        examples=["npm"],
    ),
    package: str = Query(
        ...,
        min_length=1,
        max_length=214,
        description="Root package name (e.g. `express`, `requests`, `@scope/name`).",
        examples=["express"],
    ),
    version: str | None = Query(
        None,
        max_length=64,
        description="Exact root version. Omit to scan the latest release.",
        examples=["4.19.2"],
    ),
    policy: str = Query(
        "commercial_saas",
        max_length=30,
        description="Usage policy: `commercial_saas` (default), `permissive_only`, `internal_only`.",
        examples=["commercial_saas"],
    ),
    max_nodes: int = Query(
        MAX_TRANSITIVE_NODES,
        ge=1,
        le=MAX_TRANSITIVE_NODES,
        description=f"Maximum nodes to scan, 1-{MAX_TRANSITIVE_NODES} (default {MAX_TRANSITIVE_NODES}; SELF, then DIRECT, then INDIRECT).",
    ),
    fail_on_categories: str | None = Query(
        None,
        max_length=200,
        description="Comma-separated categories that fail the gate. Omit for the policy default; empty string disables.",
        examples=["STRONG_COPYLEFT,NETWORK_COPYLEFT,PROPRIETARY_SOURCE_AVAILABLE,UNKNOWN"],
    ),
    fail_on_lookup_error: bool = Query(
        True,
        description="When true (default), a dependency node whose license could not be fetched fails the gate.",
    ),
    sc: SourceClient = Depends(get_source_client),
) -> dict[str, Any]:
    fail_cats = _split_csv(fail_on_categories) if fail_on_categories is not None else None
    payload = _handle_errors(
        transitive_scan_core,
        sc,
        ecosystem,
        package,
        version,
        policy,
        max_nodes,
        fail_cats,
        fail_on_lookup_error,
    )
    payload["query"] = {
        "ecosystem": payload["ecosystem"],
        "package": payload["package"],
        "version": version,
        "policy": payload["policy"],
        "max_nodes": max_nodes,
        "fail_on_categories": payload["ci_gate"]["fail_on_categories"],
        "fail_on_lookup_error": fail_on_lookup_error,
    }
    payload["disclaimer"] = DISCLAIMER
    return _envelope("oss_transitive_license_scan", payload)
