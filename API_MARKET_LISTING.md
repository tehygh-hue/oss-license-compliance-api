# API.market Listing — Open-Source License Compliance & Copyleft Risk Audit API

> Status (2026-12-25): submitted to API.market — **In Review** (re-submitted 2026-12-24). Active plans: **Free trial** $0 · 50 calls / 7 days (HARD) · **Pro** $19/mo · 1,000 · **Ultra** $49/mo · 5,000. Live health: https://oss-license-compliance-api.onrender.com/health · Catalog: https://tehygh-hue.github.io/b2b-api-mcp-hub/#oss-license-compliance

English listing copy for API.market (20% fee, same-day payout, auto-generated MCP endpoint from OpenAPI).

## Listing fields

| Field | Value |
| --- | --- |
| **Name** | Open-Source License Compliance & Copyleft Risk Audit API |
| **Tagline** | Audit any open-source package for license risk — category, 0–100 score, commercial-safe verdict, obligations, CI gate, transitive scan |
| **Category** | Developer Tools / Security & Compliance (secondary: Legal & Compliance, DevOps) |
| **Tags** | license compliance, open source license, copyleft, gpl, agpl, lgpl, spdx, license audit, sbom, commercial safe, dependency scan, transitive dependencies, npm, pypi, maven, cargo, nuget, golang, ci/cd, devops, mcp, ai-agent |
| **OpenAPI spec** | `docs/openapi.json` (OpenAPI 3.1, stable operationIds) |
| **Base URL for listing** | `https://oss-license-compliance-api.onrender.com` |
| **Health check** | `GET /health` |
| **Auth** | API.market managed key (the header API.market shows in your dashboard, e.g. `Authorization: Bearer $API_MARKET_KEY`) |

## Short description (≤ 160 chars)

Audit open-source licenses: 0–100 copyleft risk score, category, commercial-safe verdict, obligations, CI gate, transitive scan.

## Long description

**Know in one call whether an open-source package is safe to ship in your commercial product — and exactly what obligations it brings.**

Open-Source License Compliance & Copyleft Risk Audit API sits on top of the **official, keyless deps.dev API**
(`api.deps.dev`, Google Open Source Insights) with registry metadata from **registry.npmjs.org** and **pypi.org**.
You pass an `ecosystem`, a `package` and optionally a `version`; the API resolves the license expression,
classifies it and returns a **decision**:

What you get back:

- **`category`** — `PERMISSIVE` · `WEAK_COPYLEFT` (LGPL, MPL, EPL, CDDL) · `STRONG_COPYLEFT` (GPL, EUPL, OSL) ·
  `NETWORK_COPYLEFT` (AGPL, SSPL, RPL) · `PROPRIETARY_SOURCE_AVAILABLE` (BUSL, Elastic, Commons Clause, PolyForm,
  CC-BY-NC, UNLICENSED) · `UNKNOWN` (missing / non-standard).
- **`spdx_licenses[]`** — every canonical SPDX identifier declared, plus **`effective_license`** — the license that
  actually applies after electing the least restrictive branch of an `OR` dual license and applying `WITH <exception>`
  clauses (e.g. `GPL-3.0-or-later OR MIT` → `MIT` → PERMISSIVE).
- **`license_risk_score` (0–100)** + **`risk_band`** (`critical` 80–100 · `high` 60–79 · `medium` 40–59 · `low` 20–39 ·
  `minimal` 0–19) with an auditable `risk_components` breakdown:
  `score = clamp(0, 100, base_category_risk + policy_modifier + deprecated_penalty + multi_license_penalty)`
  - `base_category_risk`: PERMISSIVE 0 · WEAK_COPYLEFT 30 · STRONG_COPYLEFT 55 · UNKNOWN 50 ·
    PROPRIETARY_SOURCE_AVAILABLE 70 · NETWORK_COPYLEFT 85
  - `policy_modifier` (−20 … +35): how the category is treated under the selected `policy`
  - `deprecated_penalty` 15: version marked deprecated / unlisted / yanked
  - `multi_license_penalty` 5: several license terms apply together (AND)
- **`commercial_safe`** (bool) — whether the category is acceptable under the chosen `policy`:
  - `commercial_saas` (default): PERMISSIVE + WEAK_COPYLEFT allowed; GPL / AGPL / SSPL / source-available / unknown
    are not commercial-safe
  - `permissive_only`: only PERMISSIVE is allowed
  - `internal_only`: PERMISSIVE + WEAK + STRONG allowed (no distribution); network copyleft, source-available and
    unknown stay flagged
- **`obligations[]`** — concrete duties for the elected license(s): retain notices, share LGPL/MPL file modifications,
  GPL source disclosure, AGPL network source offer, buy a commercial license, legal review for unknown.
- **`reasons[]`** — why the score is what it is (category, policy modifier, dual-license election, deprecation,
  supplemental license resolution).
- **`deprecated` / `deprecated_reason`** — version deprecation from deps.dev, the npm registry and PyPI yanks.

### Endpoints

| Method | Path | operationId (MCP tool name) | What it does |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | Liveness probe |
| GET | `/` | `service_index` | Service metadata, scoring model, taxonomy, endpoint list |
| GET | `/v1/license-check` | `oss_license_check` | License verdict for one package version (+ optional transitive overview) |
| GET | `/v1/audit-dependencies` | `oss_license_audit` | Batch-audit up to 40 dependencies + CI/CD gate (`ci_should_fail`) |
| GET | `/v1/transitive-scan` | `oss_transitive_license_scan` | Scan a dependency tree (max 150 nodes) for copyleft / unknown licenses and conflicts |

**Ecosystems:** npm · pypi · go · maven · cargo · nuget. Versions must be exact (`4.19.2`, `v1.12.0`); omit
`version` to analyze the latest release.

### MCP-ready (AI agents can call and pay per call)

The OpenAPI spec uses stable `operationId`s, complete parameter schemas and rich descriptions, so API.market can
auto-generate an MCP endpoint (Streamable HTTP). The operations become these MCP tools:

| MCP tool | Input (query parameters) |
| --- | --- |
| `oss_license_check` | `{ecosystem (required), package (required), version?, policy?, include_transitive?}` |
| `oss_license_audit` | `{dependencies (required), policy?, fail_on_categories?, fail_on_lookup_error?}` |
| `oss_transitive_license_scan` | `{ecosystem (required), package (required), version?, policy?, max_nodes?, fail_on_categories?, fail_on_lookup_error?}` |
| `health_check` | none |

Suggested MCP tool description overrides (if API.market lets you edit them):

> **oss_license_check** — Classify the license of one open-source package version and score copyleft risk under a
> policy (commercial_saas / permissive_only / internal_only). Returns category, spdx_licenses, effective_license,
> license_risk_score 0–100, commercial_safe, obligations and reasons.
>
> **oss_license_audit** — Batch-audit up to 40 `ecosystem:package[@version]` entries and return a CI gate decision
> (`ci_should_fail`, `ci_exit_code`, `ci_reasons`) plus policy violations.
>
> **oss_transitive_license_scan** — Scan a package's dependency graph (max 150 nodes) for copyleft, source-available
> and unknown licenses, license conflicts (`transitive_license_conflict`) and a CI gate.

## Pricing plans (API.market)

| Plan | Price | Quota | Notes |
| --- | --- | --- | --- |
| **Free trial** | $0 | 50 calls / 7 days (HARD) | Evaluation, single package lookups |
| **Pro** | $19 / mo | 1,000 requests / month | Weekly dependency audits, CI jobs, Slack bots |
| **Ultra** | $49 / mo | 5,000 requests / month | Daily agent polling, full transitive scans, multi-repo audits |

Suggested rate limit: Free 1 req/s, Pro/Ultra 5 req/s. Responses are cached in-process for 5 minutes
(`CACHE_TTL_SECONDS`) so repeated lookups and batch audits over the same packages are cheap.

## Example requests

### License check — one package version

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=express&version=4.19.2"
```

### Policy matters — the same GPL package under three policies

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7"
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7&policy=permissive_only"
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7&policy=internal_only"
```

### Latest version + transitive overview

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=pymupdf"
curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=express&version=4.19.2&include_transitive=true"
```

### Batch dependency audit with CI gate

```bash
curl -s "$BASE_URL/v1/audit-dependencies?dependencies=npm:express@4.19.2,pypi:requests@2.31.0,npm:lodash@4.17.21,pypi:mysqlclient@2.2.7"
```

### Custom gate (only network copyleft fails) and internal-only policy

```bash
curl -s "$BASE_URL/v1/audit-dependencies?dependencies=pypi:mysqlclient@2.2.7&fail_on_categories=NETWORK_COPYLEFT"
curl -s "$BASE_URL/v1/audit-dependencies?dependencies=pypi:mysqlclient@2.2.7,npm:express@4.19.2&policy=internal_only"
```

### Transitive dependency-tree scan (max 150 nodes)

```bash
curl -s "$BASE_URL/v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2"
curl -s "$BASE_URL/v1/transitive-scan?ecosystem=pypi&package=requests&version=2.31.0"
curl -s "$BASE_URL/v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2&max_nodes=5"
```

## Sample response excerpt (`GET /v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7`, live capture 2026-12-23)

```json
{
  "api_version": "1.0.0",
  "service": "oss-license-compliance",
  "endpoint": "oss_license_check",
  "request_id": "6a4a1f6f2c1d",
  "generated_at": "2026-12-23T00:25:22Z",
  "ecosystem": "pypi",
  "package": "mysqlclient",
  "version": "2.2.7",
  "requested_version": "2.2.7",
  "version_resolution": "explicit",
  "is_latest": false,
  "published_at": "2025-01-27T13:08:35Z",
  "deprecated": false,
  "deprecated_reason": null,
  "project_status": "active",
  "links": {
    "source_repo": "https://github.com/PyMySQL/mysqlclient"
  },
  "policy": "commercial_saas",
  "policy_description": "The package is used inside a commercial product or a SaaS offering. Permissive and weak-copyleft licenses (with obligations) are allowed; strong copyleft (GPL), network copyleft (AGPL/SSPL), source-available (BUSL/Elastic) and unknown licenses are flagged as not commercial-safe.",
  "spdx_licenses": ["GPL-2.0-or-later"],
  "selected_spdx_licenses": ["GPL-2.0-or-later"],
  "effective_license": "GPL-2.0-or-later",
  "license_expression": "GPL-2.0-or-later",
  "licenses_raw": ["GPL-2.0-or-later"],
  "licenses_declared_by_deps_dev": ["GPL-2.0-or-later"],
  "license_source": "api.deps.dev",
  "unknown_licenses": [],
  "category": "STRONG_COPYLEFT",
  "category_description": "Strong copyleft (GPL, EUPL, OSL): distributing a derivative work requires licensing it under the same license and providing the complete corresponding source.",
  "commercial_safe": false,
  "license_risk_score": 65,
  "risk_band": "high",
  "obligations": [
    "STRONG_COPYLEFT (GPL-2.0-or-later): if you distribute a derivative work, license the whole work under GPL-2.0-or-later and provide the complete corresponding source code."
  ],
  "reasons": [
    "GPL-2.0-or-later is STRONG_COPYLEFT — distributing a derivative work requires releasing it under the same license with complete corresponding source.",
    "Policy commercial_saas: STRONG_COPYLEFT is NOT commercially safe (policy modifier +10) — remediation or a commercial license is required."
  ],
  "risk_components": {
    "base_category_risk": 55,
    "policy_modifier": 10,
    "deprecated_penalty": 0,
    "multi_license_penalty": 0,
    "raw_total": 65,
    "capped": false
  },
  "dual_license_elected": false,
  "supplemental": {
    "sources_fetched": ["pypi.org"],
    "metadata": {
      "pypi_license_expression": "GPL-2.0-or-later",
      "pypi_license_text": "GNU General Public License v2 or later (GPLv2+)",
      "pypi_license_classifiers": ["License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)"],
      "pypi_yanked": false,
      "pypi_yanked_reason": null,
      "pypi_requires_python": ">=3.8"
    },
    "errors": []
  },
  "evidence": {
    "source_urls": [
      "https://api.deps.dev/v3/systems/pypi/packages/mysqlclient/versions/2.2.7",
      "https://api.deps.dev/v3/systems/pypi/packages/mysqlclient",
      "https://pypi.org/pypi/mysqlclient/2.2.7/json"
    ]
  },
  "query": {"ecosystem": "pypi", "package": "mysqlclient", "version": "2.2.7", "policy": "commercial_saas", "include_transitive": false},
  "disclaimer": "Informational only — this is not legal advice and not a legal opinion. ..."
}
```

### Dual license — `npm:jszip@3.10.1` (`GPL-3.0-or-later OR MIT`) → elects MIT

```json
{
  "spdx_licenses": ["GPL-3.0-or-later", "MIT"],
  "selected_spdx_licenses": ["MIT"],
  "effective_license": "MIT",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 0,
  "risk_band": "minimal",
  "dual_license_elected": true,
  "reasons": [
    "MIT is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0).",
    "Dual/alternative license expression offers a lower-risk option — elected 'MIT' (PERMISSIVE); all alternatives: STRONG_COPYLEFT, PERMISSIVE."
  ]
}
```

### AGPL — `go:github.com/minio/minio` (AGPL-3.0 + CC-BY-4.0 + MIT) → NETWORK_COPYLEFT

```json
{
  "spdx_licenses": ["AGPL-3.0", "CC-BY-4.0", "MIT"],
  "effective_license": "AGPL-3.0 AND CC-BY-4.0 AND MIT",
  "category": "NETWORK_COPYLEFT",
  "commercial_safe": false,
  "license_risk_score": 100,
  "risk_band": "critical",
  "risk_components": {"base_category_risk": 85, "policy_modifier": 10, "deprecated_penalty": 0, "multi_license_penalty": 5, "raw_total": 100, "capped": false}
}
```

### Batch audit — CI gate decision (`GET /v1/audit-dependencies`)

```json
{
  "policy": "commercial_saas",
  "ci_should_fail": true,
  "ci_exit_code": 1,
  "ci_reasons": [
    "2 of 6 dependencies violate policy 'commercial_saas' (fail_on_categories=STRONG_COPYLEFT,NETWORK_COPYLEFT,PROPRIETARY_SOURCE_AVAILABLE,UNKNOWN): go:github.com/minio/minio [NETWORK_COPYLEFT: AGPL-3.0 AND CC-BY-4.0 AND MIT]; pypi:mysqlclient@2.2.7 [STRONG_COPYLEFT: GPL-2.0-or-later]",
    "1 dependencies could not be resolved: npm:this-pkg-does-not-exist-xyz"
  ],
  "ci_gate": {
    "policy": "commercial_saas",
    "fail_on_categories": ["STRONG_COPYLEFT", "NETWORK_COPYLEFT", "PROPRIETARY_SOURCE_AVAILABLE", "UNKNOWN"],
    "fail_on_lookup_error": true
  },
  "summary": {
    "total": 7, "ok": 6, "errors": 1, "duplicates_removed": 0,
    "by_category": {"PERMISSIVE": 4, "WEAK_COPYLEFT": 0, "STRONG_COPYLEFT": 1, "NETWORK_COPYLEFT": 1, "PROPRIETARY_SOURCE_AVAILABLE": 0, "UNKNOWN": 0},
    "by_risk_band": {"critical": 1, "high": 1, "medium": 0, "low": 0, "minimal": 4},
    "commercial_safe_count": 4, "not_commercial_safe_count": 2, "deprecated_count": 0,
    "max_risk_score": 100, "mean_risk_score": 27.5,
    "worst_item": {"input": "go:github.com/minio/minio", "category": "NETWORK_COPYLEFT", "license_risk_score": 100}
  }
}
```

### Transitive scan — weak copyleft found (`GET /v1/transitive-scan?ecosystem=pypi&package=requests&version=2.31.0`)

```json
{
  "graph_available": true,
  "total_nodes_in_graph": 5,
  "nodes_scanned": 5,
  "truncated": false,
  "tree_risk_score": 40,
  "tree_risk_band": "medium",
  "worst_category": "WEAK_COPYLEFT",
  "commercial_safe": true,
  "transitive_license_conflict": false,
  "findings": [
    {
      "type": "WEAK_COPYLEFT_IN_TREE",
      "severity": "low",
      "category": "WEAK_COPYLEFT",
      "count": 1,
      "message": "Weak copyleft (LGPL/MPL/EPL) dependency in the tree — share modifications to the licensed files and keep the license notice.",
      "nodes": [{"name": "certifi", "version": "2026.11.20", "relation": "DIRECT", "category": "WEAK_COPYLEFT", "effective_license": "MPL-2.0"}]
    }
  ],
  "summary": {
    "by_category": {"PERMISSIVE": 4, "WEAK_COPYLEFT": 1, "STRONG_COPYLEFT": 0, "NETWORK_COPYLEFT": 0, "PROPRIETARY_SOURCE_AVAILABLE": 0, "UNKNOWN": 0},
    "by_relation": {"SELF": 1, "DIRECT": 4},
    "copyleft_nodes": 0, "weak_copyleft_nodes": 1, "unknown_license_nodes": 0, "lookup_errors": 0,
    "commercial_safe_nodes": 5, "max_node_risk_score": 40
  },
  "ci_should_fail": false,
  "ci_exit_code": 0
}
```

Full live captures for every endpoint (22 sections) are in `docs/SAMPLE_OUTPUT.md`.

## Scoring model (v1.0, auditable)

```
license_risk_score = clamp(0, 100, base_category_risk + policy_modifier + deprecated_penalty + multi_license_penalty)
```

| Category | Base risk | commercial_saas | permissive_only | internal_only | commercial_safe (saas / permissive_only / internal_only) |
| --- | --- | --- | --- | --- | --- |
| PERMISSIVE | 0 | 0 | 0 | 0 | yes / yes / yes |
| WEAK_COPYLEFT | 30 | +10 (40) | +30 (60) | −15 (15) | yes / no / yes |
| STRONG_COPYLEFT | 55 | +10 (65) | +35 (90) | −20 (35) | no / no / yes |
| NETWORK_COPYLEFT | 85 | +10 (95) | +15 (100) | +10 (95) | no / no / no |
| PROPRIETARY_SOURCE_AVAILABLE | 70 | +10 (80) | +30 (100) | +15 (85) | no / no / no |
| UNKNOWN | 50 | +15 (65) | +35 (85) | +20 (70) | no / no / no |

- `deprecated_penalty` +15 (deprecated / unlisted / yanked), `multi_license_penalty` +5 (AND-combined terms).
- `risk_band`: critical 80–100 · high 60–79 · medium 40–59 · low 20–39 · minimal 0–19.
- Default CI gate (`fail_on_categories` omitted) = the categories that are not commercial-safe under the policy:
  `commercial_saas` → STRONG_COPYLEFT, NETWORK_COPYLEFT, PROPRIETARY_SOURCE_AVAILABLE, UNKNOWN;
  `permissive_only` → all except PERMISSIVE; `internal_only` → NETWORK_COPYLEFT, PROPRIETARY_SOURCE_AVAILABLE, UNKNOWN.
- `OR` → elects the least restrictive alternative; `AND` → most restrictive wins, obligations combine;
  `WITH <exception>` → recognised linking exceptions relax the base license (Classpath/GCC/Font → weak; LLVM → permissive).

### What it can and cannot do (be honest with buyers)

- **Not legal advice.** Deterministic heuristics over public registry metadata; dual licenses, custom exceptions,
  per-version license changes and bundled third-party code can make the metadata incomplete. Verify with counsel
  before shipping, for procurement or for M&A.
- License data comes from tiered sources in this order: deps.dev licenses → (if empty/`non-standard`) npm `license`
  field, PyPI `license_expression` → PyPI license classifier → short PyPI license text inference. The chosen source is
  reported in `license_source`; what deps.dev declared is kept in `licenses_declared_by_deps_dev`.
- deps.dev dependency graphs exist for **npm and PyPI** packages; for other ecosystems `/v1/transitive-scan` returns
  HTTP 200 with `graph_available: false` and the root assessment only.
- Transitive nodes are classified from deps.dev license lists only (no per-node npm/PyPI supplemental call).
- Unknown packages/versions → HTTP 404; batch items isolate lookup failures as `status: "error"` with
  `error_type: "not_found" | "upstream_error"`.
- Independent service, not affiliated with Google (deps.dev), npm or the Python Packaging Authority.

## Error codes

| HTTP | When | Body |
| --- | --- | --- |
| 200 | Success (unknown license → `category: UNKNOWN`; no dependency graph → `graph_available: false`) | JSON |
| 401 | `RAPIDAPI_PROXY_SECRET` set and `X-RapidAPI-Proxy-Secret` missing/wrong | `{"detail": "Invalid or missing X-RapidAPI-Proxy-Secret header."}` |
| 404 | Package or exact version not found in the deps.dev catalog | `{"detail": "..."}` |
| 422 | Bad input: unsupported ecosystem/policy, malformed package name, non-exact version, malformed dependency entry, > 40 batch items, unknown category in `fail_on_categories`, `max_nodes` out of 1–150 | `{"detail": "..."}` |
| 503 | api.deps.dev unavailable after retries (batch: isolated per item instead) | `{"detail": "..."}` |

## API.market publish checklist

1. Create the API → paste **Name**, **Tagline**, **Short description**, **Long description**, tags.
2. Upload `docs/openapi.json` (spec auto-generates endpoints + MCP tools from `operationId`s).
3. Set base URL to your Render service (`https://oss-license-compliance-api.onrender.com`) and health check `/health`.
4. Create plans **Free trial $0 50 calls / 7 days HARD · Pro $19 1,000/mo · Ultra $49 5,000/mo**.
5. (Optional) set `RAPIDAPI_PROXY_SECRET` on Render and require the matching header in the gateway.
6. Run the example requests above against the gateway and confirm 200s.

## Notes

- All endpoints are plain `GET` + query parameters → trivial for MCP agents, n8n, Zapier, Make, GitHub Actions, Dependabot-style bots.
- `docs/SAMPLE_OUTPUT.md` contains real 2026-12-23 captures of every endpoint plus error responses.
- Caching (5 min TTL) is in-process per instance; horizontal scaling only increases upstream calls on cache misses.
