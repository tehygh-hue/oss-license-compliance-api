# RapidAPI Listing — Open-Source License Compliance & Copyleft Risk Audit API

Copy-paste copy for the RapidAPI Hub listing form. Everything below is English (buyer-facing).

## Listing fields

| Field | Value |
| --- | --- |
| **API Name** | Open-Source License Compliance & Copyleft Risk Audit API |
| **Title (≤ 50 chars)** | Open-Source License Compliance & Copyleft Risk API |
| **One-line summary** | Audit open-source licenses — category, 0–100 copyleft risk score, commercial-safe verdict, obligations, CI gate, transitive scan |
| **Category** | Developer Tools → Security & Compliance (secondary: DevOps, Legal) |
| **Tags / keywords** | license compliance, open source license, copyleft, gpl, agpl, lgpl, spdx, license audit, sbom, commercial safe, dependency scan, transitive dependencies, npm, pypi, maven, cargo, nuget, golang, ci/cd, devops, mcp |
| **Base URL** | `https://oss-license-compliance-api.onrender.com` |
| **OpenAPI import** | Upload `docs/openapi.json` (RapidAPI → Add API → Import OpenAPI) |
| **Auth** | API Key (RapidAPI managed: `X-RapidAPI-Key` + `X-RapidAPI-Host`) |
| **Proxy secret** | Optional `X-RapidAPI-Proxy-Secret` (set `RAPIDAPI_PROXY_SECRET` on the server and the same value in RapidAPI's Secret Headers) |
| **Health check** | `GET /health` → `{"status":"ok"}` |

## Short description (≤ 160 chars)

Audit open-source licenses: 0–100 copyleft risk score, category, commercial-safe verdict, obligations, CI gate, transitive scan.

## Long description (Markdown for the listing page)

**Know whether an open-source package is safe to ship in your commercial product — and exactly what obligations it brings — in one API call.**

Open-Source License Compliance & Copyleft Risk Audit API uses the **official, keyless deps.dev API**
(`api.deps.dev`, Google Open Source Insights) plus registry metadata from **registry.npmjs.org** and **pypi.org**,
and turns it into a **decision layer** for engineering, DevSecOps, legal-ops and compliance teams — and for AI agents
(MCP-ready). Pass an ecosystem, a package and optionally a version, or a list of dependencies, and get back a
deterministic **`license_risk_score` (0–100)**, a typed **`category`**, a **`commercial_safe`** verdict and a
**CI gate boolean**.

What you get back:

- **`category`** — `PERMISSIVE` · `WEAK_COPYLEFT` (LGPL, MPL, EPL, CDDL) · `STRONG_COPYLEFT` (GPL, EUPL, OSL) ·
  `NETWORK_COPYLEFT` (AGPL, SSPL, RPL) · `PROPRIETARY_SOURCE_AVAILABLE` (BUSL, Elastic, Commons Clause, PolyForm,
  CC-BY-NC, UNLICENSED) · `UNKNOWN` (missing / non-standard).
- **`spdx_licenses[]`** — every canonical SPDX identifier declared, plus **`effective_license`** — the elected license
  after resolving `OR` dual licenses (least restrictive alternative wins: `GPL-3.0-or-later OR MIT` → `MIT`) and
  `WITH <exception>` clauses (Classpath/GCC/Font exceptions relax GPL to weak; LLVM exception keeps Apache permissive).
- **`license_risk_score` (0–100)** + **`risk_band`** (`critical` 80–100 · `high` 60–79 · `medium` 40–59 · `low` 20–39 ·
  `minimal` 0–19) with an auditable `risk_components` breakdown:
  `score = clamp(0, 100, base_category_risk + policy_modifier + deprecated_penalty + multi_license_penalty)`
  - `base_category_risk` (0–85): PERMISSIVE 0 · WEAK_COPYLEFT 30 · STRONG_COPYLEFT 55 · UNKNOWN 50 ·
    PROPRIETARY_SOURCE_AVAILABLE 70 · NETWORK_COPYLEFT 85
  - `policy_modifier` (−20 … +35): how the category is treated under the selected `policy`
  - `deprecated_penalty` 15: version marked deprecated / unlisted / yanked
  - `multi_license_penalty` 5: several license terms apply together (AND)
- **`commercial_safe`** (bool) — policy-driven verdict: `commercial_saas` (default) allows PERMISSIVE + WEAK_COPYLEFT;
  `permissive_only` allows only PERMISSIVE; `internal_only` allows PERMISSIVE + WEAK + STRONG (no distribution) while
  network copyleft, source-available and unknown stay flagged.
- **`obligations[]`** — concrete duties for the elected license(s): notice retention, LGPL/MPL file-modification
  disclosure, GPL source release, AGPL network source offer, buy a commercial license, legal review for unknown.
- **`reasons[]`** — why the score is what it is.
- **`deprecated` / `deprecated_reason`** — version deprecation from deps.dev, the npm registry and PyPI yanks.

### Requests

All endpoints are plain `GET` with query parameters, returning JSON. Every response is wrapped in a common envelope:
`api_version`, `service`, `endpoint`, `request_id`, `generated_at`, `query`, result payload, `disclaimer`.

**Ecosystems:** `npm` · `pypi` · `go` · `maven` · `cargo` · `nuget`. Versions must be exact (`4.19.2`, `v1.12.0`);
omit `version` to analyze the latest release (`version_resolution: "latest"`).

### Scoring model (v1.0, auditable)

```
license_risk_score = clamp(0, 100, base_category_risk + policy_modifier + deprecated_penalty + multi_license_penalty)
```

| Category | Base | commercial_saas | permissive_only | internal_only | commercial_safe (saas / permissive_only / internal_only) |
| --- | --- | --- | --- | --- | --- |
| PERMISSIVE | 0 | 0 | 0 | 0 | yes / yes / yes |
| WEAK_COPYLEFT | 30 | +10 (40) | +30 (60) | −15 (15) | yes / no / yes |
| STRONG_COPYLEFT | 55 | +10 (65) | +35 (90) | −20 (35) | no / no / yes |
| NETWORK_COPYLEFT | 85 | +10 (95) | +15 (100) | +10 (95) | no / no / no |
| PROPRIETARY_SOURCE_AVAILABLE | 70 | +10 (80) | +30 (100) | +15 (85) | no / no / no |
| UNKNOWN | 50 | +15 (65) | +35 (85) | +20 (70) | no / no / no |

`deprecated_penalty` +15, `multi_license_penalty` +5. `risk_band`: critical 80–100 · high 60–79 · medium 40–59 ·
low 20–39 · minimal 0–19. `AND` combinations take the most restrictive category and combine obligations; multiple
registry license entries are combined as AND (conservative).

### What it can and cannot do (be honest with buyers)

- **Informational only — not legal advice.** Classifications are deterministic heuristics over public registry
  metadata; dual licenses, custom exceptions, per-version license changes and bundled third-party code can make the
  metadata incomplete. Verify with counsel before shipping.
- License source is tiered: deps.dev → (if empty/`non-standard`) npm `license` / PyPI `license_expression` → PyPI
  classifier → short PyPI license text inference. `license_source` says which one answered;
  `licenses_declared_by_deps_dev` keeps the raw deps.dev value.
- deps.dev dependency graphs exist for **npm and PyPI**; for other ecosystems `/v1/transitive-scan` returns HTTP 200
  with `graph_available: false` and the root assessment only.
- Independent service, not affiliated with Google (deps.dev), npm or the Python Packaging Authority.

## Endpoints

| Method | Path | operationId (MCP tool name) | What it does |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | Liveness probe |
| GET | `/` | `service_index` | Service metadata, taxonomy, scoring model |
| GET | `/v1/license-check` | `oss_license_check` | License verdict for one package version (+ optional `include_transitive`) |
| GET | `/v1/audit-dependencies` | `oss_license_audit` | Batch-audit up to 40 dependencies + CI/CD gate |
| GET | `/v1/transitive-scan` | `oss_transitive_license_scan` | Scan a dependency tree (max 150 nodes) for copyleft / unknown licenses and conflicts |

### Parameters

| Endpoint | Parameters |
| --- | --- |
| `/v1/license-check` | `ecosystem` (required) · `package` (required) · `version`? · `policy`? (`commercial_saas`) · `include_transitive`? (false) |
| `/v1/audit-dependencies` | `dependencies` (required, `ecosystem:package[@version]` CSV/newline, max 40) · `policy`? · `fail_on_categories`? (policy default) · `fail_on_lookup_error`? (true) |
| `/v1/transitive-scan` | `ecosystem` (required) · `package` (required) · `version`? · `policy`? · `max_nodes`? (150, 1–150) · `fail_on_categories`? · `fail_on_lookup_error`? (true) |

## Pricing plans (RapidAPI)

| Plan | Price | Quota | Notes |
| --- | --- | --- | --- |
| **Free** | $0 / mo | 20 requests / month | Evaluation, single package lookups |
| **Pro** | $19 / mo | 1,000 requests / month | Weekly dependency audits, CI jobs, Slack bots |
| **Ultra** | $49 / mo | 5,000 requests / month | Daily agent polling, full transitive scans, multi-repo audits |

Suggested rate limit: Free 1 req/s, Pro/Ultra 5 req/s. Responses are cached in-process for 5 minutes
(`CACHE_TTL_SECONDS`), so repeated lookups and batch audits over the same packages are cheap.

## Example requests

### 1) License check — npm express 4.19.2 (PERMISSIVE, MIT)

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=express&version=4.19.2"
```

### 2) GPL package under the default commercial SaaS policy

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7"
```

### 3) Same GPL package under `internal_only` (allowed) and `permissive_only` (critical)

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7&policy=internal_only"
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7&policy=permissive_only"
```

### 4) Dual license — jszip elects MIT

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=jszip&version=3.10.1"
```

### 5) Latest version — PyMuPDF `non-standard` resolved to AGPL from the PyPI license text

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=pymupdf"
```

### 6) Other ecosystems — maven, nuget, cargo, go

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=maven&package=org.apache.commons:commons-lang3&version=3.22.0"
curl -s "$BASE_URL/v1/license-check?ecosystem=nuget&package=Newtonsoft.Json&version=13.0.4"
curl -s "$BASE_URL/v1/license-check?ecosystem=cargo&package=serde&version=1.0.230"
curl -s "$BASE_URL/v1/license-check?ecosystem=go&package=github.com/minio/minio"
```

### 7) Batch dependency audit with CI gate

```bash
curl -s "$BASE_URL/v1/audit-dependencies?dependencies=npm:express@4.19.2,pypi:requests@2.31.0,npm:lodash@4.17.21,pypi:mysqlclient@2.2.7,npm:jszip@3.10.1,go:github.com/minio/minio,npm:this-pkg-does-not-exist-xyz"
```

### 8) Transitive dependency-tree scan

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
  "links": {"source_repo": "https://github.com/PyMySQL/mysqlclient"},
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
  "query": {"ecosystem": "pypi", "package": "mysqlclient", "version": "2.2.7", "policy": "commercial_saas", "include_transitive": false},
  "disclaimer": "Informational only — this is not legal advice and not a legal opinion. ..."
}
```

### Transitive scan excerpt (`GET /v1/transitive-scan?ecosystem=pypi&package=requests&version=2.31.0`)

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
  "ci_should_fail": false,
  "ci_exit_code": 0
}
```

### CI gate excerpt (`GET /v1/audit-dependencies` with a GPL and an AGPL dependency)

```json
{
  "policy": "commercial_saas",
  "ci_should_fail": true,
  "ci_exit_code": 1,
  "ci_reasons": [
    "2 of 6 dependencies violate policy 'commercial_saas' (fail_on_categories=STRONG_COPYLEFT,NETWORK_COPYLEFT,PROPRIETARY_SOURCE_AVAILABLE,UNKNOWN): go:github.com/minio/minio [NETWORK_COPYLEFT: AGPL-3.0 AND CC-BY-4.0 AND MIT]; pypi:mysqlclient@2.2.7 [STRONG_COPYLEFT: GPL-2.0-or-later]"
  ],
  "summary": {
    "total": 6, "ok": 6, "errors": 0,
    "by_category": {"PERMISSIVE": 4, "WEAK_COPYLEFT": 0, "STRONG_COPYLEFT": 1, "NETWORK_COPYLEFT": 1, "PROPRIETARY_SOURCE_AVAILABLE": 0, "UNKNOWN": 0},
    "commercial_safe_count": 4, "not_commercial_safe_count": 2,
    "max_risk_score": 100, "mean_risk_score": 27.5
  }
}
```

Full live captures for every endpoint (22 sections) are in `docs/SAMPLE_OUTPUT.md`.

## Error codes

| HTTP | When | Body |
| --- | --- | --- |
| 200 | Success (unknown license → `category: UNKNOWN`; no dependency graph → `graph_available: false`) | JSON |
| 401 | `RAPIDAPI_PROXY_SECRET` set and `X-RapidAPI-Proxy-Secret` missing/wrong | `{"detail": "Invalid or missing X-RapidAPI-Proxy-Secret header."}` |
| 404 | Package or exact version not found in the deps.dev catalog | `{"detail": "..."}` |
| 422 | Bad input: unsupported ecosystem/policy, malformed package name, non-exact version, malformed dependency entry, > 40 batch items, unknown category in `fail_on_categories`, `max_nodes` out of 1–150 | `{"detail": "..."}` |
| 503 | api.deps.dev unavailable after retries (batch: isolated per item instead) | `{"detail": "..."}` |

## RapidAPI publish checklist

1. **Add API** → **Import OpenAPI** → upload `docs/openapi.json` (operationIds become the endpoint names).
2. Set base URL to your Render service (`https://oss-license-compliance-api.onrender.com`), health check `/health`.
3. Long description: paste the Markdown above; short description: paste the ≤ 160 char line.
4. Plans: **Free $0 20/mo · Pro $19 1,000/mo · Ultra $49 5,000/mo**.
5. (Optional) Set `RAPIDAPI_PROXY_SECRET` on Render → RapidAPI → Secret Headers: `X-RapidAPI-Proxy-Secret`.
6. Test in the RapidAPI console with the example requests above; confirm `ci_should_fail: true` on the GPL batch and
   `category: NETWORK_COPYLEFT` on `pypi:pymupdf`.

## Notes / FAQ

**Why is GPL "not commercial safe" under `commercial_saas`?** Because the default policy is conservative for a
commercial product that may distribute binaries or containers. If you only use the package internally, switch to
`policy=internal_only` — the same package then becomes `commercial_safe: true` with a lower score (65 → 35).

**What about dual licenses like `GPL OR MIT`?** The API elects the least restrictive alternative (MIT → PERMISSIVE,
score 0) and keeps both identifiers in `spdx_licenses`. `dual_license_elected: true` tells you an alternative existed.

**Does it scan my lockfile?** No — pass `dependencies` as `ecosystem:package[@version]` entries (max 40) to
`/v1/audit-dependencies`, or scan a package's published dependency graph with `/v1/transitive-scan` (max 150 nodes).

**Where does the data come from?** `api.deps.dev` (licenses, versions, dependency graphs), `registry.npmjs.org` and
`pypi.org` (deprecated, license, maintainer metadata). No API keys, no scraping, 5-minute in-process cache.

**Is this legal advice?** No. It is an informational compliance heuristic; check the cited source URLs in `evidence`
and consult counsel for high-stakes decisions.
