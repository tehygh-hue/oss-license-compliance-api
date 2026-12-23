# SAMPLE_OUTPUT — Open-Source License Compliance & Copyleft Risk Audit API

- Generated: 2026-12-23T00:26:33+00:00
- API version: **1.0.0** · service: `oss-license-compliance`
- pytest result (mock + live): `203 passed in 1.97s`

All responses below were produced **live** on this run: FastAPI `TestClient` → real keyless public APIs (`api.deps.dev`, `registry.npmjs.org`, `pypi.org`, captured 2026-12-23 UTC, no API keys). Package versions, maintainer counts and deprecation flags change over time; the scoring formula and response shape do not. > Informational only — not legal advice.

## 1. GET /health

```json
{
  "status": "ok",
  "service": "oss-license-compliance",
  "version": "1.0.0",
  "sources": [
    "api.deps.dev/v3 (licenses, versions, dependency graph)",
    "registry.npmjs.org (license / deprecated / maintainers meta)",
    "pypi.org/pypi (license / license_expression / classifiers / yanked meta)"
  ]
}
```

## 2. GET / — service index (taxonomy + scoring model)

```bash
curl -s "$BASE_URL/"
```

```json
{
  "service": "oss-license-compliance",
  "name": "Open-Source License Compliance & Copyleft Risk Audit API",
  "version": "1.0.0",
  "description": "Open-source license compliance and copyleft risk audit across npm, PyPI, Go, Maven, Cargo and NuGet: per-package spdx_licenses, category (PERMISSIVE / WEAK_COPYLEFT / STRONG_COPYLEFT / NETWORK_COPYLEFT / PROPRIETARY_SOURCE_AVAILABLE / UNKNOWN), 0-100 license_risk_score, commercial_safe verdict per policy, obligations, batch dependency audit with a CI gate and a transitive dependency-tree license scan.",
  "docs": "/docs",
  "openapi": "/openapi.json",
  "endpoints": [
    "GET /health",
    "GET /v1/license-check",
    "GET /v1/audit-dependencies",
    "GET /v1/transitive-scan"
  ],
  "sources": [
    "api.deps.dev/v3 (licenses, versions, dependency graph)",
    "registry.npmjs.org (license / deprecated / maintainers meta)",
    "pypi.org/pypi (license / license_expression / classifiers / yanked meta)"
  ],
  "ecosystems": [
    "npm",
    "pypi",
    "go",
    "maven",
    "cargo",
    "nuget"
  ],
  "policies": [
    "commercial_saas",
    "permissive_only",
    "internal_only"
  ],
  "policy_descriptions": {
    "commercial_saas": "The package is used inside a commercial product or a SaaS offering. Permissive and weak-copyleft licenses (with obligations) are allowed; strong copyleft (GPL), network copyleft (AGPL/SSPL), source-available (BUSL/Elastic) and unknown licenses are flagged as not commercial-safe.",
    "permissive_only": "Only permissive licenses (MIT, Apache-2.0, BSD, ISC, ...) are accepted. Any copyleft, source-available or unknown license is a violation.",
    "internal_only": "Internal use only — nothing is distributed to third parties. Copyleft obligations are not triggered by internal use; network copyleft (AGPL/SSPL), source-available and unknown licenses are still flagged."
  },
  "categories": [
    "PERMISSIVE",
    "WEAK_COPYLEFT",
    "STRONG_COPYLEFT",
    "NETWORK_COPYLEFT",
    "PROPRIETARY_SOURCE_AVAILABLE",
    "UNKNOWN"
  ],
  "category_descriptions": {
    "PERMISSIVE": "Permissive (MIT, Apache-2.0, BSD, ISC, ...): free commercial use with attribution / license-notice obligations only.",
    "WEAK_COPYLEFT": "Weak, file- or library-level copyleft (LGPL, MPL, EPL, CDDL): modifications to the licensed files must be shared and the license kept; linking into proprietary code is generally allowed.",
    "STRONG_COPYLEFT": "Strong copyleft (GPL, EUPL, OSL): distributing a derivative work requires licensing it under the same license and providing the complete corresponding source.",
    "NETWORK_COPYLEFT": "Network copyleft / service source-available (AGPL, SSPL, RPL): obligations trigger when users interact with the software over a network.",
    "PROPRIETARY_SOURCE_AVAILABLE": "Source-available / proprietary-restricted (BUSL, Elastic, Commons Clause, PolyForm, CC-BY-NC, UNLICENSED): production or commercial use needs a license from the rights holder.",
    "UNKNOWN": "License missing, non-standard or not mapped to a known SPDX identifier: manual legal review required before use."
  },
  "scoring": {
    "formula": "license_risk_score = clamp(0, 100, base_category_risk + policy_modifier + deprecated_penalty + multi_license_penalty)",
    "base_category_risk": {
      "PERMISSIVE": 0,
      "WEAK_COPYLEFT": 30,
      "STRONG_COPYLEFT": 55,
      "NETWORK_COPYLEFT": 85,
      "PROPRIETARY_SOURCE_AVAILABLE": 70,
      "UNKNOWN": 50
    },
    "policy_modifier": {
      "commercial_saas": {
        "PERMISSIVE": 0,
        "WEAK_COPYLEFT": 10,
        "STRONG_COPYLEFT": 10,
        "NETWORK_COPYLEFT": 10,
        "PROPRIETARY_SOURCE_AVAILABLE": 10,
        "UNKNOWN": 15
      },
      "permissive_only": {
        "PERMISSIVE": 0,
        "WEAK_COPYLEFT": 30,
        "STRONG_COPYLEFT": 35,
        "NETWORK_COPYLEFT": 15,
        "PROPRIETARY_SOURCE_AVAILABLE": 30,
        "UNKNOWN": 35
      },
      "internal_only": {
        "PERMISSIVE": 0,
        "WEAK_COPYLEFT": -15,
        "STRONG_COPYLEFT": -20,
        "NETWORK_COPYLEFT": 10,
        "PROPRIETARY_SOURCE_AVAILABLE": 15,
        "UNKNOWN": 20
      }
    },
    "deprecated_penalty": 15,
    "multi_license_penalty": 5,
    "risk_bands": {
      "critical": "80-100",
      "high": "60-79",
      "medium": "40-59",
      "low": "20-39",
      "minimal": "0-19"
    },
    "commercial_safe_categories": {
      "commercial_saas": [
        "PERMISSIVE",
        "WEAK_COPYLEFT"
      ],
      "permissive_only": [
        "PERMISSIVE"
      ],
      "internal_only": [
        "PERMISSIVE",
        "WEAK_COPYLEFT",
        "STRONG_COPYLEFT"
      ]
    },
    "default_fail_on_categories": {
      "commercial_saas": [
        "STRONG_COPYLEFT",
        "NETWORK_COPYLEFT",
        "PROPRIETARY_SOURCE_AVAILABLE",
        "UNKNOWN"
      ],
      "permissive_only": [
        "WEAK_COPYLEFT",
        "STRONG_COPYLEFT",
        "NETWORK_COPYLEFT",
        "PROPRIETARY_SOURCE_AVAILABLE",
        "UNKNOWN"
      ],
      "internal_only": [
        "NETWORK_COPYLEFT",
        "PROPRIETARY_SOURCE_AVAILABLE",
        "UNKNOWN"
      ]
    },
    "category_definitions": {
      "PERMISSIVE": "Permissive (MIT, Apache-2.0, BSD, ISC, ...): free commercial use with attribution / license-notice obligations only.",
      "WEAK_COPYLEFT": "Weak, file- or library-level copyleft (LGPL, MPL, EPL, CDDL): modifications to the licensed files must be shared and the license kept; linking into proprietary code is generally allowed.",
      "STRONG_COPYLEFT": "Strong copyleft (GPL, EUPL, OSL): distributing a derivative work requires licensing it under the same license and providing the complete corresponding source.",
      "NETWORK_COPYLEFT": "Network copyleft / service source-available (AGPL, SSPL, RPL): obligations trigger when users interact with the software over a network.",
      "PROPRIETARY_SOURCE_AVAILABLE": "Source-available / proprietary-restricted (BUSL, Elastic, Commons Clause, PolyForm, CC-BY-NC, UNLICENSED): production or commercial use needs a license from the rights holder.",
      "UNKNOWN": "License missing, non-standard or not mapped to a known SPDX identifier: manual legal review required before use."
    },
    "expression_rules": {
      "OR": "Elect the least restrictive alternative (e.g. 'GPL-3.0-or-later OR MIT' -> MIT -> PERMISSIVE).",
      "AND": "All terms apply; the most restrictive category wins and obligations combine.",
      "WITH": "Recognised linking exceptions (Classpath, GCC, Font, LLVM, ...) relax the base license.",
      "multiple_entries": "Multiple license entries in registry metadata are combined as AND (conservative)."
    }
  },
  "limits": {
    "max_audit_dependencies": 40,
    "max_transitive_nodes": 150,
    "cache_ttl_seconds_default": 300
  },
  "disclaimer": "Informational only — this is not legal advice and not a legal opinion. License categories, copyleft risk scores and policy verdicts are deterministic heuristics built from public registry metadata (api.deps.dev, registry.npmjs.org, pypi.org) and may be incomplete or outdated (dual licenses, custom exceptions, per-version license changes, bundled third-party code). Consult qualified legal counsel before relying on this output for distribution, procurement or M&A decisions. Independent service, not affiliated with Google (deps.dev), npm or the Python Packaging Authority."
}
```

## 3. GET /v1/license-check?ecosystem=npm&package=express&version=4.19.2 — PERMISSIVE (MIT)

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=express&version=4.19.2"
```

```json
{
  "ecosystem": "npm",
  "package": "express",
  "version": "4.19.2",
  "version_resolution": "explicit",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 0,
  "risk_band": "minimal",
  "spdx_licenses": [
    "MIT"
  ],
  "effective_license": "MIT",
  "obligations": [
    "Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions."
  ],
  "reasons": [
    "MIT is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0)."
  ],
  "risk_components": {
    "base_category_risk": 0,
    "policy_modifier": 0,
    "deprecated_penalty": 0,
    "multi_license_penalty": 0,
    "raw_total": 0,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

Score 0 = base 0 (PERMISSIVE) + policy 0 → `minimal`. Supplemental npm metadata: `npm_maintainers_count=6`, `npm_license=['MIT']`.

## 4. GET /v1/license-check?ecosystem=npm&package=lodash&version=4.17.21 — PERMISSIVE (MIT)

```json
{
  "ecosystem": "npm",
  "package": "lodash",
  "version": "4.17.21",
  "version_resolution": "explicit",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 0,
  "risk_band": "minimal",
  "spdx_licenses": [
    "MIT"
  ],
  "effective_license": "MIT",
  "obligations": [
    "Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions."
  ],
  "reasons": [
    "MIT is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0)."
  ],
  "risk_components": {
    "base_category_risk": 0,
    "policy_modifier": 0,
    "deprecated_penalty": 0,
    "multi_license_penalty": 0,
    "raw_total": 0,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

## 5. GET /v1/license-check?ecosystem=pypi&package=requests&version=2.31.0 — PERMISSIVE (Apache-2.0)

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=requests&version=2.31.0"
```

```json
{
  "ecosystem": "pypi",
  "package": "requests",
  "version": "2.31.0",
  "version_resolution": "explicit",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 0,
  "risk_band": "minimal",
  "spdx_licenses": [
    "Apache-2.0"
  ],
  "effective_license": "Apache-2.0",
  "obligations": [
    "Keep the Apache-2.0 LICENSE text and any NOTICE file for Apache-2.0; state significant changes made to the licensed files."
  ],
  "reasons": [
    "Apache-2.0 is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0)."
  ],
  "risk_components": {
    "base_category_risk": 0,
    "policy_modifier": 0,
    "deprecated_penalty": 0,
    "multi_license_penalty": 0,
    "raw_total": 0,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

## 6. GET /v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7 — GPL-2.0-or-later (STRONG_COPYLEFT)

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7"
```

```json
{
  "ecosystem": "pypi",
  "package": "mysqlclient",
  "version": "2.2.7",
  "version_resolution": "explicit",
  "category": "STRONG_COPYLEFT",
  "commercial_safe": false,
  "license_risk_score": 65,
  "risk_band": "high",
  "spdx_licenses": [
    "GPL-2.0-or-later"
  ],
  "effective_license": "GPL-2.0-or-later",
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
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

Same package, same license — the verdict follows the `policy`:

| policy | category | license_risk_score | risk_band | commercial_safe |
| --- | --- | --- | --- | --- |
| commercial_saas | STRONG_COPYLEFT | 65 | high | False |
| permissive_only | STRONG_COPYLEFT | 90 | critical | False |
| internal_only | STRONG_COPYLEFT | 35 | low | True |

## 7. GET /v1/license-check?ecosystem=pypi&package=pymupdf — non-standard → PyPI license text → AGPL (NETWORK_COPYLEFT)

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=pymupdf"
```

deps.dev declares `non-standard`, so the supplemental PyPI license field is consulted and resolves the AGPL alternative:

```json
{
  "ecosystem": "pypi",
  "package": "pymupdf",
  "version": "2.3.0",
  "version_resolution": "latest",
  "category": "NETWORK_COPYLEFT",
  "commercial_safe": false,
  "license_risk_score": 95,
  "risk_band": "critical",
  "spdx_licenses": [
    "AGPL-3.0-or-later"
  ],
  "effective_license": "AGPL-3.0-or-later",
  "obligations": [
    "AGPL (AGPL-3.0-or-later): users who interact with the software over a network must be offered the complete corresponding source code, including your modifications."
  ],
  "reasons": [
    "License resolved from supplemental metadata: AGPL-3.0-or-later (pypi.org license text (inferred)); deps.dev declared ['non-standard'].",
    "AGPL-3.0-or-later is NETWORK_COPYLEFT — offering the functionality over a network triggers a source-disclosure obligation (AGPL/SSPL-style).",
    "Policy commercial_saas: NETWORK_COPYLEFT is NOT commercially safe (policy modifier +10) — remediation or a commercial license is required."
  ],
  "risk_components": {
    "base_category_risk": 85,
    "policy_modifier": 10,
    "deprecated_penalty": 0,
    "multi_license_penalty": 0,
    "raw_total": 95,
    "capped": false
  },
  "license_source": "pypi.org license text (inferred)",
  "deprecated": false,
  "deprecated_reason": null
}
```

`licenses_declared_by_deps_dev`: ['non-standard'] · `pypi_license_text`: 'Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License'

## 8. GET /v1/license-check?ecosystem=npm&package=jszip&version=3.10.1 — dual license: elects MIT

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=jszip&version=3.10.1"
```

```json
{
  "ecosystem": "npm",
  "package": "jszip",
  "version": "3.10.1",
  "version_resolution": "explicit",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 0,
  "risk_band": "minimal",
  "spdx_licenses": [
    "GPL-3.0-or-later",
    "MIT"
  ],
  "effective_license": "MIT",
  "obligations": [
    "Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions."
  ],
  "reasons": [
    "MIT is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0).",
    "Dual/alternative license expression offers a lower-risk option — elected 'MIT' (PERMISSIVE); all alternatives: STRONG_COPYLEFT, PERMISSIVE."
  ],
  "risk_components": {
    "base_category_risk": 0,
    "policy_modifier": 0,
    "deprecated_penalty": 0,
    "multi_license_penalty": 0,
    "raw_total": 0,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

`GPL-3.0-or-later OR MIT` → the least restrictive alternative (MIT) is elected; all declared ids stay in `spdx_licenses`.

## 9. GET /v1/license-check?ecosystem=go&package=github.com/minio/minio — AGPL-3.0 + CC-BY-4.0 + MIT (NETWORK_COPYLEFT)

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=go&package=github.com/minio/minio"
```

```json
{
  "ecosystem": "go",
  "package": "github.com/minio/minio",
  "version": "v0.0.0-20260212201848-7aac2a2c5b7c",
  "version_resolution": "latest",
  "category": "NETWORK_COPYLEFT",
  "commercial_safe": false,
  "license_risk_score": 100,
  "risk_band": "critical",
  "spdx_licenses": [
    "AGPL-3.0",
    "CC-BY-4.0",
    "MIT"
  ],
  "effective_license": "AGPL-3.0 AND CC-BY-4.0 AND MIT",
  "obligations": [
    "AGPL (AGPL-3.0): users who interact with the software over a network must be offered the complete corresponding source code, including your modifications.",
    "Give appropriate attribution as required by CC-BY-4.0.",
    "Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions."
  ],
  "reasons": [
    "AGPL-3.0, CC-BY-4.0, MIT is NETWORK_COPYLEFT — offering the functionality over a network triggers a source-disclosure obligation (AGPL/SSPL-style).",
    "Policy commercial_saas: NETWORK_COPYLEFT is NOT commercially safe (policy modifier +10) — remediation or a commercial license is required.",
    "Multiple license terms apply together (AND) — obligations combine (+5)."
  ],
  "risk_components": {
    "base_category_risk": 85,
    "policy_modifier": 10,
    "deprecated_penalty": 0,
    "multi_license_penalty": 5,
    "raw_total": 100,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

## 10. GET /v1/license-check?ecosystem=cargo&package=serde&version=1.0.230 — Apache-2.0 OR MIT (all permissive)

```json
{
  "ecosystem": "cargo",
  "package": "serde",
  "version": "1.0.230",
  "version_resolution": "explicit",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 0,
  "risk_band": "minimal",
  "spdx_licenses": [
    "Apache-2.0",
    "MIT"
  ],
  "effective_license": "Apache-2.0",
  "obligations": [
    "Keep the Apache-2.0 LICENSE text and any NOTICE file for Apache-2.0; state significant changes made to the licensed files."
  ],
  "reasons": [
    "Apache-2.0 is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0)."
  ],
  "risk_components": {
    "base_category_risk": 0,
    "policy_modifier": 0,
    "deprecated_penalty": 0,
    "multi_license_penalty": 0,
    "raw_total": 0,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

## 11. GET /v1/license-check?ecosystem=npm&package=request&version=2.88.2 — deprecated (+15)

```json
{
  "ecosystem": "npm",
  "package": "request",
  "version": "2.88.2",
  "version_resolution": "explicit",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 15,
  "risk_band": "minimal",
  "spdx_licenses": [
    "Apache-2.0"
  ],
  "effective_license": "Apache-2.0",
  "obligations": [
    "Keep the Apache-2.0 LICENSE text and any NOTICE file for Apache-2.0; state significant changes made to the licensed files."
  ],
  "reasons": [
    "Apache-2.0 is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0).",
    "Package version is marked deprecated/unlisted/yanked — migrate to a supported release (+15)."
  ],
  "risk_components": {
    "base_category_risk": 0,
    "policy_modifier": 0,
    "deprecated_penalty": 15,
    "multi_license_penalty": 0,
    "raw_total": 15,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": true,
  "deprecated_reason": "request has been deprecated, see https://github.com/request/request/issues/3142"
}
```

## 12. GET /v1/license-check?ecosystem=go&package=github.com/hashicorp/terraform&version=v1.17.3 — MPL-2.0 + BSD-3-Clause (WEAK_COPYLEFT)

```json
{
  "ecosystem": "go",
  "package": "github.com/hashicorp/terraform",
  "version": "v1.17.3",
  "version_resolution": "explicit",
  "category": "WEAK_COPYLEFT",
  "commercial_safe": true,
  "license_risk_score": 45,
  "risk_band": "medium",
  "spdx_licenses": [
    "MPL-2.0",
    "BSD-3-Clause"
  ],
  "effective_license": "MPL-2.0 AND BSD-3-Clause",
  "obligations": [
    "MPL (MPL-2.0): if you modify the licensed files and distribute them, publish those modified files under MPL-2.0.",
    "Retain the copyright notice, conditions and disclaimer of BSD-3-Clause in redistributions."
  ],
  "reasons": [
    "MPL-2.0, BSD-3-Clause is WEAK_COPYLEFT — file/library-level copyleft: share modifications to the licensed files and keep the license notice; linking into proprietary code is allowed.",
    "Policy commercial_saas: WEAK_COPYLEFT is allowed (policy modifier +10).",
    "Multiple license terms apply together (AND) — obligations combine (+5)."
  ],
  "risk_components": {
    "base_category_risk": 30,
    "policy_modifier": 10,
    "deprecated_penalty": 0,
    "multi_license_penalty": 5,
    "raw_total": 45,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

## 13. Other ecosystems — maven, nuget, npm AND-combination

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=maven&package=org.apache.commons:commons-lang3&version=3.22.0"
```

```json
{
  "package": "org.apache.commons:commons-lang3",
  "ecosystem": "maven",
  "version": "3.22.0",
  "version_resolution": "explicit",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 0,
  "risk_band": "minimal",
  "spdx_licenses": [
    "Apache-2.0"
  ],
  "effective_license": "Apache-2.0",
  "obligations": [
    "Keep the Apache-2.0 LICENSE text and any NOTICE file for Apache-2.0; state significant changes made to the licensed files."
  ],
  "reasons": [
    "Apache-2.0 is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0)."
  ],
  "risk_components": {
    "base_category_risk": 0,
    "policy_modifier": 0,
    "deprecated_penalty": 0,
    "multi_license_penalty": 0,
    "raw_total": 0,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

```json
{
  "package": "Newtonsoft.Json",
  "ecosystem": "nuget",
  "version": "13.0.4",
  "version_resolution": "explicit",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 0,
  "risk_band": "minimal",
  "spdx_licenses": [
    "MIT"
  ],
  "effective_license": "MIT",
  "obligations": [
    "Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions."
  ],
  "reasons": [
    "MIT is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0)."
  ],
  "risk_components": {
    "base_category_risk": 0,
    "policy_modifier": 0,
    "deprecated_penalty": 0,
    "multi_license_penalty": 0,
    "raw_total": 0,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

```json
{
  "package": "@fortawesome/fontawesome-free",
  "ecosystem": "npm",
  "version": "6.7.2",
  "version_resolution": "explicit",
  "category": "PERMISSIVE",
  "commercial_safe": true,
  "license_risk_score": 5,
  "risk_band": "minimal",
  "spdx_licenses": [
    "CC-BY-4.0",
    "MIT",
    "OFL-1.1"
  ],
  "effective_license": "CC-BY-4.0 AND MIT AND OFL-1.1",
  "obligations": [
    "Give appropriate attribution as required by CC-BY-4.0.",
    "Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions.",
    "Ship the OFL-1.1 license text with the font and do not sell the font by itself."
  ],
  "reasons": [
    "CC-BY-4.0, MIT, OFL-1.1 is classified PERMISSIVE — attribution/license-notice obligations only.",
    "Policy commercial_saas: PERMISSIVE is allowed (policy modifier +0).",
    "Multiple license terms apply together (AND) — obligations combine (+5)."
  ],
  "risk_components": {
    "base_category_risk": 0,
    "policy_modifier": 0,
    "deprecated_penalty": 0,
    "multi_license_penalty": 5,
    "raw_total": 5,
    "capped": false
  },
  "license_source": "api.deps.dev",
  "deprecated": false,
  "deprecated_reason": null
}
```

## 14. GET /v1/license-check?...&include_transitive=true — nested dependency-tree overview

```bash
curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=express&version=4.19.2&include_transitive=true"
```

```json
{
  "ecosystem": "npm",
  "package": "express",
  "version": "4.19.2",
  "policy": "commercial_saas",
  "policy_description": "The package is used inside a commercial product or a SaaS offering. Permissive and weak-copyleft licenses (with obligations) are allowed; strong copyleft (GPL), network copyleft (AGPL/SSPL), source-available (BUSL/Elastic) and unknown licenses are flagged as not commercial-safe.",
  "graph_available": true,
  "graph_source": "api.deps.dev :dependencies",
  "total_nodes_in_graph": 71,
  "nodes_scanned": 71,
  "max_nodes": 150,
  "truncated": false,
  "tree_risk_score": 0,
  "tree_risk_band": "minimal",
  "worst_category": "PERMISSIVE",
  "commercial_safe": true,
  "transitive_license_conflict": false,
  "findings": [],
  "summary": {
    "by_category": {
      "PERMISSIVE": 71,
      "WEAK_COPYLEFT": 0,
      "STRONG_COPYLEFT": 0,
      "NETWORK_COPYLEFT": 0,
      "PROPRIETARY_SOURCE_AVAILABLE": 0,
      "UNKNOWN": 0
    },
    "by_relation": {
      "SELF": 1,
      "DIRECT": 31,
      "INDIRECT": 39
    },
    "copyleft_nodes": 0,
    "strong_copyleft_nodes": 0,
    "network_copyleft_nodes": 0,
    "weak_copyleft_nodes": 0,
    "proprietary_source_available_nodes": 0,
    "unknown_license_nodes": 0,
    "deprecated_nodes": 0,
    "lookup_errors": 0,
    "commercial_safe_nodes": 71,
    "not_commercial_safe_nodes": 0,
    "max_node_risk_score": 0,
    "mean_node_risk_score": 0.0,
    "findings_count": 0
  },
  "violations": [],
  "ci_should_fail": false,
  "ci_exit_code": 0,
  "ci_reasons": [],
  "ci_gate": {
    "policy": "commercial_saas",
    "fail_on_categories": [
      "STRONG_COPYLEFT",
      "NETWORK_COPYLEFT",
      "PROPRIETARY_SOURCE_AVAILABLE",
      "UNKNOWN"
    ],
    "fail_on_lookup_error": true
  },
  "evidence": {
    "source_urls": [
      "https://api.deps.dev/v3/systems/npm/packages/express/versions/4.19.2:dependencies",
      "https://api.deps.dev/v3/systems/npm/packages/express/versions/4.19.2",
      "https://api.deps.dev/v3/systems/npm/packages/express"
    ]
  },
  "version_resolution": "explicit",
  "requested_version": "4.19.2",
  "top_risky_nodes": [
    {
      "name": "express",
      "version": "4.19.2",
      "relation": "SELF",
      "system": "npm",
      "status": "ok",
      "category": "PERMISSIVE",
      "license_risk_score": 0,
      "risk_band": "minimal",
      "commercial_safe": true,
      "spdx_licenses": [
        "MIT"
      ],
      "effective_license": "MIT",
      "deprecated": false,
      "lookup_error": false
    },
    {
      "name": "accepts",
      "version": "1.3.9",
      "relation": "DIRECT",
      "system": "npm",
      "status": "ok",
      "category": "PERMISSIVE",
      "license_risk_score": 0,
      "risk_band": "minimal",
      "commercial_safe": true,
      "spdx_licenses": [
        "MIT"
      ],
      "effective_license": "MIT",
      "deprecated": false,
      "lookup_error": false
    },
    {
      "name": "array-flatten",
      "version": "1.1.1",
      "relation": "DIRECT",
      "system": "npm",
      "status": "ok",
      "category": "PERMISSIVE",
      "license_risk_score": 0,
      "risk_band": "minimal",
      "commercial_safe": true,
      "spdx_licenses": [
        "MIT"
      ],
      "effective_license": "MIT",
      "deprecated": false,
      "lookup_error": false
    }
  ]
}
```

## 15. GET /v1/audit-dependencies — mixed batch, CI gate fails (violation + unresolved lookup)

```bash
curl -s "$BASE_URL/v1/audit-dependencies?dependencies=npm:express@4.19.2,pypi:requests@2.31.0,npm:lodash@4.17.21,pypi:mysqlclient@2.2.7,npm:jszip@3.10.1,go:github.com/minio/minio,npm:this-pkg-does-not-exist-xyz"
```

CI decision + summary:

```json
{
  "ci_should_fail": true,
  "ci_exit_code": 1,
  "ci_reasons": [
    "2 of 6 dependencies violate policy 'commercial_saas' (fail_on_categories=STRONG_COPYLEFT,NETWORK_COPYLEFT,PROPRIETARY_SOURCE_AVAILABLE,UNKNOWN): go:github.com/minio/minio [NETWORK_COPYLEFT: AGPL-3.0 AND CC-BY-4.0 AND MIT]; pypi:mysqlclient@2.2.7 [STRONG_COPYLEFT: GPL-2.0-or-later]",
    "1 dependencies could not be resolved: npm:this-pkg-does-not-exist-xyz"
  ],
  "ci_gate": {
    "policy": "commercial_saas",
    "fail_on_categories": [
      "STRONG_COPYLEFT",
      "NETWORK_COPYLEFT",
      "PROPRIETARY_SOURCE_AVAILABLE",
      "UNKNOWN"
    ],
    "fail_on_lookup_error": true
  },
  "summary": {
    "total": 7,
    "ok": 6,
    "errors": 1,
    "duplicates_removed": 0,
    "by_category": {
      "PERMISSIVE": 4,
      "WEAK_COPYLEFT": 0,
      "STRONG_COPYLEFT": 1,
      "NETWORK_COPYLEFT": 1,
      "PROPRIETARY_SOURCE_AVAILABLE": 0,
      "UNKNOWN": 0
    },
    "by_risk_band": {
      "critical": 1,
      "high": 1,
      "medium": 0,
      "low": 0,
      "minimal": 4
    },
    "commercial_safe_count": 4,
    "not_commercial_safe_count": 2,
    "deprecated_count": 0,
    "max_risk_score": 100,
    "mean_risk_score": 27.5,
    "worst_item": {
      "input": "go:github.com/minio/minio",
      "ecosystem": "go",
      "package": "github.com/minio/minio",
      "version": "v0.0.0-20260212201848-7aac2a2c5b7c",
      "category": "NETWORK_COPYLEFT",
      "license_risk_score": 100
    }
  }
}
```

Policy violations:

```json
[
  {
    "input": "go:github.com/minio/minio",
    "ecosystem": "go",
    "package": "github.com/minio/minio",
    "version": "v0.0.0-20260212201848-7aac2a2c5b7c",
    "category": "NETWORK_COPYLEFT",
    "license_risk_score": 100,
    "risk_band": "critical",
    "commercial_safe": false,
    "spdx_licenses": [
      "AGPL-3.0",
      "CC-BY-4.0",
      "MIT"
    ],
    "effective_license": "AGPL-3.0 AND CC-BY-4.0 AND MIT",
    "obligations": [
      "AGPL (AGPL-3.0): users who interact with the software over a network must be offered the complete corresponding source code, including your modifications.",
      "Give appropriate attribution as required by CC-BY-4.0.",
      "Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions."
    ]
  },
  {
    "input": "pypi:mysqlclient@2.2.7",
    "ecosystem": "pypi",
    "package": "mysqlclient",
    "version": "2.2.7",
    "category": "STRONG_COPYLEFT",
    "license_risk_score": 65,
    "risk_band": "high",
    "commercial_safe": false,
    "spdx_licenses": [
      "GPL-2.0-or-later"
    ],
    "effective_license": "GPL-2.0-or-later",
    "obligations": [
      "STRONG_COPYLEFT (GPL-2.0-or-later): if you distribute a derivative work, license the whole work under GPL-2.0-or-later and provide the complete corresponding source code."
    ]
  }
]
```

Ranked items (table):

| input | status | category | score | band | commercial_safe | effective_license | version |
| --- | --- | --- | --- | --- | --- | --- | --- |
| go:github.com/minio/minio | ok | NETWORK_COPYLEFT | 100 | critical | False | AGPL-3.0 AND CC-BY-4.0 AND MIT | v0.0.0-20260212201848-7aac2a2c5b7c |
| pypi:mysqlclient@2.2.7 | ok | STRONG_COPYLEFT | 65 | high | False | GPL-2.0-or-later | 2.2.7 |
| npm:express@4.19.2 | ok | PERMISSIVE | 0 | minimal | True | MIT | 4.19.2 |
| npm:jszip@3.10.1 | ok | PERMISSIVE | 0 | minimal | True | MIT | 3.10.1 |
| npm:lodash@4.17.21 | ok | PERMISSIVE | 0 | minimal | True | MIT | 4.17.21 |
| pypi:requests@2.31.0 | ok | PERMISSIVE | 0 | minimal | True | Apache-2.0 | 2.31.0 |
| npm:this-pkg-does-not-exist-xyz | error | UNKNOWN | — | unknown | False | — | — |

Full riskiest item (go:github.com/minio/minio):

```json
{
  "status": "ok",
  "input": "go:github.com/minio/minio",
  "ecosystem": "go",
  "package": "github.com/minio/minio",
  "version": "v0.0.0-20260212201848-7aac2a2c5b7c",
  "requested_version": null,
  "version_resolution": "latest",
  "is_latest": true,
  "published_at": "2026-02-12T20:18:48Z",
  "deprecated": false,
  "deprecated_reason": null,
  "project_status": null,
  "links": {
    "source_repo": "https://github.com/minio/minio"
  },
  "policy": "commercial_saas",
  "policy_description": "The package is used inside a commercial product or a SaaS offering. Permissive and weak-copyleft licenses (with obligations) are allowed; strong copyleft (GPL), network copyleft (AGPL/SSPL), source-available (BUSL/Elastic) and unknown licenses are flagged as not commercial-safe.",
  "spdx_licenses": [
    "AGPL-3.0",
    "CC-BY-4.0",
    "MIT"
  ],
  "selected_spdx_licenses": [
    "AGPL-3.0",
    "CC-BY-4.0",
    "MIT"
  ],
  "effective_license": "AGPL-3.0 AND CC-BY-4.0 AND MIT",
  "license_expression": "AGPL-3.0 AND CC-BY-4.0 AND MIT",
  "licenses_raw": [
    "AGPL-3.0",
    "CC-BY-4.0",
    "MIT"
  ],
  "licenses_declared_by_deps_dev": [
    "AGPL-3.0",
    "CC-BY-4.0",
    "MIT"
  ],
  "license_source": "api.deps.dev",
  "unknown_licenses": [],
  "category": "NETWORK_COPYLEFT",
  "category_description": "Network copyleft / service source-available (AGPL, SSPL, RPL): obligations trigger when users interact with the software over a network.",
  "commercial_safe": false,
  "license_risk_score": 100,
  "risk_band": "critical",
  "obligations": [
    "AGPL (AGPL-3.0): users who interact with the software over a network must be offered the complete corresponding source code, including your modifications.",
    "Give appropriate attribution as required by CC-BY-4.0.",
    "Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions."
  ],
  "reasons": [
    "AGPL-3.0, CC-BY-4.0, MIT is NETWORK_COPYLEFT — offering the functionality over a network triggers a source-disclosure obligation (AGPL/SSPL-style).",
    "Policy commercial_saas: NETWORK_COPYLEFT is NOT commercially safe (policy modifier +10) — remediation or a commercial license is required.",
    "Multiple license terms apply together (AND) — obligations combine (+5)."
  ],
  "risk_components": {
    "base_category_risk": 85,
    "policy_modifier": 10,
    "deprecated_penalty": 0,
    "multi_license_penalty": 5,
    "raw_total": 100,
    "capped": false
  },
  "dual_license_elected": false,
  "supplemental": {
    "sources_fetched": [],
    "metadata": {},
    "errors": []
  },
  "evidence": {
    "source_urls": [
      "https://api.deps.dev/v3/systems/go/packages/github.com%2Fminio%2Fminio/versions/v0.0.0-20260212201848-7aac2a2c5b7c",
      "https://api.deps.dev/v3/systems/go/packages/github.com%2Fminio%2Fminio"
    ]
  }
}
```

Isolated lookup error item:

```json
{
  "status": "error",
  "error_type": "not_found",
  "error": "npm package 'this-pkg-does-not-exist-xyz' was not found in the deps.dev catalog. Check the spelling, or pass an explicit 'version'.",
  "input": "npm:this-pkg-does-not-exist-xyz",
  "ecosystem": "npm",
  "package": "this-pkg-does-not-exist-xyz",
  "version": null,
  "category": "UNKNOWN",
  "commercial_safe": false,
  "license_risk_score": null,
  "risk_band": "unknown",
  "spdx_licenses": [],
  "effective_license": null,
  "deprecated": false,
  "obligations": [],
  "reasons": [
    "Dependency could not be resolved: npm package 'this-pkg-does-not-exist-xyz' was not found in the deps.dev catalog. Check the spelling, or pass an explicit 'version'."
  ]
}
```

## 16. GET /v1/audit-dependencies — clean batch, CI gate passes

```bash
curl -s "$BASE_URL/v1/audit-dependencies?dependencies=npm:express@4.19.2,pypi:requests@2.31.0,npm:lodash@4.17.21"
```

```json
{
  "ci_should_fail": false,
  "ci_exit_code": 0,
  "ci_reasons": [],
  "ci_gate": {
    "policy": "commercial_saas",
    "fail_on_categories": [
      "STRONG_COPYLEFT",
      "NETWORK_COPYLEFT",
      "PROPRIETARY_SOURCE_AVAILABLE",
      "UNKNOWN"
    ],
    "fail_on_lookup_error": true
  },
  "summary": {
    "total": 3,
    "ok": 3,
    "errors": 0,
    "duplicates_removed": 0,
    "by_category": {
      "PERMISSIVE": 3,
      "WEAK_COPYLEFT": 0,
      "STRONG_COPYLEFT": 0,
      "NETWORK_COPYLEFT": 0,
      "PROPRIETARY_SOURCE_AVAILABLE": 0,
      "UNKNOWN": 0
    },
    "by_risk_band": {
      "critical": 0,
      "high": 0,
      "medium": 0,
      "low": 0,
      "minimal": 3
    },
    "commercial_safe_count": 3,
    "not_commercial_safe_count": 0,
    "deprecated_count": 0,
    "max_risk_score": 0,
    "mean_risk_score": 0.0,
    "worst_item": {
      "input": "npm:express@4.19.2",
      "ecosystem": "npm",
      "package": "express",
      "version": "4.19.2",
      "category": "PERMISSIVE",
      "license_risk_score": 0
    }
  }
}
```

## 17. GET /v1/audit-dependencies?policy=internal_only — GPL allowed for internal-only use, gate passes

```json
{
  "policy": "internal_only",
  "ci_should_fail": false,
  "ci_exit_code": 0,
  "ci_reasons": [],
  "ci_gate": {
    "policy": "internal_only",
    "fail_on_categories": [
      "NETWORK_COPYLEFT",
      "PROPRIETARY_SOURCE_AVAILABLE",
      "UNKNOWN"
    ],
    "fail_on_lookup_error": true
  },
  "summary": {
    "total": 2,
    "ok": 2,
    "errors": 0,
    "duplicates_removed": 0,
    "by_category": {
      "PERMISSIVE": 1,
      "WEAK_COPYLEFT": 0,
      "STRONG_COPYLEFT": 1,
      "NETWORK_COPYLEFT": 0,
      "PROPRIETARY_SOURCE_AVAILABLE": 0,
      "UNKNOWN": 0
    },
    "by_risk_band": {
      "critical": 0,
      "high": 0,
      "medium": 0,
      "low": 1,
      "minimal": 1
    },
    "commercial_safe_count": 2,
    "not_commercial_safe_count": 0,
    "deprecated_count": 0,
    "max_risk_score": 35,
    "mean_risk_score": 17.5,
    "worst_item": {
      "input": "pypi:mysqlclient@2.2.7",
      "ecosystem": "pypi",
      "package": "mysqlclient",
      "version": "2.2.7",
      "category": "STRONG_COPYLEFT",
      "license_risk_score": 35
    }
  }
}
```

## 18. GET /v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2 — 71 nodes, all permissive

```bash
curl -s "$BASE_URL/v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2"
```

```json
{
  "api_version": "1.0.0",
  "service": "oss-license-compliance",
  "endpoint": "oss_transitive_license_scan",
  "request_id": "1c79eb6c88bc",
  "generated_at": "2026-12-23T00:26:32Z",
  "ecosystem": "npm",
  "package": "express",
  "version": "4.19.2",
  "policy": "commercial_saas",
  "policy_description": "The package is used inside a commercial product or a SaaS offering. Permissive and weak-copyleft licenses (with obligations) are allowed; strong copyleft (GPL), network copyleft (AGPL/SSPL), source-available (BUSL/Elastic) and unknown licenses are flagged as not commercial-safe.",
  "graph_available": true,
  "graph_source": "api.deps.dev :dependencies",
  "total_nodes_in_graph": 71,
  "nodes_scanned": 71,
  "max_nodes": 150,
  "truncated": false,
  "tree_risk_score": 0,
  "tree_risk_band": "minimal",
  "worst_category": "PERMISSIVE",
  "commercial_safe": true,
  "transitive_license_conflict": false,
  "findings": [],
  "summary": {
    "by_category": {
      "PERMISSIVE": 71,
      "WEAK_COPYLEFT": 0,
      "STRONG_COPYLEFT": 0,
      "NETWORK_COPYLEFT": 0,
      "PROPRIETARY_SOURCE_AVAILABLE": 0,
      "UNKNOWN": 0
    },
    "by_relation": {
      "SELF": 1,
      "DIRECT": 31,
      "INDIRECT": 39
    },
    "copyleft_nodes": 0,
    "strong_copyleft_nodes": 0,
    "network_copyleft_nodes": 0,
    "weak_copyleft_nodes": 0,
    "proprietary_source_available_nodes": 0,
    "unknown_license_nodes": 0,
    "deprecated_nodes": 0,
    "lookup_errors": 0,
    "commercial_safe_nodes": 71,
    "not_commercial_safe_nodes": 0,
    "max_node_risk_score": 0,
    "mean_node_risk_score": 0.0,
    "findings_count": 0
  },
  "violations": [],
  "ci_should_fail": false,
  "ci_exit_code": 0,
  "ci_reasons": [],
  "ci_gate": {
    "policy": "commercial_saas",
    "fail_on_categories": [
      "STRONG_COPYLEFT",
      "NETWORK_COPYLEFT",
      "PROPRIETARY_SOURCE_AVAILABLE",
      "UNKNOWN"
    ],
    "fail_on_lookup_error": true
  },
  "root": {
    "ecosystem": "npm",
    "package": "express",
    "version": "4.19.2",
    "category": "PERMISSIVE",
    "license_risk_score": 0,
    "risk_band": "minimal",
    "commercial_safe": true,
    "spdx_licenses": [
      "MIT"
    ],
    "effective_license": "MIT",
    "deprecated": false
  },
  "version_resolution": "explicit",
  "requested_version": "4.19.2",
  "query": {
    "ecosystem": "npm",
    "package": "express",
    "version": "4.19.2",
    "policy": "commercial_saas",
    "max_nodes": 150,
    "fail_on_categories": [
      "STRONG_COPYLEFT",
      "NETWORK_COPYLEFT",
      "PROPRIETARY_SOURCE_AVAILABLE",
      "UNKNOWN"
    ],
    "fail_on_lookup_error": true
  }
}
```

First 10 of 71 nodes (sorted riskiest first):

| name | version | relation | category | score | effective_license |
| --- | --- | --- | --- | --- | --- |
| express | 4.19.2 | SELF | PERMISSIVE | 0 | MIT |
| accepts | 1.3.9 | DIRECT | PERMISSIVE | 0 | MIT |
| array-flatten | 1.1.1 | DIRECT | PERMISSIVE | 0 | MIT |
| body-parser | 1.20.2 | DIRECT | PERMISSIVE | 0 | MIT |
| content-disposition | 0.5.4 | DIRECT | PERMISSIVE | 0 | MIT |
| content-type | 1.0.5 | DIRECT | PERMISSIVE | 0 | MIT |
| cookie | 0.6.0 | DIRECT | PERMISSIVE | 0 | MIT |
| cookie-signature | 1.0.6 | DIRECT | PERMISSIVE | 0 | MIT |
| debug | 2.6.9 | DIRECT | PERMISSIVE | 0 | MIT |
| depd | 2.0.0 | DIRECT | PERMISSIVE | 0 | MIT |

## 19. GET /v1/transitive-scan?ecosystem=pypi&package=requests&version=2.31.0 — weak copyleft found (certifi, MPL-2.0)

```bash
curl -s "$BASE_URL/v1/transitive-scan?ecosystem=pypi&package=requests&version=2.31.0"
```

```json
{
  "api_version": "1.0.0",
  "service": "oss-license-compliance",
  "endpoint": "oss_transitive_license_scan",
  "request_id": "917ecdbea80f",
  "generated_at": "2026-12-23T00:26:33Z",
  "ecosystem": "pypi",
  "package": "requests",
  "version": "2.31.0",
  "policy": "commercial_saas",
  "policy_description": "The package is used inside a commercial product or a SaaS offering. Permissive and weak-copyleft licenses (with obligations) are allowed; strong copyleft (GPL), network copyleft (AGPL/SSPL), source-available (BUSL/Elastic) and unknown licenses are flagged as not commercial-safe.",
  "graph_available": true,
  "graph_source": "api.deps.dev :dependencies",
  "total_nodes_in_graph": 5,
  "nodes_scanned": 5,
  "max_nodes": 150,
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
      "nodes": [
        {
          "name": "certifi",
          "version": "2026.11.20",
          "relation": "DIRECT",
          "category": "WEAK_COPYLEFT",
          "effective_license": "MPL-2.0"
        }
      ]
    }
  ],
  "summary": {
    "by_category": {
      "PERMISSIVE": 4,
      "WEAK_COPYLEFT": 1,
      "STRONG_COPYLEFT": 0,
      "NETWORK_COPYLEFT": 0,
      "PROPRIETARY_SOURCE_AVAILABLE": 0,
      "UNKNOWN": 0
    },
    "by_relation": {
      "DIRECT": 4,
      "SELF": 1
    },
    "copyleft_nodes": 0,
    "strong_copyleft_nodes": 0,
    "network_copyleft_nodes": 0,
    "weak_copyleft_nodes": 1,
    "proprietary_source_available_nodes": 0,
    "unknown_license_nodes": 0,
    "deprecated_nodes": 0,
    "lookup_errors": 0,
    "commercial_safe_nodes": 5,
    "not_commercial_safe_nodes": 0,
    "max_node_risk_score": 40,
    "mean_node_risk_score": 8.0,
    "findings_count": 1
  },
  "violations": [],
  "ci_should_fail": false,
  "ci_exit_code": 0,
  "ci_reasons": [],
  "ci_gate": {
    "policy": "commercial_saas",
    "fail_on_categories": [
      "STRONG_COPYLEFT",
      "NETWORK_COPYLEFT",
      "PROPRIETARY_SOURCE_AVAILABLE",
      "UNKNOWN"
    ],
    "fail_on_lookup_error": true
  },
  "root": {
    "ecosystem": "pypi",
    "package": "requests",
    "version": "2.31.0",
    "category": "PERMISSIVE",
    "license_risk_score": 0,
    "risk_band": "minimal",
    "commercial_safe": true,
    "spdx_licenses": [
      "Apache-2.0"
    ],
    "effective_license": "Apache-2.0",
    "deprecated": false
  },
  "version_resolution": "explicit",
  "requested_version": "2.31.0",
  "query": {
    "ecosystem": "pypi",
    "package": "requests",
    "version": "2.31.0",
    "policy": "commercial_saas",
    "max_nodes": 150,
    "fail_on_categories": [
      "STRONG_COPYLEFT",
      "NETWORK_COPYLEFT",
      "PROPRIETARY_SOURCE_AVAILABLE",
      "UNKNOWN"
    ],
    "fail_on_lookup_error": true
  }
}
```

| name | version | relation | category | score | effective_license | commercial_safe |
| --- | --- | --- | --- | --- | --- | --- |
| certifi | 2026.11.20 | DIRECT | WEAK_COPYLEFT | 40 | MPL-2.0 | True |
| requests | 2.31.0 | SELF | PERMISSIVE | 0 | Apache-2.0 | True |
| charset-normalizer | 3.5.3 | DIRECT | PERMISSIVE | 0 | MIT | True |
| idna | 3.22.0 | DIRECT | PERMISSIVE | 0 | BSD-3-Clause | True |
| urllib3 | 2.8.0 | DIRECT | PERMISSIVE | 0 | MIT | True |

Aggregated obligations:

```json
[
  "MPL (MPL-2.0): if you modify the licensed files and distribute them, publish those modified files under MPL-2.0.",
  "Keep the Apache-2.0 LICENSE text and any NOTICE file for Apache-2.0; state significant changes made to the licensed files.",
  "Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions.",
  "Retain the copyright notice, conditions and disclaimer of BSD-3-Clause in redistributions."
]
```

## 20. GET /v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2&max_nodes=5 — node cap

```bash
curl -s "$BASE_URL/v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2&max_nodes=5"
```

```json
{
  "total_nodes_in_graph": 71,
  "nodes_scanned": 5,
  "max_nodes": 5,
  "truncated": true,
  "graph_note": "Dependency graph has 71 nodes; only the first 5 (SELF, then DIRECT, then INDIRECT) were scanned.",
  "tree_risk_score": 0,
  "findings": [],
  "summary": {
    "by_category": {
      "PERMISSIVE": 5,
      "WEAK_COPYLEFT": 0,
      "STRONG_COPYLEFT": 0,
      "NETWORK_COPYLEFT": 0,
      "PROPRIETARY_SOURCE_AVAILABLE": 0,
      "UNKNOWN": 0
    },
    "by_relation": {
      "SELF": 1,
      "DIRECT": 4
    },
    "copyleft_nodes": 0,
    "strong_copyleft_nodes": 0,
    "network_copyleft_nodes": 0,
    "weak_copyleft_nodes": 0,
    "proprietary_source_available_nodes": 0,
    "unknown_license_nodes": 0,
    "deprecated_nodes": 0,
    "lookup_errors": 0,
    "commercial_safe_nodes": 5,
    "not_commercial_safe_nodes": 0,
    "max_node_risk_score": 0,
    "mean_node_risk_score": 0.0,
    "findings_count": 0
  }
}
```

## 21. GET /v1/transitive-scan?ecosystem=maven&package=org.apache.commons:commons-lang3&version=3.22.0 — graph not published

```json
{
  "graph_available": false,
  "graph_note": "api.deps.dev does not publish a dependency graph for this package (graphs are available for npm and PyPI packages). Only the root package was assessed.",
  "total_nodes_in_graph": 1,
  "nodes_scanned": 1,
  "tree_risk_score": 0,
  "tree_risk_band": "minimal",
  "ci_should_fail": false,
  "nodes": [
    {
      "name": "org.apache.commons:commons-lang3",
      "version": "3.22.0",
      "relation": "SELF",
      "system": "maven",
      "status": "ok",
      "category": "PERMISSIVE",
      "license_risk_score": 0,
      "risk_band": "minimal",
      "commercial_safe": true,
      "spdx_licenses": [
        "Apache-2.0"
      ],
      "effective_license": "Apache-2.0",
      "deprecated": false,
      "lookup_error": false
    }
  ]
}
```

## 22. Error responses

| Request | HTTP | `detail` |
| --- | --- | --- |
| GET /v1/license-check?ecosystem=npm&package=this-pkg-does-not-exist-xyz&version=1.0.0 | 404 | npm package 'this-pkg-does-not-exist-xyz' version '1.0.0' was not found in the deps.dev catalog. Check the exact spelling and version, or omit 'version' to analyze the latest release. |
| GET /v1/license-check?ecosystem=pypi&package=requests&version=0.0.0-nope | 404 | pypi package 'requests' version '0.0.0-nope' was not found in the deps.dev catalog. Check the exact spelling and version, or omit 'version' to analyze the latest release. |
| GET /v1/license-check?ecosystem=rubygems&package=rails | 422 | Unsupported ecosystem 'rubygems'. Supported: npm, pypi, go, maven, cargo, nuget. |
| GET /v1/license-check?ecosystem=npm&package=express&policy=bogus | 422 | Unsupported policy 'bogus'. Supported: commercial_saas, permissive_only, internal_only. |
| GET /v1/license-check?ecosystem=npm&package=express&version=^4.19.0 | 422 | Invalid version '^4.19.0'. Pass an exact version such as 4.19.2 or v1.12.0 (ranges and wildcards are not supported). |
| GET /v1/audit-dependencies?dependencies=npm:express@4.19.2,bad-entry | 422 | Invalid dependency 'bad-entry': expected 'ecosystem:package[@version]' (e.g. npm:express@4.19.2 or pypi:requests). |
| GET /v1/audit-dependencies?dependencies=<41 items> | 422 | Too many dependencies: 41 unique entries (max 40). Split the list or use /v1/transitive-scan for a full dependency tree. |

```json
{
  "detail": "Unsupported ecosystem 'rubygems'. Supported: npm, pypi, go, maven, cargo, nuget."
}
```

```json
{
  "detail": "Invalid version '^4.19.0'. Pass an exact version such as 4.19.2 or v1.12.0 (ranges and wildcards are not supported)."
}
```

When `RAPIDAPI_PROXY_SECRET` is set on the server, business endpoints require the matching
`X-RapidAPI-Proxy-Secret` header (RapidAPI sends it automatically); a missing header returns
`401 {"detail": "Invalid or missing X-RapidAPI-Proxy-Secret header."}`. `/health` stays open.

