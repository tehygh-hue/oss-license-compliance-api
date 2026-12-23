"""License-compliance engine: input validation, upstream orchestration and scoring.

Three operations are exposed:

* ``license_check_core``       — one package version -> license verdict (``/v1/license-check``)
* ``audit_dependencies_core``  — up to 40 ``ecosystem:package[@version]`` items + a CI gate
                                  (``/v1/audit-dependencies``)
* ``transitive_scan_core``     — dependency-tree scan (max 150 nodes) for copyleft /
                                  unknown licenses and conflicts (``/v1/transitive-scan``)

All facts come from keyless public APIs: api.deps.dev (licenses, dependency graph),
registry.npmjs.org and pypi.org (deprecated / license / maintainer metadata).
Nothing here is legal advice; see ``DISCLAIMER``.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from . import licenses as L
from .sources import (
    SourceClient,
    SourceError,
    deps_graph_url,
    deps_package_url,
    deps_version_url,
    npm_version_url,
    pypi_version_url,
)

ECOSYSTEMS = ("npm", "pypi", "go", "maven", "cargo", "nuget")
POLICIES = L.POLICIES
MAX_AUDIT_DEPS = 40
MAX_TRANSITIVE_NODES = 150
NODE_LOOKUP_WORKERS = 8

DISCLAIMER = (
    "Informational only — this is not legal advice and not a legal opinion. License categories, "
    "copyleft risk scores and policy verdicts are deterministic heuristics built from public registry "
    "metadata (api.deps.dev, registry.npmjs.org, pypi.org) and may be incomplete or outdated (dual "
    "licenses, custom exceptions, per-version license changes, bundled third-party code). Consult "
    "qualified legal counsel before relying on this output for distribution, procurement or M&A "
    "decisions. Independent service, not affiliated with Google (deps.dev), npm or the Python "
    "Packaging Authority."
)


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class InputError(ValueError):
    """Invalid caller input (maps to HTTP 422)."""


class NotFoundError(LookupError):
    """Package or version does not exist upstream (maps to HTTP 404)."""


# --------------------------------------------------------------------------- #
# Input validation
# --------------------------------------------------------------------------- #
_NAME_RE = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@._:/+~-]{0,213}$")
_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_SIMPLE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$")


def normalize_ecosystem(raw: str | None) -> str:
    eco = (raw or "").strip().lower()
    if eco not in ECOSYSTEMS:
        raise InputError(f"Unsupported ecosystem '{raw}'. Supported: {', '.join(ECOSYSTEMS)}.")
    return eco


def normalize_policy(raw: str | None) -> str:
    policy = (raw or "commercial_saas").strip().lower()
    if policy not in POLICIES:
        raise InputError(f"Unsupported policy '{raw}'. Supported: {', '.join(POLICIES)}.")
    return policy


def validate_package(eco: str, name: str | None) -> str:
    n = (name or "").strip()
    if not n:
        raise InputError("'package' is required.")
    if len(n) > 214:
        raise InputError("'package' is too long (max 214 characters).")
    if (
        ".." in n
        or "\\" in n
        or n.startswith("/")
        or n.endswith("/")
        or "//" in n
        or any(ch.isspace() or ord(ch) < 32 for ch in n)
        or not _NAME_RE.match(n)
    ):
        raise InputError(f"Invalid package name '{name}'.")

    if eco == "npm":
        if n.startswith("@"):
            parts = n.split("/")
            if len(parts) != 2 or not parts[0][1:] or not parts[1]:
                raise InputError(f"Invalid npm package '{name}': scoped packages must look like @scope/name.")
        elif "/" in n:
            raise InputError(f"Invalid npm package '{name}': '/' is only allowed in @scope/name form.")
    elif eco == "maven":
        if n.count(":") != 1:
            raise InputError(f"Invalid maven package '{name}': expected 'groupId:artifactId' (e.g. org.apache.commons:commons-lang3).")
        group, artifact = n.split(":")
        if not group or not artifact:
            raise InputError(f"Invalid maven package '{name}': expected 'groupId:artifactId'.")
    elif eco == "pypi":
        if not _PYPI_NAME_RE.match(n):
            raise InputError(f"Invalid PyPI package name '{name}'.")
    elif eco in ("cargo", "nuget"):
        if not _SIMPLE_NAME_RE.match(n):
            raise InputError(f"Invalid {eco} package name '{name}'.")
    elif eco == "go":
        if "@" in n or ":" in n:
            raise InputError("go 'package' is a module path (e.g. github.com/gin-gonic/gin) — pass the version in 'version'.")
    return n


def validate_version(version: str | None) -> str:
    v = (version or "").strip()
    if not v:
        raise InputError("'version' must not be empty — omit it to analyze the latest release.")
    if not _VERSION_RE.match(v):
        raise InputError(
            f"Invalid version '{version}'. Pass an exact version such as 4.19.2 or v1.12.0 "
            "(ranges and wildcards are not supported)."
        )
    return v


def parse_dependency_spec(spec: str) -> tuple[str, str, str | None]:
    """Parse ``ecosystem:package[@version]`` (e.g. ``npm:express@4.19.2``, ``pypi:requests``)."""
    s = (spec or "").strip()
    if not s:
        raise InputError("Empty dependency entry.")
    if ":" not in s:
        raise InputError(
            f"Invalid dependency '{spec}': expected 'ecosystem:package[@version]' "
            "(e.g. npm:express@4.19.2 or pypi:requests)."
        )
    eco_raw, rest = s.split(":", 1)
    eco = normalize_ecosystem(eco_raw)
    rest = rest.strip()
    if not rest:
        raise InputError(f"Invalid dependency '{spec}': missing package name.")

    name_part = rest
    version: str | None = None
    if eco == "npm" and rest.startswith("@"):
        at = rest.find("@", 1)
        if at != -1:
            name_part, version = rest[:at], rest[at + 1 :]
    elif "@" in rest:
        name_part, version = rest.rsplit("@", 1)

    name = validate_package(eco, name_part.strip())
    ver = validate_version(version) if version is not None and version.strip() != "" else None
    return eco, name, ver


def resolve_fail_categories(policy: str, raw_list: list[str] | None) -> list[str]:
    """Parse ``fail_on_categories``. ``None`` -> policy default; ``[]`` -> no category gate."""
    if raw_list is None:
        return L.default_fail_categories(policy)
    out: list[str] = []
    for item in raw_list:
        cat = (item or "").strip().upper()
        if not cat:
            continue
        if cat not in L.CATEGORIES:
            raise InputError(
                f"Unknown category '{item}' in fail_on_categories. Valid: {', '.join(L.CATEGORIES)}."
            )
        if cat not in out:
            out.append(cat)
    return out


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _source_urls(eco: str, name: str, version: str) -> list[str]:
    urls = [deps_version_url(eco, name, version), deps_package_url(eco, name)]
    if eco == "npm":
        urls.append(npm_version_url(name, version))
    elif eco == "pypi":
        urls.append(pypi_version_url(name, version))
    return urls


def _latest_version(sc: SourceClient, eco: str, name: str) -> str:
    pkg = sc.get_package(eco, name)
    if pkg is None:
        raise NotFoundError(
            f"{eco} package '{name}' was not found in the deps.dev catalog. Check the spelling, "
            "or pass an explicit 'version'."
        )
    versions = [v for v in (pkg.get("versions") or []) if isinstance(v, dict)]
    if not versions:
        raise NotFoundError(f"{eco} package '{name}' has no published versions in the deps.dev catalog.")
    defaults = [v for v in versions if v.get("isDefault")]
    if defaults:
        pick = defaults[-1]
    else:
        pick = max(versions, key=lambda v: str(v.get("publishedAt") or ""))
    ver = ((pick.get("versionKey") or {}).get("version")) if isinstance(pick, dict) else None
    if not ver:
        raise NotFoundError(f"Could not resolve the latest version of {eco} package '{name}'.")
    return str(ver)


def _supplemental_metadata(sc: SourceClient, eco: str, name: str, version: str) -> dict[str, Any]:
    """Fetch npm / PyPI registry metadata for deprecation and license hints.

    Failures are isolated: they are collected in ``errors`` and never abort the request.
    """
    meta: dict[str, Any] = {}
    errors: list[str] = []
    fetched: list[str] = []

    if eco == "npm":
        try:
            doc = sc.get_npm_version(name, version)
        except SourceError as exc:
            doc = None
            errors.append(f"registry.npmjs.org: {exc}")
        if doc is not None:
            fetched.append("registry.npmjs.org")
            lic = L.normalize_npm_license(doc.get("license"))
            meta["npm_license"] = lic or None
            dep = doc.get("deprecated")
            meta["npm_deprecated"] = dep.strip() if isinstance(dep, str) and dep.strip() else None
            maint = doc.get("maintainers")
            meta["npm_maintainers_count"] = len(maint) if isinstance(maint, list) else None
            repo = doc.get("repository")
            if isinstance(repo, dict):
                repo = repo.get("url")
            meta["npm_repository"] = repo if isinstance(repo, str) else None
    elif eco == "pypi":
        try:
            doc = sc.get_pypi_version(name, version)
        except SourceError as exc:
            doc = None
            errors.append(f"pypi.org: {exc}")
        if doc is not None:
            fetched.append("pypi.org")
            info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
            expr = info.get("license_expression")
            meta["pypi_license_expression"] = expr.strip() if isinstance(expr, str) and expr.strip() else None
            lic_text = info.get("license")
            meta["pypi_license_text"] = (
                " ".join(str(lic_text).split())[:300] if isinstance(lic_text, str) and lic_text.strip() else None
            )
            meta["pypi_license_classifiers"] = [
                str(c) for c in (info.get("classifiers") or []) if str(c).startswith("License ::")
            ]
            meta["pypi_yanked"] = bool(info.get("yanked"))
            meta["pypi_yanked_reason"] = info.get("yanked_reason") if info.get("yanked") else None
            meta["pypi_requires_python"] = info.get("requires_python")

    return {"metadata": meta, "errors": errors, "sources_fetched": fetched}


def _resolve_license(
    eco: str, raw_deps: list[str], meta: dict[str, Any]
) -> tuple[list[str], str, str | None]:
    """Pick the license declaration to evaluate.

    deps.dev is primary. When it has nothing usable (empty or ``non-standard``/unknown), the
    npm / PyPI registry metadata is consulted. Returns ``(declared, source, resolution_note)``.
    """
    declared = list(raw_deps)
    source = "api.deps.dev"
    evaluation = L.evaluate_declared_licenses(declared)
    if declared and evaluation["effective_category"] != L.UNKNOWN:
        return declared, source, None

    candidate: list[str] = []
    detail: str | None = None

    if eco == "npm":
        npm_license = meta.get("npm_license") or []
        if npm_license:
            candidate = list(npm_license)
            detail = "registry.npmjs.org license field"
    elif eco == "pypi":
        if meta.get("pypi_license_expression"):
            candidate = [meta["pypi_license_expression"]]
            detail = "pypi.org license_expression"
        if not candidate and meta.get("pypi_license_classifiers"):
            cid, label = L.license_from_pypi_classifiers(meta["pypi_license_classifiers"])
            if cid:
                candidate = [cid]
                detail = f"pypi.org classifier '{label}'"
        if not candidate and meta.get("pypi_license_text"):
            guess = L.infer_from_license_text(meta["pypi_license_text"])
            if guess:
                candidate = [guess]
                detail = "pypi.org license text (inferred)"

    if candidate:
        cand_eval = L.evaluate_declared_licenses(candidate)
        if cand_eval["effective_category"] != L.UNKNOWN:
            return candidate, f"{detail}", detail
    return declared, source, None


# --------------------------------------------------------------------------- #
# Single package assessment
# --------------------------------------------------------------------------- #
def _assess(
    sc: SourceClient,
    eco: str,
    name: str,
    version: str,
    payload: dict[str, Any],
    policy: str,
    resolution: str,
    requested: str | None,
) -> dict[str, Any]:
    raw_deps = [str(x).strip() for x in (payload.get("licenses") or []) if str(x).strip()]

    sup = _supplemental_metadata(sc, eco, name, version)
    meta = sup["metadata"]
    errors = sup["errors"]

    deprecated = bool(payload.get("isDeprecated"))
    dep_reason = str(payload.get("deprecatedReason") or "").strip()
    if not deprecated and meta.get("npm_deprecated"):
        deprecated = True
        dep_reason = dep_reason or str(meta["npm_deprecated"])
    if not deprecated and meta.get("pypi_yanked") is True:
        deprecated = True
        dep_reason = dep_reason or str(meta.get("pypi_yanked_reason") or "yanked on PyPI")

    declared, source, resolution_note = _resolve_license(eco, raw_deps, meta)
    evaluation = L.evaluate_declared_licenses(declared)
    scored = L.score_licenses(evaluation, policy, deprecated)

    reasons = list(scored["reasons"])
    if resolution_note:
        reasons.insert(
            0,
            f"License resolved from supplemental metadata: {', '.join(declared)} ({resolution_note}); "
            f"deps.dev declared {raw_deps or 'nothing'}.",
        )
    if errors:
        reasons.append(
            f"Supplemental registry metadata was partially unavailable ({len(errors)} source error(s)) — "
            "the verdict relies on the remaining sources."
        )

    links: dict[str, str] = {}
    for link in payload.get("links") or []:
        if not isinstance(link, dict):
            continue
        label = str(link.get("label") or "").lower()
        url = link.get("url")
        if label in ("homepage", "source_repo", "documentation", "issue_tracker") and label not in links and url:
            links[label] = str(url)

    project = payload.get("projectStatus") if isinstance(payload.get("projectStatus"), dict) else {}

    return {
        "ecosystem": eco,
        "package": name,
        "version": version,
        "requested_version": requested,
        "version_resolution": resolution,  # "explicit" | "latest"
        "is_latest": bool(payload.get("isDefault")),
        "published_at": payload.get("publishedAt"),
        "deprecated": deprecated,
        "deprecated_reason": dep_reason or None,
        "project_status": project.get("status") if project else None,
        "links": links,
        "policy": policy,
        "policy_description": L.POLICY_DESCRIPTIONS[policy],
        "spdx_licenses": evaluation["spdx_licenses"],
        "selected_spdx_licenses": evaluation["selected_spdx_licenses"],
        "effective_license": evaluation["effective_license"],
        "license_expression": evaluation["expression_normalized"],
        "licenses_raw": declared,
        "licenses_declared_by_deps_dev": raw_deps,
        "license_source": source,
        "unknown_licenses": evaluation["unknown_licenses"],
        "category": evaluation["effective_category"],
        "category_description": L.CATEGORY_DESCRIPTIONS[evaluation["effective_category"]],
        "commercial_safe": scored["commercial_safe"],
        "license_risk_score": scored["license_risk_score"],
        "risk_band": scored["risk_band"],
        "obligations": scored["obligations"],
        "reasons": reasons,
        "risk_components": scored["risk_components"],
        "dual_license_elected": evaluation["dual_license_elected"],
        "supplemental": {
            "sources_fetched": sup["sources_fetched"],
            "metadata": meta,
            "errors": errors,
        },
        "evidence": {"source_urls": _source_urls(eco, name, version)},
    }


def _node_assessment(payload: dict[str, Any], policy: str) -> dict[str, Any]:
    """Light assessment for a dependency-tree node (deps.dev license list only)."""
    raw = [str(x).strip() for x in (payload.get("licenses") or []) if str(x).strip()]
    evaluation = L.evaluate_declared_licenses(raw)
    deprecated = bool(payload.get("isDeprecated"))
    scored = L.score_licenses(evaluation, policy, deprecated)
    return {
        "spdx_licenses": evaluation["spdx_licenses"],
        "effective_license": evaluation["effective_license"],
        "category": evaluation["effective_category"],
        "commercial_safe": scored["commercial_safe"],
        "license_risk_score": scored["license_risk_score"],
        "risk_band": scored["risk_band"],
        "deprecated": deprecated,
        "deprecated_reason": payload.get("deprecatedReason") or None,
        "obligations": scored["obligations"],
    }


def license_check_core(
    sc: SourceClient,
    ecosystem: str,
    package: str,
    version: str | None = None,
    policy: str = "commercial_saas",
    include_transitive: bool = False,
    max_nodes: int = MAX_TRANSITIVE_NODES,
) -> dict[str, Any]:
    eco = normalize_ecosystem(ecosystem)
    name = validate_package(eco, package)
    pol = normalize_policy(policy)
    requested = validate_version(version) if version is not None and str(version).strip() != "" else None

    if requested is not None:
        resolved, resolution = requested, "explicit"
    else:
        resolved, resolution = _latest_version(sc, eco, name), "latest"

    payload = sc.get_version(eco, name, resolved)
    if payload is None:
        if resolution == "latest":
            raise NotFoundError(f"deps.dev has no version record for {eco} package '{name}' (latest {resolved}).")
        raise NotFoundError(
            f"{eco} package '{name}' version '{resolved}' was not found in the deps.dev catalog. "
            "Check the exact spelling and version, or omit 'version' to analyze the latest release."
        )

    assessment = _assess(sc, eco, name, resolved, payload, pol, resolution, requested)

    if include_transitive:
        scan = transitive_scan_core(
            sc,
            eco,
            name,
            resolved,
            policy=pol,
            max_nodes=max_nodes,
            fail_on_lookup_error=True,
        )
        overview = {k: v for k, v in scan.items() if k not in ("nodes", "obligations", "disclaimer", "root")}
        overview["top_risky_nodes"] = scan["nodes"][:10]
        assessment["transitive"] = overview

    return assessment


# --------------------------------------------------------------------------- #
# Batch audit + CI gate
# --------------------------------------------------------------------------- #
def audit_dependencies_core(
    sc: SourceClient,
    dependencies: str,
    policy: str = "commercial_saas",
    fail_on_categories: list[str] | None = None,
    fail_on_lookup_error: bool = True,
) -> dict[str, Any]:
    pol = normalize_policy(policy)
    raw_specs = [part.strip() for part in re.split(r"[,\n\r]+", dependencies or "") if part.strip()]
    if not raw_specs:
        raise InputError("'dependencies' must contain at least one 'ecosystem:package[@version]' entry.")

    parsed: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    duplicates = 0
    for spec in raw_specs:
        eco, name, ver = parse_dependency_spec(spec)
        norm_name = name.lower() if eco == "pypi" else name
        key = (eco, norm_name, ver)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        parsed.append({"input": spec, "ecosystem": eco, "package": name, "version": ver})

    if len(parsed) > MAX_AUDIT_DEPS:
        raise InputError(
            f"Too many dependencies: {len(parsed)} unique entries (max {MAX_AUDIT_DEPS}). "
            "Split the list or use /v1/transitive-scan for a full dependency tree."
        )

    fail_cats = resolve_fail_categories(pol, fail_on_categories)

    items: list[dict[str, Any]] = []
    for entry in parsed:
        try:
            assessment = license_check_core(
                sc, entry["ecosystem"], entry["package"], entry["version"], pol, include_transitive=False
            )
            item = {"status": "ok", "input": entry["input"], **assessment}
        except NotFoundError as exc:
            item = {
                "status": "error",
                "error_type": "not_found",
                "error": str(exc),
                "input": entry["input"],
                "ecosystem": entry["ecosystem"],
                "package": entry["package"],
                "version": entry["version"],
                "category": "UNKNOWN",
                "commercial_safe": False,
                "license_risk_score": None,
                "risk_band": "unknown",
                "spdx_licenses": [],
                "effective_license": None,
                "deprecated": False,
                "obligations": [],
                "reasons": [f"Dependency could not be resolved: {exc}"],
            }
        except SourceError as exc:
            item = {
                "status": "error",
                "error_type": "upstream_error",
                "error": str(exc),
                "input": entry["input"],
                "ecosystem": entry["ecosystem"],
                "package": entry["package"],
                "version": entry["version"],
                "category": "UNKNOWN",
                "commercial_safe": False,
                "license_risk_score": None,
                "risk_band": "unknown",
                "spdx_licenses": [],
                "effective_license": None,
                "deprecated": False,
                "obligations": [],
                "reasons": [f"Upstream lookup failed: {exc}"],
            }
        items.append(item)

    # Riskiest first; lookup errors at the end (sorted by input for determinism).
    items.sort(
        key=lambda it: (
            0 if it["status"] == "ok" else 1,
            -(it["license_risk_score"] if it.get("license_risk_score") is not None else -1),
            it["input"],
        )
    )

    ok_items = [it for it in items if it["status"] == "ok"]
    error_items = [it for it in items if it["status"] != "ok"]

    by_category = {c: 0 for c in L.CATEGORIES}
    by_band = {b: 0 for b in L.RISK_BANDS}
    for it in ok_items:
        by_category[it["category"]] += 1
        by_band[it["risk_band"]] += 1

    safe_count = sum(1 for it in ok_items if it["commercial_safe"])
    unsafe_count = len(ok_items) - safe_count
    scores = [it["license_risk_score"] for it in ok_items if it.get("license_risk_score") is not None]
    worst = None
    if ok_items:
        w = ok_items[0]
        worst = {
            "input": w["input"],
            "ecosystem": w["ecosystem"],
            "package": w["package"],
            "version": w["version"],
            "category": w["category"],
            "license_risk_score": w["license_risk_score"],
        }

    summary = {
        "total": len(items),
        "ok": len(ok_items),
        "errors": len(error_items),
        "duplicates_removed": duplicates,
        "by_category": by_category,
        "by_risk_band": by_band,
        "commercial_safe_count": safe_count,
        "not_commercial_safe_count": unsafe_count,
        "deprecated_count": sum(1 for it in ok_items if it.get("deprecated")),
        "max_risk_score": max(scores) if scores else None,
        "mean_risk_score": round(sum(scores) / len(scores), 1) if scores else None,
        "worst_item": worst,
    }

    policy_violations = []
    for it in ok_items:
        if it["category"] in fail_cats:
            policy_violations.append(
                {
                    "input": it["input"],
                    "ecosystem": it["ecosystem"],
                    "package": it["package"],
                    "version": it["version"],
                    "category": it["category"],
                    "license_risk_score": it["license_risk_score"],
                    "risk_band": it["risk_band"],
                    "commercial_safe": it["commercial_safe"],
                    "spdx_licenses": it["spdx_licenses"],
                    "effective_license": it["effective_license"],
                    "obligations": it["obligations"],
                    "reasons": it["reasons"],
                }
            )

    ci_reasons: list[str] = []
    if policy_violations:
        preview = "; ".join(
            f"{v['input']} [{v['category']}: {v['effective_license'] or 'unknown'}]" for v in policy_violations[:10]
        )
        more = f" (+{len(policy_violations) - 10} more)" if len(policy_violations) > 10 else ""
        ci_reasons.append(
            f"{len(policy_violations)} of {len(ok_items)} dependencies violate policy '{pol}' "
            f"(fail_on_categories={','.join(fail_cats) or 'none'}): {preview}{more}"
        )
    if error_items and fail_on_lookup_error:
        preview = "; ".join(it["input"] for it in error_items[:10])
        more = f" (+{len(error_items) - 10} more)" if len(error_items) > 10 else ""
        ci_reasons.append(f"{len(error_items)} dependencies could not be resolved: {preview}{more}")

    ci_should_fail = bool(policy_violations) or (fail_on_lookup_error and bool(error_items))

    warnings: list[str] = []
    if duplicates:
        warnings.append(f"{duplicates} duplicate dependency entries were removed before auditing.")
    if unsafe_count and not policy_violations:
        warnings.append(
            f"{unsafe_count} dependencies are not commercially safe under '{pol}', but their categories are "
            "not in fail_on_categories — the gate passes because the caller narrowed the gate."
        )

    return {
        "policy": pol,
        "policy_description": L.POLICY_DESCRIPTIONS[pol],
        "ci_should_fail": ci_should_fail,
        "ci_exit_code": 1 if ci_should_fail else 0,
        "ci_reasons": ci_reasons,
        "ci_gate": {
            "policy": pol,
            "fail_on_categories": fail_cats,
            "fail_on_lookup_error": fail_on_lookup_error,
        },
        "summary": summary,
        "policy_violations": policy_violations,
        "items": items,
        "warnings": warnings,
    }


# --------------------------------------------------------------------------- #
# Transitive dependency scan
# --------------------------------------------------------------------------- #
_RELATION_ORDER = {"SELF": 0, "DIRECT": 1, "INDIRECT": 2}


def _findings_for_nodes(
    nodes: list[dict[str, Any]], root_category: str
) -> list[dict[str, Any]]:
    """Detect copyleft / unknown / source-available licenses and incompatibilities in a tree."""

    def pack(node: dict[str, Any]) -> dict[str, Any]:
        return {
            "name": node["name"],
            "version": node["version"],
            "relation": node["relation"],
            "category": node["category"],
            "effective_license": node.get("effective_license"),
        }

    findings: list[dict[str, Any]] = []
    groups = [
        (
            L.NETWORK_COPYLEFT,
            "NETWORK_COPYLEFT_IN_TREE",
            "high",
            "Network copyleft (AGPL/SSPL-style) dependency in the tree — network use or offering it as a "
            "service triggers a source-disclosure obligation.",
        ),
        (
            L.STRONG_COPYLEFT,
            "STRONG_COPYLEFT_IN_TREE",
            "high" if root_category == L.PERMISSIVE else "medium",
            "Strong copyleft (GPL-style) dependency in the tree — distributing the combined work requires "
            "releasing it under the same license with complete source.",
        ),
        (
            L.PROPRIETARY_SOURCE_AVAILABLE,
            "SOURCE_AVAILABLE_IN_TREE",
            "high",
            "Source-available / proprietary-restricted dependency in the tree — production or commercial "
            "use requires a license from the rights holder.",
        ),
        (
            L.WEAK_COPYLEFT,
            "WEAK_COPYLEFT_IN_TREE",
            "low",
            "Weak copyleft (LGPL/MPL/EPL) dependency in the tree — share modifications to the licensed "
            "files and keep the license notice.",
        ),
        (
            L.UNKNOWN,
            "UNKNOWN_LICENSE_IN_TREE",
            "medium",
            "Dependency with an unknown or unmapped license — legal review required.",
        ),
    ]
    for category, ftype, severity, message in groups:
        matched = [n for n in nodes if n["category"] == category and n.get("status") == "ok"]
        if matched:
            if category == L.STRONG_COPYLEFT and root_category == L.PERMISSIVE:
                message = (
                    "Copyleft dependency under a permissive root — the root is permissive, but the "
                    "copyleft obligations of these transitive dependencies attach to the combined work."
                )
            findings.append(
                {
                    "type": ftype,
                    "severity": severity,
                    "category": category,
                    "count": len(matched),
                    "message": message,
                    "nodes": [pack(n) for n in matched[:50]],
                }
            )

    deprecated = [n for n in nodes if n.get("deprecated") and n.get("status") == "ok"]
    if deprecated:
        findings.append(
            {
                "type": "DEPRECATED_DEPENDENCY",
                "severity": "low",
                "category": None,
                "count": len(deprecated),
                "message": "Deprecated / unlisted / yanked dependency in the tree — migrate to a supported release.",
                "nodes": [pack(n) for n in deprecated[:50]],
            }
        )

    lookup_errors = [n for n in nodes if n.get("status") != "ok"]
    if lookup_errors:
        findings.append(
            {
                "type": "LOOKUP_ERROR",
                "severity": "low",
                "category": None,
                "count": len(lookup_errors),
                "message": "Some dependency nodes could not be resolved at api.deps.dev — their license is unknown.",
                "nodes": [pack(n) for n in lookup_errors[:50]],
            }
        )

    # Incompatible copyleft mix: GPL-2.0-only together with GPL-3.0-only in one tree.
    ids: set[str] = set()
    gpl2_nodes: list[dict[str, Any]] = []
    gpl3_nodes: list[dict[str, Any]] = []
    for n in nodes:
        if n.get("status") != "ok":
            continue
        leaf_ids = [str(i) for i in (n.get("spdx_licenses") or [])]
        ids.update(leaf_ids)
        if any(i.startswith("GPL-2.0") and not i.endswith("-or-later") for i in leaf_ids):
            gpl2_nodes.append(n)
        if any(i.startswith("GPL-3.0-only") for i in leaf_ids):
            gpl3_nodes.append(n)
    if gpl2_nodes and gpl3_nodes:
        findings.append(
            {
                "type": "COPYLEFT_LICENSE_MIX",
                "severity": "critical",
                "category": L.STRONG_COPYLEFT,
                "count": len(gpl2_nodes) + len(gpl3_nodes),
                "message": (
                    "GPL-2.0-only and GPL-3.0-only dependencies appear in the same tree — these licenses "
                    "are mutually incompatible for a combined distribution."
                ),
                "nodes": [pack(n) for n in (gpl2_nodes + gpl3_nodes)[:50]],
            }
        )

    return findings


def _finalize_tree(
    eco: str,
    name: str,
    version: str,
    policy: str,
    max_nodes: int,
    graph_available: bool,
    total_in_graph: int,
    truncated: bool,
    nodes_out: list[dict[str, Any]],
    fail_cats: list[str],
    fail_on_lookup_error: bool,
    graph_note: str | None,
    root_assessment: dict[str, Any] | None,
) -> dict[str, Any]:
    nodes_out.sort(
        key=lambda n: (
            -(n["license_risk_score"] if n.get("license_risk_score") is not None else -1),
            _RELATION_ORDER.get(n["relation"], 3),
            n["name"],
            n["version"],
        )
    )

    by_category = {c: 0 for c in L.CATEGORIES}
    by_relation: dict[str, int] = {}
    for n in nodes_out:
        by_category[n["category"]] = by_category.get(n["category"], 0) + 1
        by_relation[n["relation"]] = by_relation.get(n["relation"], 0) + 1

    ok_nodes = [n for n in nodes_out if n["status"] == "ok"]
    err_nodes = [n for n in nodes_out if n["status"] != "ok"]

    scores = [n["license_risk_score"] for n in ok_nodes if n.get("license_risk_score") is not None]
    tree_score = max(scores) if scores else None
    tree_band = L.band_for(tree_score) if tree_score is not None else "unknown"

    worst_category = None
    if ok_nodes:
        worst_category = max(
            ok_nodes,
            key=lambda n: (L.BASE_CATEGORY_RISK[n["category"]], L.RISK_RANK[n["category"]]),
        )["category"]

    root_node = next((n for n in nodes_out if n["relation"] == "SELF"), None)
    root_category = root_node["category"] if root_node else (worst_category or L.UNKNOWN)

    findings = _findings_for_nodes(nodes_out, root_category)
    transitive_conflict = any(f["severity"] in ("high", "critical") for f in findings)

    violations = [
        {
            "name": n["name"],
            "version": n["version"],
            "relation": n["relation"],
            "category": n["category"],
            "license_risk_score": n["license_risk_score"],
            "effective_license": n.get("effective_license"),
            "spdx_licenses": n.get("spdx_licenses") or [],
            "commercial_safe": n["commercial_safe"],
        }
        for n in ok_nodes
        if n["category"] in fail_cats
    ]

    ci_reasons: list[str] = []
    if violations:
        preview = "; ".join(
            f"{v['name']}@{v['version']} [{v['category']}: {v['effective_license'] or 'unknown'}]"
            for v in violations[:10]
        )
        more = f" (+{len(violations) - 10} more)" if len(violations) > 10 else ""
        ci_reasons.append(
            f"{len(violations)} of {len(nodes_out)} scanned nodes violate policy '{policy}' "
            f"(fail_on_categories={','.join(fail_cats) or 'none'}): {preview}{more}"
        )
    if err_nodes and fail_on_lookup_error:
        preview = "; ".join(f"{n['name']}@{n['version']}" for n in err_nodes[:10])
        more = f" (+{len(err_nodes) - 10} more)" if len(err_nodes) > 10 else ""
        ci_reasons.append(f"{len(err_nodes)} dependency license lookups failed: {preview}{more}")

    ci_should_fail = bool(violations) or (fail_on_lookup_error and bool(err_nodes))

    # Aggregate obligations across the tree (deduplicated, order preserved).
    obligations: list[str] = []
    seen_ob: set[str] = set()
    for n in nodes_out:
        for ob in n.get("_obligations") or []:
            if ob not in seen_ob:
                seen_ob.add(ob)
                obligations.append(ob)
    for n in nodes_out:
        n.pop("_obligations", None)

    copyleft_nodes = by_category.get(L.STRONG_COPYLEFT, 0) + by_category.get(L.NETWORK_COPYLEFT, 0)
    commercial_safe_tree = (not err_nodes) and all(n["commercial_safe"] for n in ok_nodes)

    summary = {
        "by_category": by_category,
        "by_relation": by_relation,
        "copyleft_nodes": copyleft_nodes,
        "strong_copyleft_nodes": by_category.get(L.STRONG_COPYLEFT, 0),
        "network_copyleft_nodes": by_category.get(L.NETWORK_COPYLEFT, 0),
        "weak_copyleft_nodes": by_category.get(L.WEAK_COPYLEFT, 0),
        "proprietary_source_available_nodes": by_category.get(L.PROPRIETARY_SOURCE_AVAILABLE, 0),
        "unknown_license_nodes": by_category.get(L.UNKNOWN, 0) - len(err_nodes) if err_nodes else by_category.get(L.UNKNOWN, 0),
        "deprecated_nodes": sum(1 for n in ok_nodes if n.get("deprecated")),
        "lookup_errors": len(err_nodes),
        "commercial_safe_nodes": sum(1 for n in ok_nodes if n["commercial_safe"]),
        "not_commercial_safe_nodes": sum(1 for n in ok_nodes if not n["commercial_safe"]),
        "max_node_risk_score": tree_score,
        "mean_node_risk_score": round(sum(scores) / len(scores), 1) if scores else None,
        "findings_count": len(findings),
    }

    result: dict[str, Any] = {
        "ecosystem": eco,
        "package": name,
        "version": version,
        "policy": policy,
        "policy_description": L.POLICY_DESCRIPTIONS[policy],
        "graph_available": graph_available,
        "graph_source": "api.deps.dev :dependencies" if graph_available else None,
        "total_nodes_in_graph": total_in_graph,
        "nodes_scanned": len(nodes_out),
        "max_nodes": max_nodes,
        "truncated": truncated,
        "tree_risk_score": tree_score,
        "tree_risk_band": tree_band,
        "worst_category": worst_category,
        "commercial_safe": commercial_safe_tree,
        "transitive_license_conflict": transitive_conflict,
        "findings": findings,
        "summary": summary,
        "obligations": obligations,
        "violations": violations,
        "ci_should_fail": ci_should_fail,
        "ci_exit_code": 1 if ci_should_fail else 0,
        "ci_reasons": ci_reasons,
        "ci_gate": {
            "policy": policy,
            "fail_on_categories": fail_cats,
            "fail_on_lookup_error": fail_on_lookup_error,
        },
        "nodes": nodes_out,
        "evidence": {
            "source_urls": (
                [deps_graph_url(eco, name, version), deps_version_url(eco, name, version), deps_package_url(eco, name)]
            )
        },
    }
    if graph_note:
        result["graph_note"] = graph_note
    if root_assessment is not None:
        result["root"] = {
            k: root_assessment[k]
            for k in (
                "ecosystem",
                "package",
                "version",
                "category",
                "license_risk_score",
                "risk_band",
                "commercial_safe",
                "spdx_licenses",
                "effective_license",
                "deprecated",
            )
        }
    return result


def transitive_scan_core(
    sc: SourceClient,
    ecosystem: str,
    package: str,
    version: str | None = None,
    policy: str = "commercial_saas",
    max_nodes: int = MAX_TRANSITIVE_NODES,
    fail_on_categories: list[str] | None = None,
    fail_on_lookup_error: bool = True,
) -> dict[str, Any]:
    eco = normalize_ecosystem(ecosystem)
    name = validate_package(eco, package)
    pol = normalize_policy(policy)
    requested = validate_version(version) if version is not None and str(version).strip() != "" else None
    if max_nodes < 1 or max_nodes > MAX_TRANSITIVE_NODES:
        raise InputError(f"max_nodes must be between 1 and {MAX_TRANSITIVE_NODES}.")

    if requested is not None:
        resolved, resolution = requested, "explicit"
    else:
        resolved, resolution = _latest_version(sc, eco, name), "latest"

    payload = sc.get_version(eco, name, resolved)
    if payload is None:
        if resolution == "latest":
            raise NotFoundError(f"deps.dev has no version record for {eco} package '{name}' (latest {resolved}).")
        raise NotFoundError(
            f"{eco} package '{name}' version '{resolved}' was not found in the deps.dev catalog."
        )

    root_assessment = _assess(sc, eco, name, resolved, payload, pol, resolution, requested)
    fail_cats = resolve_fail_categories(pol, fail_on_categories)

    root_node = {
        "name": name,
        "version": resolved,
        "relation": "SELF",
        "system": eco,
        "status": "ok",
        "category": root_assessment["category"],
        "license_risk_score": root_assessment["license_risk_score"],
        "risk_band": root_assessment["risk_band"],
        "commercial_safe": root_assessment["commercial_safe"],
        "spdx_licenses": root_assessment["spdx_licenses"],
        "effective_license": root_assessment["effective_license"],
        "deprecated": root_assessment["deprecated"],
        "lookup_error": False,
        "_obligations": root_assessment["obligations"],
    }

    graph = sc.get_dependencies(eco, name, resolved)
    if graph is None:
        note = (
            "api.deps.dev does not publish a dependency graph for this package (graphs are available "
            "for npm and PyPI packages). Only the root package was assessed."
        )
        result = _finalize_tree(
            eco,
            name,
            resolved,
            pol,
            max_nodes,
            graph_available=False,
            total_in_graph=1,
            truncated=False,
            nodes_out=[root_node],
            fail_cats=fail_cats,
            fail_on_lookup_error=fail_on_lookup_error,
            graph_note=note,
            root_assessment=root_assessment,
        )
        result["version_resolution"] = resolution
        result["requested_version"] = requested
        result["disclaimer"] = DISCLAIMER
        return result

    raw_nodes = [n for n in (graph.get("nodes") or []) if isinstance(n, dict)]
    ordered = sorted(raw_nodes, key=lambda n: _RELATION_ORDER.get(str(n.get("relation") or "").upper(), 3))
    has_self = any(
        str(n.get("relation") or "").upper() == "SELF" and ((n.get("versionKey") or {}).get("name") == name)
        for n in ordered
    )
    if not has_self:
        ordered.insert(
            0,
            {"versionKey": {"system": eco, "name": name, "version": resolved}, "relation": "SELF"},
        )
    total_in_graph = len(ordered)
    truncated = total_in_graph > max_nodes
    selected = ordered[:max_nodes]

    targets: list[tuple[str, str, str, str]] = []
    for n in selected:
        vk = n.get("versionKey") if isinstance(n.get("versionKey"), dict) else {}
        nm = str(vk.get("name") or "").strip()
        vr = str(vk.get("version") or "").strip()
        rel = str(n.get("relation") or "INDIRECT").upper()
        if rel not in ("SELF", "DIRECT", "INDIRECT"):
            rel = "INDIRECT"
        sys_eco = str(vk.get("system") or "").lower()
        if sys_eco not in ECOSYSTEMS:
            sys_eco = eco
        targets.append((sys_eco, nm, vr, rel))

    def work(target: tuple[str, str, str, str]) -> tuple[dict[str, Any] | None, str | None]:
        s, nm, vr, _ = target
        if not nm or not vr:
            return None, "deps.dev returned an incomplete node record"
        try:
            return sc.get_version(s, nm, vr), None
        except SourceError as exc:
            return None, str(exc)

    with ThreadPoolExecutor(max_workers=NODE_LOOKUP_WORKERS) as pool:
        lookups = list(pool.map(work, targets))

    nodes_out: list[dict[str, Any]] = []
    for (s, nm, vr, rel), (node_payload, err) in zip(targets, lookups):
        if node_payload is None:
            nodes_out.append(
                {
                    "name": nm or "(unknown)",
                    "version": vr or "",
                    "relation": rel,
                    "system": s,
                    "status": "error",
                    "category": L.UNKNOWN,
                    "license_risk_score": None,
                    "risk_band": "unknown",
                    "commercial_safe": False,
                    "spdx_licenses": [],
                    "effective_license": None,
                    "deprecated": False,
                    "lookup_error": True,
                    "error": err or "not found in the deps.dev catalog",
                    "_obligations": [],
                }
            )
            continue
        na = _node_assessment(node_payload, pol)
        nodes_out.append(
            {
                "name": nm,
                "version": vr,
                "relation": rel,
                "system": s,
                "status": "ok",
                "category": na["category"],
                "license_risk_score": na["license_risk_score"],
                "risk_band": na["risk_band"],
                "commercial_safe": na["commercial_safe"],
                "spdx_licenses": na["spdx_licenses"],
                "effective_license": na["effective_license"],
                "deprecated": na["deprecated"],
                "lookup_error": False,
                "_obligations": na["obligations"],
            }
        )

    graph_note = None
    if truncated:
        graph_note = (
            f"Dependency graph has {total_in_graph} nodes; only the first {max_nodes} (SELF, then DIRECT, "
            "then INDIRECT) were scanned."
        )

    result = _finalize_tree(
        eco,
        name,
        resolved,
        pol,
        max_nodes,
        graph_available=True,
        total_in_graph=total_in_graph,
        truncated=truncated,
        nodes_out=nodes_out,
        fail_cats=fail_cats,
        fail_on_lookup_error=fail_on_lookup_error,
        graph_note=graph_note,
        root_assessment=root_assessment,
    )
    result["version_resolution"] = resolution
    result["requested_version"] = requested
    result["disclaimer"] = DISCLAIMER
    return result
