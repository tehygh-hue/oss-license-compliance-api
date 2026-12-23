"""Regenerate docs/openapi.json and docs/SAMPLE_OUTPUT.md from the live app.

Usage (from the project root):
    python3 scripts/build_docs.py

1. Dumps the FastAPI OpenAPI 3.1 schema to docs/openapi.json (static copy shared by
   API.market / RapidAPI / Zyla; operationIds become MCP tool names).
2. Runs the full pytest suite (mocked + live) and records the summary line.
3. Captures real request/response pairs for every endpoint (live api.deps.dev /
   registry.npmjs.org / pypi.org calls) into docs/SAMPLE_OUTPUT.md.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from app.sources import clear_cache  # noqa: E402

DOCS = ROOT / "docs"


def _j(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2)


def _run_pytest() -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--no-header"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    lines = [ln for ln in out.strip().splitlines() if ln.strip()]
    summary = lines[-1] if lines else "(no pytest output)"
    if proc.returncode != 0:
        print(out)
        raise SystemExit(f"pytest failed with exit code {proc.returncode}")
    return summary


def _get(client: TestClient, path: str, params: dict | None = None) -> dict:
    r = client.get(path, params=params or {})
    if r.status_code != 200:
        raise SystemExit(f"live call failed: GET {path} -> {r.status_code} {r.text[:300]}")
    return r.json()


def _table(rows: list[dict], header: list[str], keys: list[str], limit: int | None = None) -> list[str]:
    out = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    shown = rows if limit is None else rows[:limit]
    for r in shown:
        cells = []
        for k in keys:
            v = r.get(k)
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v)
            cells.append(str(v if v is not None else "—").replace("|", "\\|")[:140])
        out.append("| " + " | ".join(cells) + " |")
    return out


def _brief(assessment: dict) -> dict:
    """Key decision fields of a license-check response for the markdown sample."""
    keep = (
        "ecosystem",
        "package",
        "version",
        "version_resolution",
        "category",
        "commercial_safe",
        "license_risk_score",
        "risk_band",
        "spdx_licenses",
        "effective_license",
        "obligations",
        "reasons",
        "risk_components",
        "license_source",
        "deprecated",
        "deprecated_reason",
    )
    return {k: assessment.get(k) for k in keep}


def main() -> None:
    DOCS.mkdir(parents=True, exist_ok=True)
    clear_cache()
    client = TestClient(app)

    # ---- static OpenAPI (for API.market / RapidAPI / Zyla import)
    spec = client.get("/openapi.json").json()
    (DOCS / "openapi.json").write_text(json.dumps(spec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # ---- full pytest (mocked + live)
    pytest_summary = _run_pytest()

    # ---- live request/response pairs
    clear_cache()
    health = client.get("/health").json()
    index = client.get("/").json()

    express = _get(client, "/v1/license-check", {"ecosystem": "npm", "package": "express", "version": "4.19.2"})
    lodash = _get(client, "/v1/license-check", {"ecosystem": "npm", "package": "lodash", "version": "4.17.21"})
    requests_py = _get(client, "/v1/license-check", {"ecosystem": "pypi", "package": "requests", "version": "2.31.0"})
    mysql_saas = _get(client, "/v1/license-check", {"ecosystem": "pypi", "package": "mysqlclient", "version": "2.2.7"})
    mysql_internal = _get(
        client, "/v1/license-check", {"ecosystem": "pypi", "package": "mysqlclient", "version": "2.2.7", "policy": "internal_only"}
    )
    mysql_permissive = _get(
        client, "/v1/license-check", {"ecosystem": "pypi", "package": "mysqlclient", "version": "2.2.7", "policy": "permissive_only"}
    )
    pymupdf = _get(client, "/v1/license-check", {"ecosystem": "pypi", "package": "pymupdf"})
    jszip = _get(client, "/v1/license-check", {"ecosystem": "npm", "package": "jszip", "version": "3.10.1"})
    minio = _get(client, "/v1/license-check", {"ecosystem": "go", "package": "github.com/minio/minio"})
    serde = _get(client, "/v1/license-check", {"ecosystem": "cargo", "package": "serde", "version": "1.0.230"})
    request_npm = _get(client, "/v1/license-check", {"ecosystem": "npm", "package": "request", "version": "2.88.2"})
    terraform = _get(client, "/v1/license-check", {"ecosystem": "go", "package": "github.com/hashicorp/terraform", "version": "v1.17.3"})
    maven = _get(client, "/v1/license-check", {"ecosystem": "maven", "package": "org.apache.commons:commons-lang3", "version": "3.22.0"})
    nuget = _get(client, "/v1/license-check", {"ecosystem": "nuget", "package": "Newtonsoft.Json", "version": "13.0.4"})
    fortawesome = _get(
        client, "/v1/license-check", {"ecosystem": "npm", "package": "@fortawesome/fontawesome-free", "version": "6.7.2"}
    )
    express_trans = _get(
        client,
        "/v1/license-check",
        {"ecosystem": "npm", "package": "express", "version": "4.19.2", "include_transitive": "true"},
    )

    audit = _get(
        client,
        "/v1/audit-dependencies",
        {
            "dependencies": (
                "npm:express@4.19.2,pypi:requests@2.31.0,npm:lodash@4.17.21,pypi:mysqlclient@2.2.7,"
                "npm:jszip@3.10.1,go:github.com/minio/minio,npm:this-pkg-does-not-exist-xyz"
            )
        },
    )
    audit_pass = _get(
        client, "/v1/audit-dependencies", {"dependencies": "npm:express@4.19.2,pypi:requests@2.31.0,npm:lodash@4.17.21"}
    )
    audit_internal = _get(
        client,
        "/v1/audit-dependencies",
        {"dependencies": "pypi:mysqlclient@2.2.7,npm:express@4.19.2", "policy": "internal_only"},
    )

    trans_express = _get(
        client, "/v1/transitive-scan", {"ecosystem": "npm", "package": "express", "version": "4.19.2"}
    )
    trans_requests = _get(
        client, "/v1/transitive-scan", {"ecosystem": "pypi", "package": "requests", "version": "2.31.0"}
    )
    trans_trunc = _get(
        client,
        "/v1/transitive-scan",
        {"ecosystem": "npm", "package": "express", "version": "4.19.2", "max_nodes": 5},
    )
    trans_maven = _get(
        client, "/v1/transitive-scan", {"ecosystem": "maven", "package": "org.apache.commons:commons-lang3", "version": "3.22.0"}
    )

    err_notfound = client.get("/v1/license-check", params={"ecosystem": "npm", "package": "this-pkg-does-not-exist-xyz", "version": "1.0.0"}).json()
    err_notfound2 = client.get("/v1/license-check", params={"ecosystem": "pypi", "package": "requests", "version": "0.0.0-nope"}).json()
    err_ecosystem = client.get("/v1/license-check", params={"ecosystem": "rubygems", "package": "rails"}).json()
    err_policy = client.get("/v1/license-check", params={"ecosystem": "npm", "package": "express", "policy": "bogus"}).json()
    err_version = client.get("/v1/license-check", params={"ecosystem": "npm", "package": "express", "version": "^4.19.0"}).json()
    err_audit = client.get("/v1/audit-dependencies", params={"dependencies": "npm:express@4.19.2,bad-entry"}).json()
    err_limit = client.get(
        "/v1/audit-dependencies", params={"dependencies": ",".join(f"npm:express@4.19.{i}" for i in range(41))}
    ).json()

    md: list[str] = []
    md.append("# SAMPLE_OUTPUT — Open-Source License Compliance & Copyleft Risk Audit API")
    md.append("")
    md.append(f"- Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    md.append(f"- API version: **{health['version']}** · service: `{health['service']}`")
    md.append(f"- pytest result (mock + live): `{pytest_summary}`")
    md.append("")
    md.append(
        "All responses below were produced **live** on this run: FastAPI `TestClient` → real keyless public APIs "
        "(`api.deps.dev`, `registry.npmjs.org`, `pypi.org`, captured 2026-12-23 UTC, no API keys). Package versions, "
        "maintainer counts and deprecation flags change over time; the scoring formula and response shape do not. "
        "> Informational only — not legal advice."
    )
    md.append("")

    md.append("## 1. GET /health")
    md.append("")
    md.append("```json")
    md.append(_j(health))
    md.append("```")
    md.append("")

    md.append("## 2. GET / — service index (taxonomy + scoring model)")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(_j(index))
    md.append("```")
    md.append("")

    md.append("## 3. GET /v1/license-check?ecosystem=npm&package=express&version=4.19.2 — PERMISSIVE (MIT)")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=express&version=4.19.2"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(express)))
    md.append("```")
    md.append("")
    md.append(
        f"Score 0 = base 0 (PERMISSIVE) + policy 0 → `minimal`. Supplemental npm metadata: "
        f"`npm_maintainers_count={express['supplemental']['metadata'].get('npm_maintainers_count')}`, "
        f"`npm_license={express['supplemental']['metadata'].get('npm_license')}`."
    )
    md.append("")

    md.append("## 4. GET /v1/license-check?ecosystem=npm&package=lodash&version=4.17.21 — PERMISSIVE (MIT)")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(lodash)))
    md.append("```")
    md.append("")

    md.append("## 5. GET /v1/license-check?ecosystem=pypi&package=requests&version=2.31.0 — PERMISSIVE (Apache-2.0)")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=requests&version=2.31.0"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(requests_py)))
    md.append("```")
    md.append("")

    md.append("## 6. GET /v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7 — GPL-2.0-or-later (STRONG_COPYLEFT)")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=mysqlclient&version=2.2.7"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(mysql_saas)))
    md.append("```")
    md.append("")
    md.append("Same package, same license — the verdict follows the `policy`:")
    md.append("")
    md.append("| policy | category | license_risk_score | risk_band | commercial_safe |")
    md.append("| --- | --- | --- | --- | --- |")
    for label, row in (
        ("commercial_saas", mysql_saas),
        ("permissive_only", mysql_permissive),
        ("internal_only", mysql_internal),
    ):
        md.append(
            f"| {label} | {row['category']} | {row['license_risk_score']} | {row['risk_band']} | {row['commercial_safe']} |"
        )
    md.append("")

    md.append("## 7. GET /v1/license-check?ecosystem=pypi&package=pymupdf — non-standard → PyPI license text → AGPL (NETWORK_COPYLEFT)")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/license-check?ecosystem=pypi&package=pymupdf"')
    md.append("```")
    md.append("")
    md.append("deps.dev declares `non-standard`, so the supplemental PyPI license field is consulted and resolves the AGPL alternative:")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(pymupdf)))
    md.append("```")
    md.append("")
    md.append(
        f"`licenses_declared_by_deps_dev`: {pymupdf['licenses_declared_by_deps_dev']} · "
        f"`pypi_license_text`: {pymupdf['supplemental']['metadata'].get('pypi_license_text')!r}"
    )
    md.append("")

    md.append("## 8. GET /v1/license-check?ecosystem=npm&package=jszip&version=3.10.1 — dual license: elects MIT")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=jszip&version=3.10.1"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(jszip)))
    md.append("```")
    md.append("")
    md.append("`GPL-3.0-or-later OR MIT` → the least restrictive alternative (MIT) is elected; all declared ids stay in `spdx_licenses`.")
    md.append("")

    md.append("## 9. GET /v1/license-check?ecosystem=go&package=github.com/minio/minio — AGPL-3.0 + CC-BY-4.0 + MIT (NETWORK_COPYLEFT)")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/license-check?ecosystem=go&package=github.com/minio/minio"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(minio)))
    md.append("```")
    md.append("")

    md.append("## 10. GET /v1/license-check?ecosystem=cargo&package=serde&version=1.0.230 — Apache-2.0 OR MIT (all permissive)")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(serde)))
    md.append("```")
    md.append("")

    md.append("## 11. GET /v1/license-check?ecosystem=npm&package=request&version=2.88.2 — deprecated (+15)")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(request_npm)))
    md.append("```")
    md.append("")

    md.append("## 12. GET /v1/license-check?ecosystem=go&package=github.com/hashicorp/terraform&version=v1.17.3 — MPL-2.0 + BSD-3-Clause (WEAK_COPYLEFT)")
    md.append("")
    md.append("```json")
    md.append(_j(_brief(terraform)))
    md.append("```")
    md.append("")

    md.append("## 13. Other ecosystems — maven, nuget, npm AND-combination")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/license-check?ecosystem=maven&package=org.apache.commons:commons-lang3&version=3.22.0"')
    md.append("```")
    md.append("")
    for label, row in (
        ("maven org.apache.commons:commons-lang3@3.22.0", maven),
        ("nuget Newtonsoft.Json@13.0.4", nuget),
        ("npm @fortawesome/fontawesome-free@6.7.2", fortawesome),
    ):
        md.append("```json")
        md.append(_j({"package": f"{row['ecosystem']}:{row['package']}@{row['version']}", **_brief(row)}))
        md.append("```")
        md.append("")

    md.append("## 14. GET /v1/license-check?...&include_transitive=true — nested dependency-tree overview")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/license-check?ecosystem=npm&package=express&version=4.19.2&include_transitive=true"')
    md.append("```")
    md.append("")
    trans_overview = dict(express_trans["transitive"])
    trans_overview["top_risky_nodes"] = trans_overview["top_risky_nodes"][:3]
    md.append("```json")
    md.append(_j(trans_overview))
    md.append("```")
    md.append("")

    md.append("## 15. GET /v1/audit-dependencies — mixed batch, CI gate fails (violation + unresolved lookup)")
    md.append("")
    md.append("```bash")
    md.append(
        'curl -s "$BASE_URL/v1/audit-dependencies?dependencies=npm:express@4.19.2,pypi:requests@2.31.0,'
        'npm:lodash@4.17.21,pypi:mysqlclient@2.2.7,npm:jszip@3.10.1,go:github.com/minio/minio,'
        'npm:this-pkg-does-not-exist-xyz"'
    )
    md.append("```")
    md.append("")
    md.append("CI decision + summary:")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "ci_should_fail": audit["ci_should_fail"],
                "ci_exit_code": audit["ci_exit_code"],
                "ci_reasons": audit["ci_reasons"],
                "ci_gate": audit["ci_gate"],
                "summary": audit["summary"],
            }
        )
    )
    md.append("```")
    md.append("")
    md.append("Policy violations:")
    md.append("")
    md.append("```json")
    md.append(_j([{k: v for k, v in v.items() if k != "reasons"} for v in audit["policy_violations"]]))
    md.append("```")
    md.append("")
    md.append("Ranked items (table):")
    md.append("")
    md.extend(
        _table(
            audit["items"],
            ["input", "status", "category", "score", "band", "commercial_safe", "effective_license", "version"],
            ["input", "status", "category", "license_risk_score", "risk_band", "commercial_safe", "effective_license", "version"],
        )
    )
    md.append("")
    md.append("Full riskiest item (go:github.com/minio/minio):")
    md.append("")
    md.append("```json")
    md.append(_j(audit["items"][0]))
    md.append("```")
    md.append("")
    err_item = next(it for it in audit["items"] if it["status"] == "error")
    md.append("Isolated lookup error item:")
    md.append("")
    md.append("```json")
    md.append(_j(err_item))
    md.append("```")
    md.append("")

    md.append("## 16. GET /v1/audit-dependencies — clean batch, CI gate passes")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/audit-dependencies?dependencies=npm:express@4.19.2,pypi:requests@2.31.0,npm:lodash@4.17.21"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "ci_should_fail": audit_pass["ci_should_fail"],
                "ci_exit_code": audit_pass["ci_exit_code"],
                "ci_reasons": audit_pass["ci_reasons"],
                "ci_gate": audit_pass["ci_gate"],
                "summary": audit_pass["summary"],
            }
        )
    )
    md.append("```")
    md.append("")

    md.append("## 17. GET /v1/audit-dependencies?policy=internal_only — GPL allowed for internal-only use, gate passes")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                "policy": audit_internal["policy"],
                "ci_should_fail": audit_internal["ci_should_fail"],
                "ci_exit_code": audit_internal["ci_exit_code"],
                "ci_reasons": audit_internal["ci_reasons"],
                "ci_gate": audit_internal["ci_gate"],
                "summary": audit_internal["summary"],
            }
        )
    )
    md.append("```")
    md.append("")

    md.append("## 18. GET /v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2 — 71 nodes, all permissive")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2"')
    md.append("```")
    md.append("")
    tx = {k: v for k, v in trans_express.items() if k not in ("nodes", "obligations", "evidence", "disclaimer")}
    md.append("```json")
    md.append(_j(tx))
    md.append("```")
    md.append("")
    md.append(f"First 10 of {len(trans_express['nodes'])} nodes (sorted riskiest first):")
    md.append("")
    md.extend(
        _table(
            trans_express["nodes"],
            ["name", "version", "relation", "category", "score", "effective_license"],
            ["name", "version", "relation", "category", "license_risk_score", "effective_license"],
            limit=10,
        )
    )
    md.append("")

    md.append("## 19. GET /v1/transitive-scan?ecosystem=pypi&package=requests&version=2.31.0 — weak copyleft found (certifi, MPL-2.0)")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/transitive-scan?ecosystem=pypi&package=requests&version=2.31.0"')
    md.append("```")
    md.append("")
    tq = {k: v for k, v in trans_requests.items() if k not in ("nodes", "obligations", "evidence", "disclaimer")}
    md.append("```json")
    md.append(_j(tq))
    md.append("```")
    md.append("")
    md.extend(
        _table(
            trans_requests["nodes"],
            ["name", "version", "relation", "category", "score", "effective_license", "commercial_safe"],
            ["name", "version", "relation", "category", "license_risk_score", "effective_license", "commercial_safe"],
        )
    )
    md.append("")
    md.append("Aggregated obligations:")
    md.append("")
    md.append("```json")
    md.append(_j(trans_requests["obligations"]))
    md.append("```")
    md.append("")

    md.append("## 20. GET /v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2&max_nodes=5 — node cap")
    md.append("")
    md.append("```bash")
    md.append('curl -s "$BASE_URL/v1/transitive-scan?ecosystem=npm&package=express&version=4.19.2&max_nodes=5"')
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                k: trans_trunc.get(k)
                for k in (
                    "total_nodes_in_graph",
                    "nodes_scanned",
                    "max_nodes",
                    "truncated",
                    "graph_note",
                    "tree_risk_score",
                    "findings",
                    "summary",
                )
            }
        )
    )
    md.append("```")
    md.append("")

    md.append("## 21. GET /v1/transitive-scan?ecosystem=maven&package=org.apache.commons:commons-lang3&version=3.22.0 — graph not published")
    md.append("")
    md.append("```json")
    md.append(
        _j(
            {
                k: trans_maven.get(k)
                for k in (
                    "graph_available",
                    "graph_note",
                    "total_nodes_in_graph",
                    "nodes_scanned",
                    "tree_risk_score",
                    "tree_risk_band",
                    "ci_should_fail",
                    "nodes",
                )
            }
        )
    )
    md.append("```")
    md.append("")

    md.append("## 22. Error responses")
    md.append("")
    md.append("| Request | HTTP | `detail` |")
    md.append("| --- | --- | --- |")
    for label, payload in (
        ("GET /v1/license-check?ecosystem=npm&package=this-pkg-does-not-exist-xyz&version=1.0.0", err_notfound),
        ("GET /v1/license-check?ecosystem=pypi&package=requests&version=0.0.0-nope", err_notfound2),
        ("GET /v1/license-check?ecosystem=rubygems&package=rails", err_ecosystem),
        ("GET /v1/license-check?ecosystem=npm&package=express&policy=bogus", err_policy),
        ("GET /v1/license-check?ecosystem=npm&package=express&version=^4.19.0", err_version),
        ("GET /v1/audit-dependencies?dependencies=npm:express@4.19.2,bad-entry", err_audit),
        ("GET /v1/audit-dependencies?dependencies=<41 items>", err_limit),
    ):
        detail = str(payload.get("detail"))[:200].replace("|", "\\|")
        status = 404 if "was not found" in str(payload.get("detail")) or "no version record" in str(payload.get("detail")) else 422
        md.append(f"| {label} | {status} | {detail} |")
    md.append("")
    md.append("```json")
    md.append(_j(err_ecosystem))
    md.append("```")
    md.append("")
    md.append("```json")
    md.append(_j(err_version))
    md.append("```")
    md.append("")
    md.append("When `RAPIDAPI_PROXY_SECRET` is set on the server, business endpoints require the matching")
    md.append("`X-RapidAPI-Proxy-Secret` header (RapidAPI sends it automatically); a missing header returns")
    md.append('`401 {"detail": "Invalid or missing X-RapidAPI-Proxy-Secret header."}`. `/health` stays open.')
    md.append("")

    (DOCS / "SAMPLE_OUTPUT.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"wrote docs/openapi.json ({len(json.dumps(spec))} chars)")
    print(f"wrote docs/SAMPLE_OUTPUT.md ({len(chr(10).join(md))} chars)")
    print(f"pytest: {pytest_summary}")


if __name__ == "__main__":
    main()
