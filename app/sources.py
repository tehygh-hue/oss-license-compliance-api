"""Upstream clients for the keyless public data sources — fetch + in-process TTL cache.

Primary source (one API for all six ecosystems):

  * GET https://api.deps.dev/v3/systems/{system}/packages/{pkg}
        -> {"packageKey": {...}, "versions": [{"versionKey": {...}, "publishedAt": "...",
                                                 "isDefault": bool, "isDeprecated": bool, "deprecatedReason": "..."}, ...]}
  * GET https://api.deps.dev/v3/systems/{system}/packages/{pkg}/versions/{version}
        -> {"versionKey", "publishedAt", "isDefault", "isDeprecated", "deprecatedReason",
            "licenses": ["MIT"], "links": [...], "projectStatus": {...}, "advisoryKeys": [...]}
  * GET https://api.deps.dev/v3/systems/{system}/packages/{pkg}/versions/{version}:dependencies
        -> {"nodes": [{"versionKey": {...}, "relation": "SELF" | "DIRECT" | "INDIRECT", ...}], "edges": [...]}

Supplemental sources (license / deprecated / maintainer metadata):

  * GET https://registry.npmjs.org/{pkg}/{version}      (npm: license, deprecated, maintainers)
  * GET https://pypi.org/pypi/{pkg}/{version}/json      (PyPI: license, license_expression, classifiers, yanked)

No API key, no login, no scraping. Nothing is stored; responses are cached in-process for a
short TTL (default 300 s) so repeated audits stay fast. A 404 is cached as ``None`` so an
unknown package does not hammer the upstream.
"""

from __future__ import annotations

import os
import threading
import time
import urllib.parse
from typing import Any

import httpx

USER_AGENT = "oss-license-compliance-api/1.0 (+https://api.market)"
DEPS_BASE = "https://api.deps.dev/v3"
NPM_BASE = "https://registry.npmjs.org"
PYPI_BASE = "https://pypi.org/pypi"

#: ecosystem slug used by the API -> deps.dev system name
SYSTEM_MAP = {
    "npm": "NPM",
    "pypi": "PYPI",
    "go": "GO",
    "maven": "MAVEN",
    "cargo": "CARGO",
    "nuget": "NUGET",
}

_MISSING = object()


class SourceError(Exception):
    """An upstream (deps.dev / npm registry / PyPI) call failed or returned an unusable body."""


class TTLCache:
    """Tiny thread-safe in-process cache with per-entry expiry."""

    def __init__(self) -> None:
        self._data: dict[Any, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    def get(self, key: Any) -> Any:
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return _MISSING
            expires_at, value = item
            if expires_at <= time.monotonic():
                self._data.pop(key, None)
                return _MISSING
            return value

    def set(self, key: Any, value: Any, ttl: float) -> None:
        if ttl <= 0:
            return
        with self._lock:
            self._data[key] = (time.monotonic() + ttl, value)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


_CACHE = TTLCache()


def clear_cache() -> None:
    _CACHE.clear()


def _q(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def deps_package_url(ecosystem: str, name: str) -> str:
    return f"{DEPS_BASE}/systems/{ecosystem}/packages/{_q(name)}"


def deps_version_url(ecosystem: str, name: str, version: str) -> str:
    return f"{deps_package_url(ecosystem, name)}/versions/{_q(version)}"


def deps_graph_url(ecosystem: str, name: str, version: str) -> str:
    return f"{deps_version_url(ecosystem, name, version)}:dependencies"


def npm_version_url(name: str, version: str) -> str:
    return f"{NPM_BASE}/{_q(name)}/{_q(version)}"


def pypi_version_url(name: str, version: str) -> str:
    return f"{PYPI_BASE}/{_q(name)}/{_q(version)}/json"


def _short_error(resp: httpx.Response) -> str:
    try:
        body = resp.json()
        if isinstance(body, dict):
            return str(body.get("message") or body.get("error") or body.get("detail") or body)[:300]
        return str(body)[:300]
    except ValueError:
        return (resp.text or "").strip()[:300]


class SourceClient:
    """httpx-backed client for deps.dev + npm registry + PyPI JSON."""

    def __init__(self, http: httpx.Client, cache: TTLCache | None = None) -> None:
        self.http = http
        self.cache = cache if cache is not None else _CACHE
        self._lock = threading.Lock()
        self.requests = 0  # upstream HTTP calls actually sent (2xx/4xx/5xx responses)
        self.cache_hits = 0
        self.errors = 0
        self.retries = 0
        self.not_found = 0

    # ------------------------------------------------------------------ #
    # internal: GET JSON with retry/backoff on 429/5xx; 404 -> None
    # ------------------------------------------------------------------ #
    def _get_json(self, url: str, *, source: str, accept_404: bool = True) -> dict[str, Any] | None:
        attempts = 3
        last_error = ""
        for attempt in range(1, attempts + 1):
            try:
                resp = self.http.get(url)
            except httpx.HTTPError as exc:
                with self._lock:
                    self.errors += 1
                last_error = f"{exc.__class__.__name__}: {exc}"
                if attempt < attempts:
                    with self._lock:
                        self.retries += 1
                    time.sleep(0.2 * attempt)
                    continue
                raise SourceError(f"{source} request failed: {last_error}") from exc

            with self._lock:
                self.requests += 1
            status = resp.status_code

            if status == 200:
                try:
                    data = resp.json()
                except ValueError as exc:
                    with self._lock:
                        self.errors += 1
                    raise SourceError(f"{source} returned invalid JSON for {url}.") from exc
                if not isinstance(data, dict):
                    with self._lock:
                        self.errors += 1
                    raise SourceError(f"{source} returned an unexpected response shape for {url}.")
                return data

            if status == 404 and accept_404:
                with self._lock:
                    self.not_found += 1
                return None

            if status == 429 or status >= 500:
                with self._lock:
                    self.errors += 1
                last_error = f"HTTP {status}: {_short_error(resp)}"
                if attempt < attempts:
                    with self._lock:
                        self.retries += 1
                    retry_after = resp.headers.get("Retry-After")
                    wait = 0.3 * attempt
                    if retry_after:
                        try:
                            wait = min(2.0, float(retry_after))
                        except ValueError:
                            pass
                    time.sleep(max(0.1, wait))
                    continue
                raise SourceError(f"{source} is unavailable (HTTP {status}): {_short_error(resp)}")

            with self._lock:
                self.errors += 1
            raise SourceError(f"{source} returned HTTP {status}: {_short_error(resp)}")

        raise SourceError(f"{source} request failed: {last_error}")

    def _cached(self, key: tuple, fetch) -> Any:
        cached = self.cache.get(key)
        if cached is not _MISSING:
            with self._lock:
                self.cache_hits += 1
            return cached
        value = fetch()
        self.cache.set(key, value, _env_float("CACHE_TTL_SECONDS", 300.0))
        return value

    # ------------------------------------------------------------------ #
    # deps.dev
    # ------------------------------------------------------------------ #
    def get_version(self, ecosystem: str, name: str, version: str) -> dict[str, Any] | None:
        """deps.dev version record (licenses, deprecated, links) or None on 404."""
        key = ("deps_version", ecosystem, name, version)

        def fetch() -> dict[str, Any] | None:
            return self._get_json(deps_version_url(ecosystem, name, version), source="api.deps.dev")

        return self._cached(key, fetch)

    def get_package(self, ecosystem: str, name: str) -> dict[str, Any] | None:
        """deps.dev package record (all versions with isDefault/isDeprecated) or None on 404."""
        key = ("deps_package", ecosystem, name)

        def fetch() -> dict[str, Any] | None:
            return self._get_json(deps_package_url(ecosystem, name), source="api.deps.dev")

        return self._cached(key, fetch)

    def get_dependencies(self, ecosystem: str, name: str, version: str) -> dict[str, Any] | None:
        """deps.dev dependency graph (nodes + edges) or None when not published (404)."""
        key = ("deps_graph", ecosystem, name, version)

        def fetch() -> dict[str, Any] | None:
            return self._get_json(deps_graph_url(ecosystem, name, version), source="api.deps.dev")

        return self._cached(key, fetch)

    # ------------------------------------------------------------------ #
    # supplemental registry metadata
    # ------------------------------------------------------------------ #
    def get_npm_version(self, name: str, version: str) -> dict[str, Any] | None:
        key = ("npm_version", name, version)

        def fetch() -> dict[str, Any] | None:
            return self._get_json(npm_version_url(name, version), source="registry.npmjs.org")

        return self._cached(key, fetch)

    def get_pypi_version(self, name: str, version: str) -> dict[str, Any] | None:
        key = ("pypi_version", name, version)

        def fetch() -> dict[str, Any] | None:
            return self._get_json(pypi_version_url(name, version), source="pypi.org")

        return self._cached(key, fetch)
