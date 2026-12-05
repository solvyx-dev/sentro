"""PyPI JSON API and pypistats client (stdlib urllib only)."""

from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from typing import Optional

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .._version import __version__

_USER_AGENT = f"sentro/{__version__} (security scanner)"


class PyPIError(Exception):
    """Base class for PyPI lookup failures."""


class PackageNotFoundError(PyPIError):
    """The project does not exist on PyPI."""


class VersionNotFoundError(PyPIError):
    """The project exists but the requested version / specifier has no release."""


class PyPIUnavailableError(PyPIError):
    """PyPI could not be reached (network error, timeout, 5xx)."""


class PyPIClient:
    PYPI_BASE = "https://pypi.org/pypi"
    STATS_BASE = "https://pypistats.org/api/packages"

    def __init__(self, timeout: int = 10, retries: int = 2) -> None:
        self.timeout = timeout
        self.retries = retries

    # -- low level -------------------------------------------------------------
    def _get_json(self, url: str) -> dict:
        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    raise
                last_exc = exc
                if exc.code not in (429, 500, 502, 503, 504):
                    break
            except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError) as exc:
                last_exc = exc
            except json.JSONDecodeError as exc:
                last_exc = exc
                break
            if attempt < self.retries:
                time.sleep(0.5 * (2 ** attempt))
        raise PyPIUnavailableError(f"could not reach {url.split('/')[2]}: {_describe(last_exc)}")

    # -- PyPI ------------------------------------------------------------------
    def get_project(self, name: str) -> dict:
        """Project-level metadata (``info`` of the latest release + all ``releases``)."""
        try:
            return self._get_json(f"{self.PYPI_BASE}/{name}/json")
        except urllib.error.HTTPError as exc:
            raise PackageNotFoundError(f"Package '{name}' not found on PyPI.") from exc

    def get_release(self, name: str, version: str) -> dict:
        """Release-level metadata (``info`` + ``urls`` of one version; no ``releases``)."""
        try:
            return self._get_json(f"{self.PYPI_BASE}/{name}/{version}/json")
        except urllib.error.HTTPError as exc:
            raise VersionNotFoundError(f"Version {version} of '{name}' not found on PyPI.") from exc

    def get_package_metadata(self, name: str, version: Optional[str] = None) -> dict:
        """Backward-compatible accessor."""
        return self.get_release(name, version) if version else self.get_project(name)

    def get_download_stats(self, name: str) -> dict:
        """Recent download stats from pypistats.org; {} on any failure (non-critical)."""
        url = f"{self.STATS_BASE}/{name.lower()}/recent"
        req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
        for attempt in range(2):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read()).get("data", {}) or {}
            except urllib.error.HTTPError as exc:
                if exc.code != 429 or attempt:
                    return {}
                time.sleep(1.0)
            except Exception:
                return {}
        return {}

    def resolve_download_urls(
        self,
        name: str,
        version: Optional[str] = None,
        prefer_wheel: bool = True,
        metadata: Optional[dict] = None,
    ) -> list[dict]:
        """Distribution files of a release, best candidate first.

        Pure-Python wheels come first (their sources are what gets installed),
        then other wheels, then sdists; ``prefer_wheel=False`` puts sdists first.
        """
        if metadata is None:
            metadata = self.get_package_metadata(name, version)
        urls = [u for u in metadata.get("urls", []) if not u.get("yanked")] or metadata.get("urls", [])
        pure = [u for u in urls if u.get("packagetype") == "bdist_wheel" and u.get("filename", "").endswith("-none-any.whl")]
        wheels = [u for u in urls if u.get("packagetype") == "bdist_wheel" and u not in pure]
        sdists = [u for u in urls if u.get("packagetype") == "sdist"]
        return pure + wheels + sdists if prefer_wheel else sdists + pure + wheels


def resolve_version(project: dict, specifier: str | None) -> str:
    """Pick the version an installer would choose for ``specifier``.

    Highest non-yanked final release matching the specifier; pre-releases only
    if nothing else matches (mirrors pip's default behaviour).
    """
    latest = (project.get("info") or {}).get("version") or ""
    if not specifier:
        return latest
    try:
        spec = SpecifierSet(specifier)
    except InvalidSpecifier as exc:
        raise VersionNotFoundError(f"invalid version specifier '{specifier}'") from exc

    candidates: dict[Version, str] = {}
    for raw, files in (project.get("releases") or {}).items():
        if not files or all(f.get("yanked") for f in files):
            continue
        try:
            candidates[Version(raw)] = raw
        except InvalidVersion:
            continue
    if not candidates and latest:
        try:
            candidates[Version(latest)] = latest
        except InvalidVersion:
            return latest

    matching = [v for v in candidates if spec.contains(v, prereleases=False)]
    if not matching:
        matching = [v for v in candidates if spec.contains(v, prereleases=True)]
    if not matching:
        name = (project.get("info") or {}).get("name", "package")
        raise VersionNotFoundError(f"no release of '{name}' matches '{specifier}'")
    return candidates[max(matching)]


def _describe(exc: Exception | None) -> str:
    if exc is None:
        return "unknown error"
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        return str(exc.reason)
    return str(exc) or exc.__class__.__name__
