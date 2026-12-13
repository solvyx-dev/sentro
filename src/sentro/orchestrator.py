"""Top-level scan orchestration: ties together PyPI, download, extraction, and scanning."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Optional

from .config import Config
from .installer import InstallerType, detect_installer, run_installer
from .models import Finding, PackageFiles, ScanReport, Severity
from .pypi.client import (
    PackageNotFoundError,
    PyPIClient,
    PyPIError,
    resolve_version,
)
from .pypi.downloader import HashMismatchError, PackageDownloader
from .extraction.extractor import extract_package
from .reputation import compute_reputation, package_age_days
from .scanners.base import BaseScanner, get_all_scanners


class ScanError(Exception):
    """A package could not be scanned (PyPI unreachable, no matching version, ...)."""


class ScannerPipeline:
    def __init__(self, scanners: list[BaseScanner]) -> None:
        self.scanners = scanners

    def run(self, package: PackageFiles, config: Config) -> list[Finding]:
        findings: list[Finding] = []
        for scanner in self.scanners:
            if scanner.is_enabled(config):
                findings.extend(scanner.scan(package))
        return findings


# Kept for backwards compatibility with code importing these helpers.
def _compute_package_age_days(pypi_data: dict) -> int | None:
    return package_age_days(pypi_data)


def _compute_trust_factor(pypi_data: dict, download_stats: dict) -> float:
    return compute_reputation(pypi_data, download_stats).trust_factor


class ScanOrchestrator:
    def __init__(
        self,
        config: Config,
        pypi_client: Optional[PyPIClient] = None,
        scanners: Optional[list[BaseScanner]] = None,
    ) -> None:
        self.config = config
        self._pypi = pypi_client or PyPIClient(timeout=config.pypi_timeout)
        self._scanners = scanners if scanners is not None else get_all_scanners()
        self._pipeline = ScannerPipeline(self._scanners)

    def scan_package(
        self,
        name: str,
        version: Optional[str] = None,
        specifier: Optional[str] = None,
    ) -> ScanReport:
        """Scan one package.

        ``version`` pins an exact version; otherwise ``specifier`` (e.g.
        ``">=2.28,<3"``) is resolved against PyPI the way pip would, and with
        neither the latest release is scanned.

        Raises ScanError when the package cannot be assessed (PyPI unreachable,
        no release matches). A package that does not exist on PyPI is *not* an
        error: it is reported as a DANGER finding (dependency confusion).
        """
        requested = name + (f"=={version}" if version else (specifier or ""))

        # 1. Whitelist
        normalized = _canon(name)
        if normalized in {_canon(p) for p in self.config.whitelist_packages}:
            return ScanReport(
                package_name=name,
                package_version=version or "any",
                pypi_verified=True,
                findings=[Finding(
                    scanner="config", severity=Severity.INFO, title="Package is whitelisted",
                    detail="Listed in whitelist_packages; scanning was skipped.", score=0,
                )],
                requested=requested,
            )

        # 2. Project metadata (all releases: needed for age / reputation)
        try:
            project = self._pypi.get_project(name)
        except PackageNotFoundError:
            return self._report_missing(name, version or "unknown", requested)
        except PyPIError as exc:
            raise ScanError(str(exc)) from exc

        # 3. Resolve the version that would actually be installed
        try:
            resolved = version or resolve_version(project, specifier)
            latest = (project.get("info") or {}).get("version")
            release = project if resolved == latest else self._pypi.get_release(name, resolved)
        except PyPIError as exc:
            raise ScanError(str(exc)) from exc

        pypi_metadata = dict(project)
        pypi_metadata["info"] = release.get("info") or project.get("info") or {}
        pypi_metadata["urls"] = release.get("urls") or []

        download_stats: dict = {}
        try:
            download_stats = self._pypi.get_download_stats(name)
        except Exception:
            pass

        canonical_name = pypi_metadata["info"].get("name") or name
        extra_findings: list[Finding] = []

        with tempfile.TemporaryDirectory(prefix="sentro-") as tmpdir:
            tmp_path = Path(tmpdir)
            package_files: Optional[PackageFiles] = None
            failures: list[Finding] = []
            urls = self._pypi.resolve_download_urls(
                name, resolved, prefer_wheel=self.config.prefer_wheel, metadata=pypi_metadata
            )
            if not urls:
                extra_findings.append(_note(
                    "No downloadable files for this release",
                    "PyPI lists no wheel or sdist for this version, so only metadata checks ran.",
                ))
            for file_info in urls[:2]:  # fall back to the next distribution if one fails
                try:
                    download_dir = tmp_path / "download"
                    download_dir.mkdir(parents=True, exist_ok=True)
                    downloader = PackageDownloader(tmp_dir=download_dir, timeout=max(30, self.config.pypi_timeout))
                    archive = downloader.download(
                        file_info.get("url", ""),
                        file_info.get("digests", {}).get("sha256", ""),
                        file_info.get("filename", "package.whl"),
                    )
                    package_files = extract_package(archive, tmp_path / "extracted")
                    break
                except HashMismatchError as exc:
                    extra_findings.append(Finding(
                        scanner="integrity", severity=Severity.DANGER,
                        title="Downloaded file does not match the PyPI checksum",
                        detail=str(exc) + "\nThe file may have been tampered with in transit.",
                        score=80,
                    ))
                    break
                except Exception as exc:
                    failures.append(_note(
                        f"Could not analyse {file_info.get('filename', 'distribution')}",
                        f"{exc.__class__.__name__}: {exc}",
                    ))

            if package_files is None:
                extra_findings.extend(failures)
                package_files = PackageFiles(
                    name=canonical_name, version=resolved, source_dir=tmp_path, python_files=[],
                )
            # Scanners must see the PyPI name, not the archive's normalised one.
            package_files.name = canonical_name
            package_files.version = resolved
            package_files.pypi_metadata = pypi_metadata
            package_files.download_stats = download_stats

            findings = self._pipeline.run(package_files, self.config) + extra_findings

        rep = compute_reputation(pypi_metadata, download_stats)
        return ScanReport(
            package_name=canonical_name,
            package_version=resolved,
            pypi_verified=True,
            findings=findings,
            trust_factor=rep.trust_factor,
            age_days=rep.age_days,
            download_stats=download_stats,
            requested=requested,
        )

    def _report_missing(self, name: str, version: str, requested: str) -> ScanReport:
        package_files = PackageFiles(name=name, version=version, source_dir=Path("."), python_files=[])
        findings = self._pipeline.run(package_files, self.config)
        return ScanReport(
            package_name=name,
            package_version=version,
            pypi_verified=False,
            findings=findings,
            requested=requested,
        )

    def install_packages(
        self,
        packages: list[str],
        installer: Optional[InstallerType] = None,
        extra_pip_args: Optional[list[str]] = None,
    ) -> int:
        if installer is None:
            installer = detect_installer()
        return run_installer(installer, packages, extra_pip_args)


def _canon(name: str) -> str:
    import re
    return re.sub(r"[-_.]+", "-", name).lower()


def _note(title: str, detail: str) -> Finding:
    return Finding(scanner="sentro", severity=Severity.INFO, title=title, detail=detail, score=0)
