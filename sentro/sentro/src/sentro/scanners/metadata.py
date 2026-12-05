"""Scanner: analyze PyPI metadata for risk signals.

Metadata signals describe *how much the community has seen* a package, not
whether it is malicious, so they never produce DANGER on their own: a brand-new
package with one release is normal for a new project. They add up to WARNING,
and they boost the typosquatting scanner when combined with a lookalike name.
"""

from __future__ import annotations

from ..models import Finding, PackageFiles, Severity
from ..reputation import compute_reputation
from .base import BaseScanner

_NEW_PACKAGE_DAYS = 7
_YOUNG_PACKAGE_DAYS = 30
_LOW_DOWNLOAD_THRESHOLD = 100  # last month


class MetadataScanner(BaseScanner):
    name = "metadata"
    description = "Checks package age, release history, download count and metadata completeness"

    def scan(self, package: PackageFiles) -> list[Finding]:
        if not package.pypi_metadata:
            return []
        rep = compute_reputation(package.pypi_metadata, package.download_stats)
        info = package.pypi_metadata.get("info", {}) or {}

        findings: list[Finding] = []
        if rep.age_days is not None:
            if rep.age_days < _NEW_PACKAGE_DAYS:
                findings.append(Finding(
                    scanner=self.name,
                    severity=Severity.WARNING,
                    title=f"Package is only {rep.age_days} day(s) old",
                    detail=(
                        f"First published {rep.age_days} day(s) ago. Very new packages have not "
                        "been vetted by the community yet; double-check the name and the author."
                    ),
                    score=25,
                ))
            elif rep.age_days < _YOUNG_PACKAGE_DAYS:
                findings.append(Finding(
                    scanner=self.name,
                    severity=Severity.WARNING,
                    title=f"Package is only {rep.age_days} days old",
                    detail=f"First published {rep.age_days} days ago. New packages have limited community vetting.",
                    score=15,
                ))

        dl = rep.downloads_last_month
        if dl is not None and dl < _LOW_DOWNLOAD_THRESHOLD:
            findings.append(Finding(
                scanner=self.name,
                severity=Severity.WARNING if rep.is_new else Severity.INFO,
                title=f"Very low download count: {dl:,} downloads last month",
                detail=(
                    f"Only {dl:,} downloads in the last month, so few people have used or "
                    "reviewed this package."
                ),
                score=10 if rep.is_new else 0,
            ))

        # One release is only meaningful for young packages: plenty of small,
        # finished utilities have had a single release for years.
        if rep.release_count <= 1 and package.pypi_metadata.get("releases") and (rep.age_days or 0) < 180:
            findings.append(Finding(
                scanner=self.name,
                severity=Severity.WARNING,
                title="Package has only one release",
                detail=(
                    "Only one version has ever been published. Malicious packages are often "
                    "uploaded once, used in an attack, and never updated."
                ),
                score=10,
            ))

        if not _has_identity(info):
            findings.append(Finding(
                scanner=self.name,
                severity=Severity.WARNING,
                title="Package has no author, homepage, or description",
                detail=(
                    "No author, maintainer, project URL or description. Legitimate packages "
                    "almost always have some of these; hastily created malicious ones often don't."
                ),
                score=15,
            ))
        return findings


def _has_identity(info: dict) -> bool:
    return any(
        info.get(k)
        for k in (
            "author", "author_email", "maintainer", "maintainer_email",
            "home_page", "project_url", "project_urls", "summary",
        )
    )
