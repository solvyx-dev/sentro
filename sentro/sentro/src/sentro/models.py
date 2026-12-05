"""Core data models shared across all modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


class Severity(str, Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    DANGER = "DANGER"


class RiskLevel(str, Enum):
    SAFE = "SAFE"
    WARNING = "WARNING"
    DANGER = "DANGER"


@dataclass
class Finding:
    """A single security issue identified by a scanner."""

    scanner: str
    severity: Severity
    title: str
    detail: str
    score: int  # 0–100 contribution to total risk score
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None


@dataclass
class PackageFiles:
    """Files extracted from a downloaded package, ready for scanning."""

    name: str
    version: str
    source_dir: Path
    python_files: list[Path] = field(default_factory=list)
    setup_py: Optional[Path] = None
    pyproject_toml: Optional[Path] = None
    pypi_metadata: dict = field(default_factory=dict)
    download_stats: dict = field(default_factory=dict)


@dataclass
class ScanReport:
    """Final result of scanning a package."""

    package_name: str
    package_version: str
    pypi_verified: bool
    findings: list[Finding] = field(default_factory=list)
    trust_factor: float = 1.0
    age_days: Optional[int] = None
    download_stats: dict = field(default_factory=dict)
    requested: Optional[str] = None  # the spec as written by the user / dependency file

    @property
    def risk_score(self) -> int:
        """Aggregate score in 0–100.

        * Repeated occurrences of the same finding count with diminishing
          weight (the first counts fully, each extra one a quarter), so a large
          codebase with many identical low-risk patterns does not add up.
        * Without any DANGER finding the score is reduced by the package's
          trust factor and capped at 65: weak signals alone never make DANGER.
        * A single DANGER finding lifts both the cap and the trust reduction
          (and always makes the verdict DANGER, see risk_level).
        """
        groups: dict[tuple[str, str], list[int]] = {}
        for f in self.findings:
            key = (f.scanner, f.title.removesuffix(" (additional occurrences)"))
            groups.setdefault(key, []).append(f.score)
        total = 0.0
        for scores in groups.values():
            scores.sort(reverse=True)
            total += scores[0] + 0.25 * sum(scores[1:])
        raw = min(100, int(round(total)))
        if any(f.severity == Severity.DANGER for f in self.findings):
            return raw
        return min(int(raw * self.trust_factor), 65)

    def risk_level(self, thresholds: dict) -> RiskLevel:
        # DANGER findings are high-confidence (decode→exec, curl|sh, reverse
        # shells, persistence...): one is enough, whatever the summed score.
        if any(f.severity == Severity.DANGER for f in self.findings):
            return RiskLevel.DANGER
        score = self.risk_score
        if score >= thresholds.get("danger", 70):
            return RiskLevel.DANGER
        if score >= thresholds.get("warning", 30):
            return RiskLevel.WARNING
        return RiskLevel.SAFE

    @property
    def notable_findings(self) -> list[Finding]:
        """WARNING and DANGER findings, most severe first."""
        order = {Severity.DANGER: 0, Severity.WARNING: 1}
        return sorted(
            (f for f in self.findings if f.severity != Severity.INFO),
            key=lambda f: (order[f.severity], -f.score),
        )

    @property
    def scanner_summary(self) -> dict[str, dict[str, int]]:
        summary: dict[str, dict[str, int]] = {}
        for f in self.findings:
            summary.setdefault(f.scanner, {"INFO": 0, "WARNING": 0, "DANGER": 0})
            summary[f.scanner][f.severity.value] += 1
        return summary
