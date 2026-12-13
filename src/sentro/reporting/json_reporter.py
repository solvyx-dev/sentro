"""Machine-readable JSON reporter."""

from __future__ import annotations

import json
from typing import Sequence

from .._version import __version__
from ..models import RiskLevel, ScanReport


def report_to_dict(report: ScanReport, thresholds: dict, verbose: bool = False) -> dict:
    level = report.risk_level(thresholds)
    findings = []
    for f in report.findings:
        d = {
            "scanner": f.scanner,
            "severity": f.severity.value,
            "title": f.title,
            "detail": f.detail,
            "score": f.score,
        }
        if f.file_path:
            d["file_path"] = f.file_path
        if f.line_number is not None:
            d["line_number"] = f.line_number
        if f.code_snippet:
            d["code_snippet"] = f.code_snippet
        findings.append(d)

    output: dict = {
        "sentro_version": __version__,
        "package": report.package_name,
        "version": report.package_version,
        "pypi_verified": report.pypi_verified,
        "risk_level": level.value,
        "risk_score": report.risk_score,
        "findings_count": len(report.findings),
        "findings": findings,
    }
    if report.requested:
        output["requested"] = report.requested
    if verbose:
        output["metadata"] = {
            "age_days": report.age_days,
            "download_stats": report.download_stats,
            "trust_factor": report.trust_factor,
        }
        output["scanner_summary"] = report.scanner_summary
    return output


def render_json_report(report: ScanReport, thresholds: dict, verbose: bool = False) -> str:
    return json.dumps(report_to_dict(report, thresholds, verbose), indent=2)


def render_json_batch(
    reports: Sequence[ScanReport],
    errors: Sequence[tuple[str, str]],
    skipped: Sequence[tuple[str, str, str]],
    thresholds: dict,
    verbose: bool = False,
    sources: Sequence[str] = (),
) -> str:
    """One JSON document for a batch scan (several packages / dependency files)."""
    counts = {lvl.value.lower(): 0 for lvl in RiskLevel}
    for r in reports:
        counts[r.risk_level(thresholds).value.lower()] += 1
    packages = []
    for r in reports:
        d = report_to_dict(r, thresholds, verbose)
        d.pop("sentro_version", None)
        packages.append(d)
    return json.dumps({
        "sentro_version": __version__,
        "sources": list(sources),
        "summary": {"scanned": len(reports), **counts, "failed": len(errors), "skipped": len(skipped)},
        "packages": packages,
        "errors": [{"package": n, "error": m} for n, m in errors],
        "skipped": [{"entry": e, "source": s, "reason": why} for e, s, why in skipped],
    }, indent=2)
