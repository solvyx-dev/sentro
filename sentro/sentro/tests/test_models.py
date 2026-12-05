"""Tests for models.py."""

from sentro.models import Finding, RiskLevel, ScanReport, Severity


def test_risk_score_capped_at_100():
    findings = [
        Finding(scanner="x", severity=Severity.DANGER, title="A", detail="d", score=60),
        Finding(scanner="x", severity=Severity.DANGER, title="B", detail="d", score=60),
    ]
    report = ScanReport("pkg", "1.0", True, findings)
    assert report.risk_score == 100


def test_risk_level_safe():
    report = ScanReport("pkg", "1.0", True, [])
    assert report.risk_level({"warning": 30, "danger": 70}) == RiskLevel.SAFE


def test_risk_level_warning():
    findings = [Finding(scanner="x", severity=Severity.WARNING, title="W", detail="d", score=35)]
    report = ScanReport("pkg", "1.0", True, findings)
    assert report.risk_level({"warning": 30, "danger": 70}) == RiskLevel.WARNING


def test_risk_level_danger():
    findings = [Finding(scanner="x", severity=Severity.DANGER, title="D", detail="d", score=75)]
    report = ScanReport("pkg", "1.0", True, findings)
    assert report.risk_level({"warning": 30, "danger": 70}) == RiskLevel.DANGER


def test_empty_findings_score_zero():
    report = ScanReport("pkg", "1.0", True, [])
    assert report.risk_score == 0


def test_warning_only_findings_capped_at_65():
    """Multiple WARNING findings must not compound into DANGER."""
    findings = [
        Finding(scanner="x", severity=Severity.WARNING, title=f"W{i}", detail="d", score=20)
        for i in range(4)
    ]
    report = ScanReport("pkg", "1.0", True, findings)
    assert report.risk_score == 65  # raw=80, capped at 65
    assert report.risk_level({"warning": 30, "danger": 70}) == RiskLevel.WARNING


def test_danger_finding_lifts_warning_cap():
    """One DANGER finding uncaps the score so the full sum is returned."""
    findings = (
        [Finding(scanner="x", severity=Severity.WARNING, title=f"W{i}", detail="d", score=20) for i in range(4)]
        + [Finding(scanner="x", severity=Severity.DANGER, title="D", detail="d", score=10)]
    )
    report = ScanReport("pkg", "1.0", True, findings)
    assert report.risk_score == 90  # 80+10, no cap
    assert report.risk_level({"warning": 30, "danger": 70}) == RiskLevel.DANGER


def test_trust_factor_reduces_warning_score():
    findings = [Finding(scanner="x", severity=Severity.WARNING, title="W", detail="d", score=40)]
    report = ScanReport("pkg", "1.0", True, findings, trust_factor=0.5)
    assert report.risk_score == 20  # 40 * 0.5


def test_trust_factor_ignored_when_danger_present():
    findings = [
        Finding(scanner="x", severity=Severity.WARNING, title="W", detail="d", score=40),
        Finding(scanner="x", severity=Severity.DANGER, title="D", detail="d", score=10),
    ]
    report = ScanReport("pkg", "1.0", True, findings, trust_factor=0.5)
    # Discount does NOT apply when a DANGER finding exists
    assert report.risk_score == 50  # 40 + 10


def test_repeated_identical_findings_have_diminishing_weight():
    """Ten copies of the same low-risk pattern must not add up like ten different issues."""
    findings = [Finding(scanner="x", severity=Severity.WARNING, title="same", detail="d", score=20)] * 10
    report = ScanReport("pkg", "1.0", True, findings)
    assert report.risk_score == 20 + int(0.25 * 20 * 9)  # 65 would be reached by plain summing


def test_notable_findings_excludes_info():
    findings = [
        Finding(scanner="x", severity=Severity.INFO, title="i", detail="d", score=0),
        Finding(scanner="x", severity=Severity.WARNING, title="w", detail="d", score=10),
        Finding(scanner="x", severity=Severity.DANGER, title="dd", detail="d", score=50),
    ]
    report = ScanReport("pkg", "1.0", True, findings)
    assert [f.title for f in report.notable_findings] == ["dd", "w"]


def test_single_danger_finding_below_threshold_is_still_danger():
    """A DANGER finding (e.g. write to ~/.bashrc, score 60) must not be reported as WARNING."""
    findings = [Finding(scanner="x", severity=Severity.DANGER, title="D", detail="d", score=60)]
    report = ScanReport("pkg", "1.0", True, findings)
    assert report.risk_level({"warning": 30, "danger": 70}) == RiskLevel.DANGER
