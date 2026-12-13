"""Tests for the CLI."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from sentro.cli import cli
from sentro.models import Finding, RiskLevel, ScanReport, Severity


def _safe_report(name="requests"):
    return ScanReport(name, "2.31.0", True, [])


def _danger_report(name="evilpkg"):
    return ScanReport(
        name, "0.1.0", False,
        [Finding(scanner="malicious_code", severity=Severity.DANGER,
                 title="exec detected", detail="bad", score=80)],
    )


@pytest.fixture
def runner():
    return CliRunner()


def test_install_safe_package_exits_0(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch, \
         patch("sentro.cli._forward_to_installer", return_value=0):
        mock_inst = MockOrch.return_value
        mock_inst.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["install", "requests"])
    assert result.exit_code == 0


def test_install_no_install_flag(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        mock_inst = MockOrch.return_value
        mock_inst.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["install", "requests", "--no-install"])
    assert result.exit_code == 0
    mock_inst.install_packages.assert_not_called()


def test_strict_mode_blocks_on_danger(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        mock_inst = MockOrch.return_value
        mock_inst.scan_package.return_value = _danger_report()
        result = runner.invoke(cli, ["install", "evilpkg", "--strict", "--no-install"])
    assert result.exit_code == 1


def test_strict_mode_allows_safe_package(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch, \
         patch("sentro.cli._forward_to_installer", return_value=0):
        mock_inst = MockOrch.return_value
        mock_inst.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["install", "requests", "--strict"])
    assert result.exit_code == 0


def test_output_format_json():
    # Separate stdout from stderr so the JSON is cleanly parseable
    separated_runner = CliRunner()  # click >= 8.2 keeps stderr separate
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        mock_inst = MockOrch.return_value
        mock_inst.scan_package.return_value = _safe_report()
        result = separated_runner.invoke(
            cli, ["install", "requests", "--output-format", "json", "--no-install"]
        )
    assert result.exit_code == 0
    import json
    data = json.loads(result.stdout)
    assert data["risk_level"] == "SAFE"


def test_skip_scan_forwards_to_installer(runner):
    with patch("sentro.cli._forward_to_installer", return_value=0) as mock_fwd:
        result = runner.invoke(cli, ["install", "requests", "--skip-scan"])
    assert result.exit_code == 0
    mock_fwd.assert_called_once()


def test_detect_installer_command(runner):
    result = runner.invoke(cli, ["detect-installer"])
    assert result.exit_code == 0
    assert "Detected installer" in result.output


def test_version_flag(runner):
    result = runner.invoke(cli, ["--version"])
    assert result.exit_code == 0
    from sentro._version import __version__
    assert __version__ in result.output


def test_requirements_file_flag(runner, tmp_path):
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("requests\nclick\n# comment\n\n--index-url https://example.com\n")
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        mock_inst = MockOrch.return_value
        mock_inst.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["install", "-r", str(req_file), "--no-install"])
    assert result.exit_code == 0
    # Should scan exactly the two non-comment, non-option lines
    assert mock_inst.scan_package.call_count == 2
    calls = [c.args[0] for c in mock_inst.scan_package.call_args_list]
    assert "requests" in calls
    assert "click" in calls


def test_requirements_file_combined_with_packages(runner, tmp_path):
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("click\n")
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        mock_inst = MockOrch.return_value
        mock_inst.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["install", "requests", "-r", str(req_file), "--no-install"])
    assert result.exit_code == 0
    assert mock_inst.scan_package.call_count == 2


def test_no_packages_and_no_requirements_exits_1(runner):
    result = runner.invoke(cli, ["install"])
    assert result.exit_code == 1


# ---------------------------------------------------------------------------
# sentro analyze
# ---------------------------------------------------------------------------

def _warning_report(name="meh"):
    return ScanReport(
        name, "1.0", True,
        [Finding(scanner="metadata", severity=Severity.WARNING, title="new", detail="d", score=40)],
    )


def test_analyze_package_never_installs(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch, \
         patch("sentro.cli._forward_to_installer") as fwd:
        MockOrch.return_value.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["analyze", "requests"])
    assert result.exit_code == 0
    fwd.assert_not_called()
    MockOrch.return_value.scan_package.assert_called_once_with("requests", None, None)


def test_analyze_resolves_pins_and_specifiers(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        MockOrch.return_value.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["analyze", "requests==2.31.0", "django>=4.2,<5"])
    assert result.exit_code == 0
    calls = [c.args for c in MockOrch.return_value.scan_package.call_args_list]
    assert ("requests", "2.31.0", None) in calls
    assert ("django", None, "<5,>=4.2") in calls


def test_analyze_requirements_file_as_argument(runner, tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests\nclick==8.1.7\n-e ./local\n")
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        MockOrch.return_value.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["analyze", str(req)])
    assert result.exit_code == 0, result.output
    assert MockOrch.return_value.scan_package.call_count == 2
    assert "2 scanned" in result.stdout
    assert "skipped" in result.stdout


def test_analyze_pyproject_file(runner, tmp_path):
    pp = tmp_path / "pyproject.toml"
    pp.write_text('[project]\nname="x"\ndependencies=["click"]\n[project.optional-dependencies]\ndev=["pytest"]\n')
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        MockOrch.return_value.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["analyze", "-f", str(pp)])
        assert MockOrch.return_value.scan_package.call_count == 2
        result = runner.invoke(cli, ["analyze", "-f", str(pp), "--main-only"])
    assert result.exit_code == 0


def test_analyze_autodiscovers_files_in_cwd(runner):
    with runner.isolated_filesystem():
        Path("requirements.txt").write_text("requests\n")
        with patch("sentro.cli.ScanOrchestrator") as MockOrch:
            MockOrch.return_value.scan_package.return_value = _safe_report()
            result = runner.invoke(cli, ["analyze"])
    assert result.exit_code == 0
    MockOrch.return_value.scan_package.assert_called_once()


def test_analyze_nothing_to_do_exits_2(runner):
    with runner.isolated_filesystem():
        result = runner.invoke(cli, ["analyze"])
    assert result.exit_code == 2


def test_analyze_exit_codes(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        MockOrch.return_value.scan_package.return_value = _danger_report()
        assert runner.invoke(cli, ["analyze", "evilpkg"]).exit_code == 1
        MockOrch.return_value.scan_package.return_value = _warning_report()
        assert runner.invoke(cli, ["analyze", "meh"]).exit_code == 0
        assert runner.invoke(cli, ["analyze", "meh", "--strict"]).exit_code == 1


def test_analyze_scan_error_exits_2(runner):
    from sentro.orchestrator import ScanError
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        MockOrch.return_value.scan_package.side_effect = ScanError("could not reach pypi.org")
        result = runner.invoke(cli, ["analyze", "requests"])
    assert result.exit_code == 2
    assert "could not reach" in result.output


def test_analyze_json_batch_is_single_document(tmp_path):
    import json
    req = tmp_path / "requirements.txt"
    req.write_text("requests\nclick\n")
    with patch("sentro.cli.ScanOrchestrator") as MockOrch:
        MockOrch.return_value.scan_package.return_value = _safe_report()
        result = CliRunner().invoke(cli, ["analyze", "-r", str(req), "--output-format", "json"])
    data = json.loads(result.stdout)
    assert data["summary"]["scanned"] == 2
    assert len(data["packages"]) == 2


def test_analyze_invalid_target(runner):
    result = runner.invoke(cli, ["analyze", "not a package!!"])
    assert result.exit_code == 2


# ---------------------------------------------------------------------------
# sentro install: DANGER handling
# ---------------------------------------------------------------------------

def test_install_blocks_danger_when_not_interactive(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch, \
         patch("sentro.cli._forward_to_installer", return_value=0) as fwd:
        MockOrch.return_value.scan_package.return_value = _danger_report()
        result = runner.invoke(cli, ["install", "evilpkg"])
    assert result.exit_code == 1
    fwd.assert_not_called()
    assert "BLOCKED" in result.output


def test_install_yes_overrides_danger(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch, \
         patch("sentro.cli._forward_to_installer", return_value=0) as fwd:
        MockOrch.return_value.scan_package.return_value = _danger_report()
        result = runner.invoke(cli, ["install", "evilpkg", "--yes"])
    assert result.exit_code == 0
    fwd.assert_called_once()


def test_install_strict_blocks_warning(runner):
    with patch("sentro.cli.ScanOrchestrator") as MockOrch, \
         patch("sentro.cli._forward_to_installer", return_value=0) as fwd:
        MockOrch.return_value.scan_package.return_value = _warning_report()
        result = runner.invoke(cli, ["install", "meh", "--strict"])
    assert result.exit_code == 1
    fwd.assert_not_called()


def test_install_forwards_requirements_file_to_pip(runner, tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests\n")
    with patch("sentro.cli.ScanOrchestrator") as MockOrch, \
         patch("sentro.cli._forward_to_installer", return_value=0) as fwd:
        MockOrch.return_value.scan_package.return_value = _safe_report()
        result = runner.invoke(cli, ["install", "-r", str(req), "--installer", "pip", "--upgrade"])
    assert result.exit_code == 0
    installer, packages, extra = fwd.call_args.args[:3]
    assert packages == ["-r", str(req)]
    assert extra == ["--upgrade"]
