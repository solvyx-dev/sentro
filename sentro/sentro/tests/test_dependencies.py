"""Tests for dependency-file parsing."""

from __future__ import annotations


import pytest

from sentro.dependencies import (
    DependencyFileError,
    discover_dependency_files,
    load_dependency_file,
    parse_pyproject,
    parse_requirements,
    poetry_to_pep440,
)


def _names(ds):
    return [d.name for d in ds.dependencies]


def test_requirements_basic(tmp_path):
    f = tmp_path / "requirements.txt"
    f.write_text(
        "# comment\n"
        "requests==2.31.0\n"
        "click>=8.0  # inline comment\n"
        "rich[jupyter]>=13 ; python_version >= '3.8'\n"
        "\n"
        "Django~=4.2 \\\n"
        "    --hash=sha256:abcdef\n"
    )
    ds = parse_requirements(f)
    assert _names(ds) == ["requests", "click", "rich", "Django"]
    req, click_, rich, django = ds.dependencies
    assert req.pinned_version == "2.31.0"
    assert click_.pinned_version is None and click_.specifier == ">=8.0"
    assert rich.extras == ("jupyter",) and rich.marker
    assert django.specifier == "~=4.2"
    assert req.source == "requirements.txt:2"


def test_requirements_includes_and_options(tmp_path):
    (tmp_path / "base.txt").write_text("requests\n")
    f = tmp_path / "requirements-dev.txt"
    f.write_text(
        "-r base.txt\n"
        "--index-url https://pypi.example.com/simple\n"
        "-c constraints.txt\n"
        "-e ./local_pkg\n"
        "git+https://github.com/org/repo.git#egg=repo\n"
        "mypkg @ https://example.com/mypkg-1.0.whl\n"
        "./wheels/thing-1.0-py3-none-any.whl\n"
        "pytest\n"
    )
    ds = parse_requirements(f)
    assert _names(ds) == ["requests", "pytest"]
    assert ds.installer_args == ["--index-url", "https://pypi.example.com/simple"]
    reasons = " ".join(s.reason for s in ds.skipped)
    assert "editable" in reasons and "URL" in reasons
    assert len(ds.skipped) == 4


def test_requirements_include_cycle_does_not_loop(tmp_path):
    (tmp_path / "a.txt").write_text("-r b.txt\nrequests\n")
    (tmp_path / "b.txt").write_text("-r a.txt\nclick\n")
    ds = parse_requirements(tmp_path / "a.txt")
    assert sorted(_names(ds)) == ["click", "requests"]


def test_requirements_duplicates_are_merged(tmp_path):
    f = tmp_path / "requirements.txt"
    f.write_text("requests\nRequests>=2\nsome_pkg\nsome-pkg\n")
    assert _names(parse_requirements(f)) == ["requests", "some_pkg"]


def test_pyproject_pep621_and_groups(tmp_path):
    f = tmp_path / "pyproject.toml"
    f.write_text(
        '[build-system]\nrequires = ["hatchling"]\n'
        '[project]\nname = "myapp"\n'
        'dependencies = ["click>=8.1", "rich>=13.0"]\n'
        '[project.optional-dependencies]\n'
        'dev = ["pytest>=8", "myapp[extra]"]\n'
        '[dependency-groups]\n'
        'lint = ["ruff"]\n'
        'all = [{include-group = "lint"}, "mypy"]\n'
    )
    assert _names(parse_pyproject(f)) == ["click", "rich", "pytest", "ruff", "mypy", "hatchling"]
    assert _names(parse_pyproject(f, main_only=True)) == ["click", "rich"]


def test_pyproject_poetry(tmp_path):
    f = tmp_path / "pyproject.toml"
    f.write_text(
        '[tool.poetry]\nname = "app"\n'
        '[tool.poetry.dependencies]\n'
        'python = "^3.11"\n'
        'requests = "^2.31"\n'
        'httpx = {version = "~0.27.0", extras = ["http2"]}\n'
        'internal = {git = "https://example.com/internal.git"}\n'
        '[tool.poetry.group.dev.dependencies]\n'
        'pytest = "*"\n'
    )
    ds = parse_pyproject(f)
    assert _names(ds) == ["requests", "httpx", "pytest"]
    assert ds.dependencies[0].specifier == ">=2.31,<3"
    assert ds.dependencies[1].specifier == ">=0.27.0,<0.28" and ds.dependencies[1].extras == ("http2",)
    assert ds.dependencies[2].specifier == ""
    assert [s.entry for s in ds.skipped] == ["internal"]


@pytest.mark.parametrize("given,expected", [
    ("^1.2.3", ">=1.2.3,<2"),
    ("^0.2.3", ">=0.2.3,<0.3"),
    ("^0.0.3", ">=0.0.3,<0.0.4"),
    ("~1.2.3", ">=1.2.3,<1.3"),
    ("~1", ">=1,<2"),
    ("1.2.3", "==1.2.3"),
    ("1.2.*", "==1.2.*"),
    (">=1.0,<2.0", ">=1.0,<2.0"),
    ("*", ""),
])
def test_poetry_constraints(given, expected):
    assert poetry_to_pep440(given) == expected


def test_invalid_toml_raises(tmp_path):
    f = tmp_path / "pyproject.toml"
    f.write_text("[project\n")
    with pytest.raises(DependencyFileError):
        load_dependency_file(f)


def test_discover(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname="x"\ndependencies=["click"]\n')
    (tmp_path / "requirements.txt").write_text("requests\n")
    (tmp_path / "requirements-dev.txt").write_text("pytest\n")
    found = [p.name for p in discover_dependency_files(tmp_path)]
    assert found == ["pyproject.toml", "requirements-dev.txt", "requirements.txt"]


def test_discover_ignores_pyproject_without_dependencies(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[tool.ruff]\nline-length = 100\n')
    assert discover_dependency_files(tmp_path) == []
