"""CLI entry point.

Commands:

* ``sentro analyze``  — scan packages or dependency files; never installs.
* ``sentro install``  — scan, then install with the detected package manager.
* ``sentro detect-installer`` — show which installer would be used.
"""

from __future__ import annotations

import subprocess
import sys
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import click
from packaging.requirements import InvalidRequirement, Requirement
from rich.console import Console

from ._version import __version__
from .config import Config, load_config
from .dependencies import (
    Dependency,
    DependencyFileError,
    SkippedEntry,
    discover_dependency_files,
    load_dependency_file,
    looks_like_dependency_file,
    parse_requirements,
)
from .installer import InstallerType, build_install_command, detect_installer
from .models import RiskLevel, ScanReport
from .orchestrator import ScanError, ScanOrchestrator
from .reporting.json_reporter import render_json_batch
from .reporting.reporter import render_report
from .reporting.text_reporter import render_text_summary

_console = Console(stderr=True)

EXIT_OK = 0
EXIT_RISK = 1      # a package reached the failure threshold / install blocked
EXIT_ERROR = 2     # bad input or packages that could not be scanned


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="sentro")
def cli() -> None:
    """sentro: scan Python packages for malicious code before you install them.

    \b
      sentro analyze requests            scan a package, do not install
      sentro analyze                     scan pyproject.toml / requirements*.txt in this folder
      sentro analyze requirements.txt    scan the dependencies listed in a file
      sentro install requests            scan, then install if nothing dangerous is found
    """
    warnings.simplefilter("ignore", SyntaxWarning)  # raised while parsing scanned code


# ---------------------------------------------------------------------------
# shared options
# ---------------------------------------------------------------------------

def _scan_options(f):
    f = click.option("-v", "--verbose", is_flag=True, envvar="SENTRO_VERBOSE",
                     help="Show every finding (including informational ones), details and metadata.")(f)
    f = click.option("--config", "config_file", type=click.Path(exists=True, dir_okay=False, path_type=Path),
                     default=None, help="Path to a TOML config file.")(f)
    f = click.option("-j", "--jobs", type=click.IntRange(1, 16), default=4, show_default=True,
                     help="Packages scanned in parallel.")(f)
    f = click.option("--output-format", type=click.Choice(["text", "json"]), default=None,
                     envvar="SENTRO_OUTPUT_FORMAT", help="Report format.")(f)
    f = click.option("-f", "--file", "dep_files", multiple=True,
                     type=click.Path(exists=True, dir_okay=False, path_type=Path),
                     help="Dependency file to scan: pyproject.toml or a requirements file. Repeatable.")(f)
    f = click.option("-r", "--requirements", "requirement_files", multiple=True,
                     type=click.Path(exists=True, dir_okay=False, path_type=Path),
                     help="Requirements file to scan. Repeatable.")(f)
    return f


@dataclass
class _Targets:
    deps: list[Dependency] = field(default_factory=list)
    skipped: list[SkippedEntry] = field(default_factory=list)
    installer_args: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    requirement_files: list[Path] = field(default_factory=list)
    cli_packages: list[str] = field(default_factory=list)
    from_files: bool = False

    def add(self, dep: Dependency) -> None:
        key = dep.name.lower().replace("_", "-").replace(".", "-")
        if all(d.name.lower().replace("_", "-").replace(".", "-") != key for d in self.deps):
            self.deps.append(dep)


def _collect_targets(
    args: tuple[str, ...],
    requirement_files: tuple[Path, ...],
    dep_files: tuple[Path, ...],
    main_only: bool,
) -> _Targets:
    targets = _Targets()

    def add_file(path: Path, as_requirements: bool = False) -> None:
        try:
            ds = parse_requirements(path) if as_requirements else load_dependency_file(path, main_only=main_only)
        except DependencyFileError as exc:
            raise click.UsageError(str(exc))
        targets.from_files = True
        targets.sources.append(str(path))
        for d in ds.dependencies:
            targets.add(d)
        targets.skipped.extend(ds.skipped)
        targets.installer_args.extend(a for a in ds.installer_args if a not in targets.installer_args)
        if path.suffix != ".toml":
            targets.requirement_files.append(path)

    for arg in args:
        if looks_like_dependency_file(arg):
            add_file(Path(arg))
            continue
        try:
            req = Requirement(arg)
        except InvalidRequirement:
            raise click.UsageError(f"'{arg}' is neither a valid package specifier nor an existing file.")
        if req.url:
            raise click.UsageError(f"'{arg}': direct URL requirements cannot be scanned.")
        targets.cli_packages.append(arg)
        targets.add(Dependency(
            name=req.name, specifier=str(req.specifier), extras=tuple(sorted(req.extras)),
            marker=str(req.marker) if req.marker else None, source="command line",
        ))
    for path in requirement_files:
        add_file(path, as_requirements=True)
    for path in dep_files:
        add_file(path)
    return targets


def _make_config(strict: bool, output_format: Optional[str], verbose: bool, config_file: Optional[Path]) -> Config:
    overrides: dict = {}
    if strict:
        overrides["strict"] = True
    if output_format:
        overrides["output_format"] = output_format
    if verbose:
        overrides["verbose"] = True
    return load_config(cli_overrides=overrides, config_file=config_file)


def _scan_all(
    orchestrator: ScanOrchestrator,
    deps: list[Dependency],
    jobs: int,
    config: Config,
) -> list[ScanReport | ScanError]:
    """Scan dependencies concurrently, keeping input order."""

    def one(dep: Dependency) -> ScanReport | ScanError:
        try:
            pinned = dep.pinned_version
            report = orchestrator.scan_package(dep.name, pinned, None if pinned else (dep.specifier or None))
            if isinstance(report, ScanReport) and report.requested is None:
                report.requested = dep.display
            return report
        except ScanError as exc:
            return exc
        except Exception as exc:  # one broken package must not abort the batch
            return ScanError(f"{exc.__class__.__name__}: {exc}")

    total = len(deps)
    if total == 1:
        with _console.status(f"Scanning [bold]{deps[0].display}[/bold]...", spinner="dots"):
            return [one(deps[0])]

    results: list[ScanReport | ScanError] = []
    with _console.status(f"Scanning {total} packages...", spinner="dots") as status:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            for i, res in enumerate(pool.map(one, deps), 1):
                results.append(res)
                status.update(f"Scanning packages... {i}/{total}")
                if config.verbose:
                    label = res.risk_level(config.thresholds).value if isinstance(res, ScanReport) else "ERROR"
                    _console.print(f"[dim]  [{i}/{total}] {deps[i - 1].display}: {label}[/dim]", highlight=False)
    return results


def _render_results(
    targets: _Targets,
    results: list[ScanReport | ScanError],
    config: Config,
) -> tuple[list[ScanReport], list[tuple[str, str]]]:
    reports = [r for r in results if isinstance(r, ScanReport)]
    errors = [(d.display, str(r)) for d, r in zip(targets.deps, results) if isinstance(r, ScanError)]
    skipped = [(s.entry, s.source, s.reason) for s in targets.skipped]
    batch = targets.from_files or len(targets.deps) > 1

    if config.output_format == "json":
        if batch:
            click.echo(render_json_batch(reports, errors, skipped, config.thresholds,
                                         verbose=config.verbose, sources=targets.sources))
        else:
            for r in reports:
                render_report(r, config)
            for name, msg in errors:
                _console.print(f"[red]Error scanning {name}: {msg}[/red]")
        return reports, errors

    out = Console()
    if targets.sources:
        _console.print(f"[dim]Dependencies from:[/dim] {', '.join(targets.sources)}", highlight=False)
    for r in reports:
        render_report(r, config, console=out, compact=batch)
    if batch:
        render_text_summary(reports, errors, skipped, config.thresholds, out)
    else:
        for name, msg in errors:
            _console.print(f"[red]Error scanning {name}: {msg}[/red]")
    return reports, errors


def _levels(reports: list[ScanReport], config: Config) -> tuple[list[ScanReport], list[ScanReport]]:
    danger = [r for r in reports if r.risk_level(config.thresholds) == RiskLevel.DANGER]
    warning = [r for r in reports if r.risk_level(config.thresholds) == RiskLevel.WARNING]
    return danger, warning


# ---------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------

@cli.command(name="analyze")
@click.argument("targets", nargs=-1, metavar="[PACKAGE|FILE]...")
@_scan_options
@click.option("--main-only", is_flag=True,
              help="pyproject.toml: scan only runtime dependencies (skip extras, groups, dev and build deps).")
@click.option("--strict", is_flag=True, envvar="SENTRO_STRICT",
              help="Exit with code 1 on WARNING as well as DANGER.")
def analyze_cmd(
    targets: tuple[str, ...],
    requirement_files: tuple[Path, ...],
    dep_files: tuple[Path, ...],
    output_format: Optional[str],
    jobs: int,
    config_file: Optional[Path],
    verbose: bool,
    main_only: bool,
    strict: bool,
) -> None:
    """Scan packages or dependency files without installing anything.

    With no arguments, scans pyproject.toml and requirements*.txt in the
    current directory. Arguments can be package specifiers or file paths.

    \b
    Examples:
      sentro analyze
      sentro analyze requests "django>=4.2,<5"
      sentro analyze requirements.txt
      sentro analyze -f pyproject.toml --main-only
      sentro analyze -r requirements.txt --output-format json

    \b
    Exit codes:
      0  nothing dangerous found
      1  at least one package scored DANGER (or WARNING with --strict)
      2  invalid input, or some packages could not be scanned
    """
    config = _make_config(strict, output_format, verbose, config_file)
    tg = _collect_targets(targets, requirement_files, dep_files, main_only)

    if not targets and not requirement_files and not dep_files:
        found = discover_dependency_files(Path.cwd())
        if not found:
            _console.print(
                "[red]Nothing to analyze.[/red] Pass package names or a dependency file, e.g.\n"
                "  sentro analyze requests\n  sentro analyze requirements.txt\n"
                "  sentro analyze -f pyproject.toml"
            )
            sys.exit(EXIT_ERROR)
        tg = _collect_targets(tuple(str(p) for p in found), (), (), main_only)

    if not tg.deps:
        _console.print("[yellow]No scannable dependencies found.[/yellow]")
        for s in tg.skipped:
            _console.print(f"  [dim]skipped {s.entry} ({s.source}): {s.reason}[/dim]")
        sys.exit(EXIT_OK if not tg.skipped else EXIT_ERROR)

    orchestrator = ScanOrchestrator(config=config)
    results = _scan_all(orchestrator, tg.deps, jobs, config)
    reports, errors = _render_results(tg, results, config)

    danger, warning = _levels(reports, config)
    if danger or (config.strict and warning):
        sys.exit(EXIT_RISK)
    sys.exit(EXIT_ERROR if errors else EXIT_OK)


# ---------------------------------------------------------------------------
# install
# ---------------------------------------------------------------------------

@cli.command(
    name="install",
    context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
)
@click.argument("targets", nargs=-1, metavar="[PACKAGE]...")
@_scan_options
@click.option("--strict", is_flag=True, envvar="SENTRO_STRICT",
              help="Never prompt: block if any package scores WARNING or DANGER, or cannot be scanned.")
@click.option("-y", "--yes", is_flag=True,
              help="Install without asking even if a package scores DANGER.")
@click.option("--skip-scan", is_flag=True, help="Skip scanning and run the installer directly.")
@click.option("--no-install", is_flag=True, hidden=True, help="Deprecated: use `sentro analyze`.")
@click.option(
    "--installer",
    type=click.Choice(["pip", "uv", "conda", "mamba", "poetry", "pipenv", "pdm", "auto"]),
    default="auto", envvar="SENTRO_INSTALLER", show_default=True,
    help="Package installer to use after scanning.",
)
@click.pass_context
def install_cmd(
    ctx: click.Context,
    targets: tuple[str, ...],
    requirement_files: tuple[Path, ...],
    dep_files: tuple[Path, ...],
    output_format: Optional[str],
    jobs: int,
    config_file: Optional[Path],
    verbose: bool,
    strict: bool,
    yes: bool,
    skip_scan: bool,
    no_install: bool,
    installer: str,
) -> None:
    """Scan PACKAGES, then install them if nothing dangerous is found.

    If a package scores DANGER you are asked for confirmation (in
    non-interactive shells the installation is blocked unless --yes is given).
    To only scan, use `sentro analyze`.

    Options sentro does not know (e.g. --index-url, --upgrade) are passed to
    the installer unchanged. -f pyproject.toml installs the runtime
    dependencies declared in the file.

    \b
    Examples:
      sentro install requests
      sentro install -r requirements.txt
      sentro install "django>=4.2" --installer uv
      sentro install mypkg --strict            # CI: fail on any risk
    """
    config = _make_config(strict, output_format, verbose, config_file)
    packages, passthrough = _split_installer_options(targets)
    passthrough += list(ctx.args)
    tg = _collect_targets(tuple(packages), requirement_files, dep_files, main_only=True)

    if not tg.deps and not tg.requirement_files:
        _console.print("[red]Error: no packages specified.[/red] Pass package names, -r requirements.txt "
                       "or -f pyproject.toml.")
        sys.exit(EXIT_RISK)

    resolved_installer = _resolve_installer(installer)
    install_args = _install_arguments(tg, resolved_installer)

    if skip_scan:
        _console.print("[yellow]Scanning skipped (--skip-scan).[/yellow]")
        sys.exit(_forward_to_installer(resolved_installer, install_args, passthrough, verbose=config.verbose))

    orchestrator = ScanOrchestrator(config=config)
    results = _scan_all(orchestrator, tg.deps, jobs, config) if tg.deps else []
    reports, errors = _render_results(tg, results, config)
    danger, warning = _levels(reports, config)

    if no_install:
        _console.print("[dim]--no-install is deprecated; use `sentro analyze` instead.[/dim]")
        sys.exit(EXIT_RISK if danger and config.strict else EXIT_OK)

    if config.strict and (danger or warning or errors):
        problems = [r.package_name for r in danger + warning] + [n for n, _ in errors]
        _console.print(
            f"[bold red]Installation BLOCKED[/bold red] (--strict): {', '.join(problems)}"
        )
        sys.exit(EXIT_RISK)

    if danger and not yes:
        names = ", ".join(f"{r.package_name} {r.package_version}" for r in danger)
        if sys.stdin.isatty():
            if not click.confirm(
                click.style(f"DANGER: {names}. Install anyway?", fg="red", bold=True),
                default=False, err=True,
            ):
                _console.print("[bold red]Installation cancelled.[/bold red]")
                sys.exit(EXIT_RISK)
        else:
            _console.print(
                f"[bold red]Installation BLOCKED[/bold red] — DANGER: {names}. "
                "Re-run with --yes to install anyway."
            )
            sys.exit(EXIT_RISK)

    if errors:
        _console.print(f"[yellow]Warning:[/yellow] {len(errors)} package(s) could not be scanned and "
                       "will be installed unverified.")
    if tg.skipped and not tg.requirement_files:
        _console.print(f"[yellow]Note:[/yellow] {len(tg.skipped)} entr(y/ies) could not be scanned or "
                       "installed by sentro (URL / editable / local path).")

    rc = _forward_to_installer(resolved_installer, install_args, passthrough, verbose=config.verbose)
    if rc == 0:
        _console.print(f"[green]✓ Installed via {resolved_installer.value}.[/green]")
    sys.exit(rc)


@cli.command(name="detect-installer")
def detect_installer_cmd() -> None:
    """Show which package installer would be used automatically."""
    inst = detect_installer()
    click.echo(f"Detected installer: {inst.value}")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

# pip / uv options that take a value, so `--index-url URL` stays together.
_INSTALLER_VALUE_OPTS = frozenset({
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-c", "--constraint",
    "--trusted-host", "-t", "--target", "--prefix", "--root", "--platform", "--python-version",
    "--implementation", "--abi", "--no-binary", "--only-binary", "--upgrade-strategy",
    "--progress-bar", "--python", "-p", "--src", "--cache-dir", "--proxy", "--timeout",
    "--retries", "--cert", "--client-cert", "--config-settings", "-C", "--index-strategy",
    "--resolution", "--prerelease", "--extra", "--group",
})


def _split_installer_options(args: tuple[str, ...]) -> tuple[list[str], list[str]]:
    """Separate package specifiers from installer options (click hands unknown
    options to the variadic argument)."""
    packages: list[str] = []
    passthrough: list[str] = []
    it = iter(args)
    for arg in it:
        if arg.startswith("-"):
            passthrough.append(arg)
            if arg in _INSTALLER_VALUE_OPTS:
                nxt = next(it, None)
                if nxt is not None:
                    passthrough.append(nxt)
        else:
            packages.append(arg)
    return packages, passthrough


def _install_arguments(tg: _Targets, installer: InstallerType) -> list[str]:
    """What to hand to the installer.

    pip and uv understand ``-r file`` themselves, which keeps hashes, index
    options and editable/URL entries intact. Other installers get the parsed
    requirement strings.
    """
    if installer in (InstallerType.PIP, InstallerType.UV) and tg.requirement_files:
        args = list(tg.cli_packages)
        args += [d.requirement for d in tg.deps if d.source.endswith("]")]  # from pyproject (-f)
        for p in tg.requirement_files:
            args += ["-r", str(p)]
        return args
    args = [d.requirement for d in tg.deps]
    if installer in (InstallerType.PIP, InstallerType.UV):
        args += tg.installer_args
    return args


def _resolve_installer(installer_str: str) -> InstallerType:
    if installer_str == "auto":
        return detect_installer()
    for inst in InstallerType:
        if inst.value == installer_str:
            return inst
    return InstallerType.PIP


def _parse_requirements(path: Path) -> list[str]:
    """Backward-compatible helper: requirement strings from a requirements file."""
    return [d.requirement for d in parse_requirements(path).dependencies]


def _forward_to_installer(
    installer: InstallerType,
    packages: list[str],
    extra_args: list[str],
    verbose: bool = False,
) -> int:
    cmd = build_install_command(installer, packages, extra_args)
    if verbose:
        _console.print(f"[dim]Running:[/dim] {' '.join(cmd)}", highlight=False)
        return subprocess.run(cmd).returncode
    with _console.status(f"Installing via [bold]{installer.value}[/bold]...", spinner="dots"):
        result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        _console.print(f"[red]{installer.value} failed (exit {result.returncode}):[/red]")
        if result.stdout:
            _console.print(result.stdout, highlight=False, markup=False)
        if result.stderr:
            _console.print(result.stderr, highlight=False, markup=False)
    return result.returncode
