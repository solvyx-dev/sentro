"""Rich-based terminal reporter."""

from __future__ import annotations

from typing import Sequence

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from ..models import RiskLevel, ScanReport, Severity

_SEVERITY_COLORS = {
    Severity.INFO: "blue",
    Severity.WARNING: "yellow",
    Severity.DANGER: "red",
}

_RISK_STYLE = {
    RiskLevel.SAFE: "green",
    RiskLevel.WARNING: "yellow",
    RiskLevel.DANGER: "red",
}

_RISK_MARK = {
    RiskLevel.SAFE: "[green]✓[/green]",
    RiskLevel.WARNING: "[yellow]![/yellow]",
    RiskLevel.DANGER: "[red]✗[/red]",
}


def render_text_report(
    report: ScanReport,
    thresholds: dict,
    console: Console | None = None,
    verbose: bool = False,
    compact: bool = False,
) -> None:
    """Render one package report.

    ``compact`` (used for batch scans) prints SAFE packages as a single line.
    INFO findings are only listed with ``verbose``.
    """
    if console is None:
        console = Console()

    level = report.risk_level(thresholds)
    style = _RISK_STYLE[level]
    shown = report.findings if verbose else report.notable_findings
    hidden_info = len(report.findings) - len(shown)

    if compact and level == RiskLevel.SAFE and not verbose:
        console.print(
            f"  {_RISK_MARK[level]} [bold]{escape(report.package_name)}[/bold] "
            f"{escape(report.package_version)}  [{style}]SAFE[/{style}] [dim](score {report.risk_score})[/dim]",
            highlight=False,
        )
        return

    header_lines = [
        f"  Package : [bold]{escape(report.package_name)}[/bold] {escape(report.package_version)}",
        f"  PyPI    : {'[green]verified[/green]' if report.pypi_verified else '[red]NOT FOUND[/red]'}",
        f"  Risk    : [{style}]{level.value}[/{style}]  (score {report.risk_score}/100)",
    ]
    if report.requested and report.requested != report.package_name and verbose:
        header_lines.insert(1, f"  Request : {escape(report.requested)}")
    if verbose:
        if report.age_days is not None:
            header_lines.append(f"  Age     : {report.age_days} day(s) old")
        last_month = report.download_stats.get("last_month")
        if last_month is not None:
            header_lines.append(f"  Downloads last month : {last_month:,}")
        if report.trust_factor != 1.0:
            header_lines.append(f"  Trust factor         : {report.trust_factor:.0%}")

    console.print(Panel("\n".join(header_lines), title="sentro scan", border_style=style, expand=False))

    if not shown:
        msg = "  [green]No issues found.[/green]"
        if hidden_info:
            msg += f" [dim]({hidden_info} informational note(s); use -v to show)[/dim]"
        console.print(msg + "\n")
        return

    if verbose and report.scanner_summary:
        summary_table = Table(box=box.SIMPLE, show_header=True, header_style="bold dim")
        summary_table.add_column("Scanner", width=24)
        summary_table.add_column("INFO", width=6, justify="right")
        summary_table.add_column("WARNING", width=8, justify="right")
        summary_table.add_column("DANGER", width=7, justify="right")
        for scanner_name, counts in sorted(report.scanner_summary.items()):
            summary_table.add_row(
                scanner_name,
                str(counts.get("INFO", 0)) if counts.get("INFO", 0) else "-",
                f"[yellow]{counts.get('WARNING', 0)}[/yellow]" if counts.get("WARNING", 0) else "-",
                f"[red]{counts.get('DANGER', 0)}[/red]" if counts.get("DANGER", 0) else "-",
            )
        console.print(summary_table)

    table = Table(box=box.SIMPLE, show_header=True, header_style="bold")
    table.add_column("Severity", style="bold", width=8)
    table.add_column("Scanner", width=20)
    table.add_column("Finding")
    if verbose:
        table.add_column("Detail")
    table.add_column("Location", overflow="fold")

    order = {Severity.DANGER: 0, Severity.WARNING: 1, Severity.INFO: 2}
    for finding in sorted(shown, key=lambda f: (order[f.severity], -f.score)):
        color = _SEVERITY_COLORS[finding.severity]
        location = finding.file_path or ""
        if finding.line_number:
            location += f":{finding.line_number}"
        row = [f"[{color}]{finding.severity.value}[/{color}]", finding.scanner, escape(finding.title)]
        if verbose:
            row.append(escape(finding.detail))
        row.append(escape(location))
        table.add_row(*row)
    console.print(table)

    if hidden_info:
        console.print(f"  [dim]+ {hidden_info} informational note(s) hidden; use -v to show them.[/dim]")

    snippet_levels = {Severity.DANGER, Severity.WARNING} if verbose else {Severity.DANGER}
    for finding in shown:
        if finding.severity in snippet_levels and finding.code_snippet:
            color = _SEVERITY_COLORS[finding.severity]
            console.print(Panel(
                f"[dim]{escape(finding.file_path or '')}:{finding.line_number or ''}[/dim]\n"
                f"[{color}]{escape(finding.code_snippet)}[/{color}]",
                title=f"[{color}]{escape(finding.title)}[/{color}]",
                border_style=color,
            ))
    console.print()


def render_text_summary(
    reports: Sequence[ScanReport],
    errors: Sequence[tuple[str, str]],
    skipped: Sequence[tuple[str, str, str]],
    thresholds: dict,
    console: Console,
) -> None:
    """Final table for batch scans (dependency files / several packages)."""
    console.print()
    flagged = [r for r in reports if r.risk_level(thresholds) != RiskLevel.SAFE]
    if flagged:
        table = Table(title="Packages needing attention", box=box.SIMPLE_HEAVY, title_justify="left", header_style="bold")
        table.add_column("Package")
        table.add_column("Version")
        table.add_column("Risk")
        table.add_column("Score", justify="right")
        table.add_column("Main finding", overflow="fold")
        order = {RiskLevel.DANGER: 0, RiskLevel.WARNING: 1, RiskLevel.SAFE: 2}
        for r in sorted(flagged, key=lambda r: (order[r.risk_level(thresholds)], -r.risk_score, r.package_name.lower())):
            level = r.risk_level(thresholds)
            style = _RISK_STYLE[level]
            top = r.notable_findings[0].title if r.notable_findings else ""
            table.add_row(
                escape(r.package_name), escape(r.package_version),
                f"[{style}]{level.value}[/{style}]", str(r.risk_score), escape(top),
            )
        console.print(table)

    counts = {lvl: 0 for lvl in RiskLevel}
    for r in reports:
        counts[r.risk_level(thresholds)] += 1
    parts = [
        f"{len(reports)} scanned",
        f"[green]{counts[RiskLevel.SAFE]} safe[/green]",
        f"[yellow]{counts[RiskLevel.WARNING]} warning[/yellow]",
        f"[red]{counts[RiskLevel.DANGER]} danger[/red]",
    ]
    if errors:
        parts.append(f"[magenta]{len(errors)} failed[/magenta]")
    if skipped:
        parts.append(f"[dim]{len(skipped)} not scanned[/dim]")
    console.print("  " + " · ".join(parts))

    for name, msg in errors:
        console.print(f"  [magenta]error[/magenta] {escape(name)}: {escape(msg)}")
    for entry, source, reason in skipped:
        console.print(f"  [dim]skipped {escape(entry)} ({escape(source)}): {escape(reason)}[/dim]")
    console.print()
