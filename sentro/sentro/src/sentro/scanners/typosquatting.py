"""Scanner: detect typosquatting via fuzzy name matching and homoglyphs.

A lookalike name alone is weak evidence: plenty of legitimate projects have
names close to popular ones (``boto3`` / ``boto``, ``pytest-mock``...). The
scanner therefore weighs the match by reputation:

* established package (long history, many downloads) → not reported;
* new or barely downloaded package with a lookalike name → DANGER;
* anything in between → WARNING.
"""

from __future__ import annotations

import difflib
import re
from functools import lru_cache
from pathlib import Path

from ..models import Finding, PackageFiles, Severity
from ..reputation import Reputation, compute_reputation
from .base import BaseScanner

_TYPOSQUAT_SUFFIXES = (
    "-dev", "-test", "-staging", "-fork", "-fix", "-patch",
    "-backup", "-old", "-new", "-copy", "-clone", "-fake",
    "2", "3", "4",
)
_ASCII_RE = re.compile(r'^[\x00-\x7F]+$')
_FUZZY_CUTOFF = 0.85


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]", "", name).lower()


@lru_cache(maxsize=1)
def _load_popular_packages() -> tuple[str, ...]:
    data_path = Path(__file__).parent.parent / "data" / "popular_packages.txt"
    if not data_path.exists():
        return ()
    text = data_path.read_text(encoding="utf-8")
    return tuple(
        line.strip().lower() for line in text.splitlines()
        if line.strip() and not line.startswith("#")
    )


class TyposquattingScanner(BaseScanner):
    name = "typosquatting"
    description = "Detects package names that closely resemble popular packages"

    def __init__(self) -> None:
        self._popular = list(_load_popular_packages())
        self._norm_to_orig = {_normalize(p): p for p in self._popular}

    def scan(self, package: PackageFiles) -> list[Finding]:
        name = package.name
        findings = self._check_homoglyphs(name)

        norm = _normalize(name)
        if norm in self._norm_to_orig:
            return findings  # this IS a popular package

        rep = compute_reputation(package.pypi_metadata, package.download_stats) if package.pypi_metadata else None
        if rep is not None and rep.established:
            return findings  # long-lived, widely used: not a typosquat

        match = self._suffix_match(name) or self._fuzzy_match(norm)
        if match is None:
            return findings
        target, how = match
        severity, score, extra = _weigh(rep)
        findings.append(Finding(
            scanner=self.name,
            severity=severity,
            title=f"Package name resembles popular package(s): {target}",
            detail=(
                f"'{name}' {how} '{target}'. Typosquatting packages rely on developers "
                f"mistyping popular names.{extra}"
            ),
            score=score,
        ))
        return findings

    def _check_homoglyphs(self, name: str) -> list[Finding]:
        if _ASCII_RE.match(name):
            return []
        non_ascii = [c for c in name if ord(c) > 127]
        return [Finding(
            scanner=self.name,
            severity=Severity.DANGER,
            title="Non-ASCII characters in package name",
            detail=(
                f"Package name contains non-ASCII characters: {non_ascii!r}. This is a homoglyph "
                "attack — Unicode lookalikes (Cyrillic, Greek, ...) of ASCII letters."
            ),
            score=70,
        )]

    def _suffix_match(self, name: str) -> tuple[str, str] | None:
        lower = name.lower()
        for suffix in _TYPOSQUAT_SUFFIXES:
            if lower.endswith(suffix):
                base = _normalize(lower[: -len(suffix)])
                if base in self._norm_to_orig:
                    return self._norm_to_orig[base], f"is the popular package plus a '{suffix}' suffix:"
        return None

    def _fuzzy_match(self, norm: str) -> tuple[str, str] | None:
        if not self._popular or len(norm) < 4:
            return None
        matches = difflib.get_close_matches(norm, list(self._norm_to_orig), n=3, cutoff=_FUZZY_CUTOFF)
        if not matches:
            return None
        return ", ".join(self._norm_to_orig[m] for m in matches), "is very similar to"


def _weigh(rep: Reputation | None) -> tuple[Severity, int, str]:
    if rep is None:
        return Severity.WARNING, 35, ""
    young = rep.age_days is not None and rep.age_days < 90
    unknown = rep.downloads_last_month is not None and rep.downloads_last_month < 1_000
    if young or (unknown and rep.release_count <= 3):
        return (
            Severity.DANGER, 60,
            " Combined with a very recent / barely downloaded package this is a strong typosquatting signal.",
        )
    return Severity.WARNING, 30, ""
