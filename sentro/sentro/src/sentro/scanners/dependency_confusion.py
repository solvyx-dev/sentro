"""Scanner: detect dependency confusion and stdlib name shadowing."""

from __future__ import annotations

import sys

from ..models import Finding, PackageFiles, Severity
from ..reputation import compute_reputation
from .base import BaseScanner

_STDLIB_NAMES: frozenset[str] = frozenset(
    n.lower() for n in getattr(sys, "stdlib_module_names", frozenset())
)


class DependencyConfusionScanner(BaseScanner):
    name = "dependency_confusion"
    description = "Detects stdlib name shadowing and packages absent from PyPI"

    def scan(self, package: PackageFiles) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._check_stdlib_shadowing(package))
        findings.extend(self._check_pypi_absence(package))
        return findings

    def _check_stdlib_shadowing(self, package: PackageFiles) -> list[Finding]:
        name = package.name
        if name.replace("-", "_").lower() not in _STDLIB_NAMES:
            return []
        rep = compute_reputation(package.pypi_metadata, package.download_stats) if package.pypi_metadata else None
        if rep is not None and rep.established:
            # Old backports such as `typing`, `dataclasses`, `enum34`-style
            # packages: obsolete and possibly harmful on modern Python, but not
            # an attack.
            return [Finding(
                scanner=self.name,
                severity=Severity.WARNING,
                title=f"Package name '{name}' shadows a Python stdlib module",
                detail=(
                    f"'{name}' has the same name as a standard library module. This looks like an "
                    "old backport; on this Python version it is unnecessary and may shadow the "
                    "built-in module."
                ),
                score=25,
            )]
        return [Finding(
            scanner=self.name,
            severity=Severity.DANGER,
            title=f"Package name '{name}' shadows a Python stdlib module",
            detail=(
                f"'{name}' is the same as a Python standard library module. Installing it would "
                "shadow the stdlib module for all code in this environment — a known supply-chain "
                "attack vector."
            ),
            score=80,
        )]

    def _check_pypi_absence(self, package: PackageFiles) -> list[Finding]:
        if package.pypi_metadata:
            return []
        return [Finding(
            scanner=self.name,
            severity=Severity.DANGER,
            title="Package not found on PyPI",
            detail=(
                f"'{package.name}' does not exist on PyPI. If it is an internal package, make sure "
                "your installer only resolves it from your private index: an attacker can publish "
                "a public package with the same name (dependency confusion)."
            ),
            score=60,
        )]
