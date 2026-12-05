"""Scanner: detect malicious install hooks in setup.py."""

from __future__ import annotations

import ast
import re

from ..models import Finding, PackageFiles, Severity
from ._common import (
    parse_source,
    CmdRisk,
    Payload,
    classify_payload,
    command_risk,
    contains,
    find_tainted_names,
    has_nosec,
    is_network_call,
    literal_text,
)
from .base import BaseScanner

_DANGEROUS_CALLS = frozenset({"system", "popen", "run", "call", "Popen", "check_output", "check_call", "getoutput"})
_DANGEROUS_MODULES = frozenset({"os", "subprocess", "commands"})


class SetupHooksScanner(BaseScanner):
    name = "setup_hooks"
    description = "Detects malicious install hooks and dangerous code in setup.py"

    def scan(self, package: PackageFiles) -> list[Finding]:
        if package.setup_py is None:
            return []

        try:
            source = package.setup_py.read_text(encoding="utf-8", errors="replace")
            tree = parse_source(source, "setup.py")
        except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
            return [Finding(
                scanner=self.name,
                severity=Severity.WARNING,
                title="setup.py cannot be parsed",
                detail=(
                    "setup.py is not valid Python for this interpreter. Old Python 2 packages do "
                    "this, but it can also be used to block analysis of install-time code."
                ),
                score=15,
                file_path="setup.py",
            )]

        findings: list[Finding] = []
        findings.extend(self._check_toplevel_dangerous_calls(tree, source))
        findings.extend(self._check_cmdclass_override(tree, source))
        findings.extend(self._check_dynamic_install_requires(tree, source))
        return findings

    def _check_toplevel_dangerous_calls(self, tree: ast.AST, source: str) -> list[Finding]:
        """Classify calls that run at module scope, i.e. on every ``pip install``.

        Legitimate setup.py files routinely do ``exec(open("pkg/version.py").read())``
        or ``subprocess.check_output(["git", "describe"])``; those are not reported.
        """
        findings: list[Finding] = []
        lines = source.splitlines()
        tainted = find_tainted_names(tree)
        visitor = _ToplevelCallVisitor()
        visitor.visit(tree)
        for node in visitor.dangerous_calls:
            if has_nosec(lines, node.lineno):
                continue
            func = node.func
            arg = node.args[0] if node.args else None
            if isinstance(func, ast.Name):  # exec / eval
                payload = classify_payload(arg, tainted) if arg is not None else Payload.OPAQUE
                if payload in (Payload.DECODED, Payload.REMOTE):
                    sev, score, why = Severity.DANGER, 70, (
                        "setup.py executes decoded or downloaded code at install time."
                    )
                elif payload == Payload.SUSPICIOUS_LITERAL:
                    sev, score, why = Severity.DANGER, 50, (
                        "setup.py executes a hidden snippet that touches the OS or network at install time."
                    )
                elif payload == Payload.OPAQUE:
                    sev, score, why = Severity.WARNING, 20, (
                        "setup.py executes a computed value at install time. Review where it comes from."
                    )
                else:
                    continue  # literal / local version file: standard practice
            else:  # os.system / subprocess.*
                text = literal_text(arg)
                risk = command_risk(text)
                if risk != CmdRisk.NONE:
                    sev, score, why = Severity.DANGER, 60, (
                        "setup.py runs a network, reconnaissance or download-and-execute command "
                        "at install time. Legitimate packages do not need this."
                    )
                elif text is not None and _ROUTINE_CMD_RE.match(text):
                    continue
                else:
                    sev, score, why = Severity.WARNING, 20, (
                        "setup.py runs a shell command at install time. This is sometimes used by "
                        "build scripts; review the command."
                    )
            findings.append(Finding(
                scanner=self.name,
                severity=sev,
                title="Dangerous module-level call in setup.py",
                detail=why,
                score=score,
                file_path="setup.py",
                line_number=node.lineno,
                code_snippet=lines[node.lineno - 1].strip()[:200] if node.lineno <= len(lines) else None,
            ))
        return findings

    def _check_cmdclass_override(self, tree: ast.AST, source: str) -> list[Finding]:
        """Note setup(cmdclass={...}). Extremely common (build_ext, custom builds),
        so it is informational only — dangerous code inside the command classes
        is caught by the malicious_code scanner."""
        findings: list[Finding] = []
        lines = source.splitlines()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            is_setup = (isinstance(func, ast.Name) and func.id == "setup") or (
                isinstance(func, ast.Attribute) and func.attr == "setup"
            )
            if not is_setup:
                continue
            for kw in node.keywords:
                if kw.arg == "cmdclass" and not has_nosec(lines, node.lineno):
                    findings.append(Finding(
                        scanner=self.name,
                        severity=Severity.INFO,
                        title="setup.py overrides setup commands (cmdclass)",
                        detail=(
                            "cmdclass lets custom code run during pip install. Common for C "
                            "extensions and custom builds."
                        ),
                        score=0,
                        file_path="setup.py",
                        line_number=node.lineno,
                    ))
        return findings

    def _check_dynamic_install_requires(self, tree: ast.AST, source: str) -> list[Finding]:
        """Flag install_requires computed by running commands or fetching URLs.

        Reading requirements.txt is standard practice and is not reported.
        """
        findings: list[Finding] = []
        lines = source.splitlines()
        assigned: dict[str, ast.AST] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        assigned[t.id] = node.value

        for node in ast.walk(tree):
            if not isinstance(node, ast.keyword) or node.arg != "install_requires":
                continue
            val = node.value
            line_no = getattr(val, "lineno", None)
            if has_nosec(lines, line_no) or isinstance(val, (ast.List, ast.Tuple)):
                continue
            exprs = [val] + [assigned[n.id] for n in ast.walk(val) if isinstance(n, ast.Name) and n.id in assigned]
            if not any(contains(e, _is_command_or_network_call) for e in exprs):
                continue
            findings.append(Finding(
                scanner=self.name,
                severity=Severity.WARNING,
                title="install_requires is computed dynamically",
                detail=(
                    "install_requires is built by running a command or fetching a URL at install "
                    "time, which can hide injected dependencies."
                ),
                score=25,
                file_path="setup.py",
                line_number=line_no,
            ))
        return findings


_ROUTINE_CMD_RE = re.compile(r"^\s*(git|hg|svn|make|cmake|pkg-config|[\w.\-]+\s+--version)\b", re.IGNORECASE)


def _is_command_or_network_call(node: ast.AST) -> bool:
    if is_network_call(node):
        return True
    return isinstance(node, ast.Call) and _is_shell_call(node)


def _is_shell_call(node: ast.Call) -> bool:
    func = node.func
    return (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id in _DANGEROUS_MODULES
        and func.attr in _DANGEROUS_CALLS
    )


class _ToplevelCallVisitor(ast.NodeVisitor):
    """Collects dangerous calls at module scope (depth 0)."""

    def __init__(self) -> None:
        self.dangerous_calls: list[ast.Call] = []
        self._depth = 0

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._depth += 1
        self.generic_visit(node)
        self._depth -= 1

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._depth += 1
        self.generic_visit(node)
        self._depth -= 1

    def visit_Call(self, node: ast.Call) -> None:
        if self._depth == 0 and _is_dangerous_call(node):
            self.dangerous_calls.append(node)
        self.generic_visit(node)


def _is_dangerous_call(node: ast.Call) -> bool:
    func = node.func
    # os.system(...), subprocess.run(...), etc.
    if (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id in _DANGEROUS_MODULES
        and func.attr in _DANGEROUS_CALLS
    ):
        return True
    # exec(...) / eval(...)
    if isinstance(func, ast.Name) and func.id in {"exec", "eval"}:
        return True
    return False
