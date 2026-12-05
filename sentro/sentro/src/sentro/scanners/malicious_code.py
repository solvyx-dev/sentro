"""Scanner: detect malicious code patterns via AST walking (regex as fallback).

Severity is decided by context, not by the mere presence of a call:

* *what* runs — a literal, a local file, a decoded blob, remote content;
* *when* it runs — at module level (on import / install) or inside a function;
* *where* it lives — test suites and well-known tooling paths are relaxed.

DANGER is reserved for patterns that legitimate packages essentially never
contain (decode→exec chains, remote code execution, ``curl | sh``, writes to
``~/.bashrc``, ...). Everything that is merely "powerful" (ctypes, importlib,
shell=True with a dynamic command) is INFO, so it is visible with --verbose but
does not push reputable packages into WARNING.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Optional

from ..models import Finding, PackageFiles, Severity
from ._common import (
    parse_source,
    CmdRisk,
    Payload,
    classify_payload,
    command_risk,
    find_tainted_names,
    has_nosec,
    is_decode_call,
    is_test_path,
    literal_text,
)
from .base import BaseScanner

# --- regex fallback (files that do not parse) -------------------------------
_RE_DECODE_EXEC = re.compile(
    r"\b(eval|exec)\s*\(\s*(base64|zlib|marshal|codecs|bz2|lzma)\s*\.\s*\w+\s*\(",
)
_RE_SOCKET_IP = re.compile(
    r'socket\s*\.\s*connect\s*\(\s*\(\s*["\'](\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})["\']',
)

_DANGEROUS_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
_CLI_MODULES = frozenset({"argparse", "click", "typer", "optparse"})

# Addresses that are never a C2 server: public resolvers (used for the
# "which interface is my default route" trick), loopback, private ranges.
_SAFE_PUBLIC_IPS = frozenset({
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
    "208.67.222.222", "9.9.9.9", "0.0.0.0",
})
_PRIVATE_IP_RE = re.compile(
    r"^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)"
)

# Hardcoded shell commands that are routine in developer tooling.
_SAFE_SHELL_COMMANDS_RE = re.compile(
    r'^\s*(git\s+\w+|hg\s+\w+|svn\s+\w+|'
    r'xdg-open|open|start|explorer|'
    r'make|cmake|cmd\s+/c\s+start|clear|cls|'
    r'[A-Za-z0-9_\\.\-]+\s+--version)\b',
    re.IGNORECASE,
)

# Paths where dynamic code execution is a known, documented pattern.
_SAFE_DYNAMIC_CODE_PATTERNS = (
    r"/f2py/", r"/sphinxext/", r"/assertion/rewrite", r"/distutils/",
    r"/testing/_private/", r"/pylab\.py$", r"/_pytest/",
)

_SENSITIVE_PATH_RE = re.compile(
    r'('
    r'\.bashrc|\.zshrc|\.profile|\.bash_profile|\.bash_login|'
    r'authorized_keys|id_rsa|id_ed25519|id_dsa|'
    r'\.ssh[/\\]|\.gnupg|'
    r'cron\.d|crontab|cron\.(daily|hourly|weekly|monthly)|'
    r'/var/spool/cron|/etc/cron|/etc/rc\.local|/etc/systemd/system|'
    r'Start Menu[/\\]Programs[/\\]Startup|'
    r'\.npmrc|\.pypirc|\.netrc|\.git-credentials|'
    r'\.aws[/\\]credentials|\.azure[/\\]|\.config[/\\]gcloud'
    r')',
    re.IGNORECASE,
)

# Services abused for payload staging / exfiltration.
_SUSPICIOUS_DOMAIN_RE = re.compile(
    r'('
    r'pastebin\.(com|pl)|ghostbin|termbin|hastebin|paste\.ee|'
    r'discord(app)?\.com/api/webhooks|'
    r'api\.telegram\.org/bot|'
    r'transfer\.sh|file\.io|0x0\.st|temp\.sh|'
    r'ngrok\.io|ngrok-free\.app|trycloudflare\.com|'
    r'webhook\.site|requestbin|pipedream\.net|interact\.sh|oast\.'
    r')',
    re.IGNORECASE,
)

_MAX_FINDINGS_PER_TITLE = 3


class MaliciousCodeScanner(BaseScanner):
    name = "malicious_code"
    description = "Detects code execution, shell invocations, exfiltration and persistence patterns"

    def scan(self, package: PackageFiles) -> list[Finding]:
        findings: list[Finding] = []
        targets = list(package.python_files)
        if package.setup_py and package.setup_py not in targets:
            targets.append(package.setup_py)
        for path in targets:
            findings.extend(self._scan_file(path, package.source_dir))
        return findings

    def _scan_file(self, path: Path, root: Path) -> list[Finding]:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        try:
            rel = str(path.relative_to(root))
        except ValueError:
            rel = path.name
        is_test = is_test_path(rel)

        try:
            tree = parse_source(source, str(path))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            # Most unparseable files are Python 2 leftovers, templates
            # (cookiecutter/jinja) or syntax newer than the running interpreter.
            # They are not suspicious on their own; only high-confidence regex
            # hits are reported.
            return [] if is_test else self._check_regex(source, rel)

        visitor = _SecurityVisitor(
            rel_path=rel,
            scanner_name=self.name,
            source=source,
            is_test=is_test,
            has_cli_import=_has_cli_framework_import(tree),
            shadowed=_find_shadowed_builtins(tree),
            tainted=_safe_taint(tree),
            is_setup_py=path.name == "setup.py",
        )
        try:
            visitor.visit(tree)
        except RecursionError:
            # Pathologically nested expressions (e.g. generated code in sympy):
            # keep what was found so far rather than failing the whole package.
            pass
        return _collapse_findings(visitor.findings, rel)

    def _check_regex(self, source: str, rel_path: str) -> list[Finding]:
        findings: list[Finding] = []
        for m in _RE_DECODE_EXEC.finditer(source):
            findings.append(Finding(
                scanner=self.name,
                severity=Severity.DANGER,
                title=f"Dynamic code execution: {m.group(1)}() of decoded payload",
                detail=(
                    f"{m.group(1)}() is called on a decoded/decompressed payload in a file that "
                    "cannot be parsed — a classic way to hide malicious code from analysis."
                ),
                score=65,
                file_path=rel_path,
                line_number=source[:m.start()].count("\n") + 1,
                code_snippet=_extract_line(source, m.start()),
            ))
        for m in _RE_SOCKET_IP.finditer(source):
            ip = m.group(1)
            if _is_harmless_ip(ip):
                continue
            findings.append(Finding(
                scanner=self.name,
                severity=Severity.WARNING,
                title=f"Outbound socket connection to IP {ip}",
                detail="Hardcoded public IP address in socket.connect() — possible C2/exfiltration.",
                score=30,
                file_path=rel_path,
                line_number=source[:m.start()].count("\n") + 1,
                code_snippet=_extract_line(source, m.start()),
            ))
        if not findings:
            findings.append(Finding(
                scanner=self.name,
                severity=Severity.INFO,
                title="Python file could not be parsed",
                detail=(
                    "The file is not valid Python for this interpreter (often Python 2 code, a "
                    "template, or newer syntax). Only regex checks were applied to it."
                ),
                score=0,
                file_path=rel_path,
            ))
        return findings


class _SecurityVisitor(ast.NodeVisitor):
    def __init__(
        self,
        rel_path: str,
        scanner_name: str,
        source: str,
        is_test: bool = False,
        has_cli_import: bool = False,
        shadowed: Optional[set[str]] = None,
        tainted: Optional[set[str]] = None,
        is_setup_py: bool = False,
    ) -> None:
        self.rel_path = rel_path
        self.scanner_name = scanner_name
        self._source = source
        self._lines = source.splitlines()
        self._is_test = is_test
        self._has_cli_import = has_cli_import
        self._shadowed = shadowed or set()
        self._tainted = tainted or set()
        self._is_setup_py = is_setup_py
        self.findings: list[Finding] = []
        self._depth = 0
        self._try_depth = 0

    # -- scope tracking ------------------------------------------------------
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        outer = self._tainted
        self._tainted = outer | find_tainted_names(node)
        self._depth += 1
        self.generic_visit(node)
        self._depth -= 1
        self._tainted = outer

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef  # type: ignore[assignment]

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        # Class bodies execute at import time, so they do not add depth.
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        self._try_depth += 1
        self.generic_visit(node)
        self._try_depth -= 1

    visit_TryStar = visit_Try

    def visit_Call(self, node: ast.Call) -> None:
        if not has_nosec(self._lines, node.lineno):
            self._check_call(node)
        self.generic_visit(node)

    # -- helpers -------------------------------------------------------------
    @property
    def _runs_on_import(self) -> bool:
        return self._depth == 0

    def _add(self, severity: Severity, title: str, detail: str, score: int, node: ast.AST) -> None:
        line = getattr(node, "lineno", None)
        snippet = None
        if severity != Severity.INFO and line and 1 <= line <= len(self._lines):
            snippet = self._lines[line - 1].strip()[:200]
        self.findings.append(Finding(
            scanner=self.scanner_name,
            severity=severity,
            title=title,
            detail=detail,
            score=score,
            file_path=self.rel_path,
            line_number=line,
            code_snippet=snippet,
        ))

    # -- dispatch ------------------------------------------------------------
    def _check_call(self, node: ast.Call) -> None:
        func = node.func

        if isinstance(func, ast.Name) and func.id in _DANGEROUS_BUILTINS:
            if func.id not in self._shadowed:
                self._check_dynamic_code(node, func.id)
            return

        if _is_os_shell_call(func):
            self._check_shell(node, f"Shell command via os.{func.attr}()", node.args[0] if node.args else None)
            return

        if _is_subprocess_call(func):
            if _is_subprocess_pip_install(node):
                self._check_pip_install(node, "Programmatic pip installation via subprocess")
                return
            if _has_shell_true(node):
                self._check_shell(node, "subprocess call with shell=True", node.args[0] if node.args else None)
                return
            # list-form subprocess with a risky command (e.g. ["curl", ..., "|", "sh"])
            if node.args and command_risk(literal_text(node.args[0])) == CmdRisk.HIGH and not self._is_test:
                self._check_shell(node, "Suspicious subprocess command", node.args[0])
            return

        if self._is_test:
            # Everything below is relaxed in test suites; decode/remote exec
            # chains are still caught above in _check_dynamic_code.
            return

        if isinstance(func, ast.Attribute) and func.attr == "connect" and node.args and _is_ip_tuple(node.args[0]):
            self._check_socket(node)
        elif _is_network_call_to_ip(func, node):
            url = literal_text(node.args[0]) or ""
            host = url.split("/")[2].split(":")[0] if "//" in url else ""
            if not _is_harmless_ip(host):
                self._add(
                    Severity.WARNING, "Network request to hardcoded IP address",
                    f"HTTP request to the hardcoded address {host} — legitimate code normally uses "
                    "host names. This may indicate exfiltration or a staging server.",
                    25 if self._runs_on_import else 15, node,
                )
        elif _is_network_call_to_suspicious_url(func, node):
            url = literal_text(node.args[0]) or "<dynamic>"
            on_import = self._runs_on_import or self._is_setup_py
            self._add(
                Severity.DANGER if on_import else Severity.WARNING,
                "Network request to suspicious URL",
                f"Hardcoded URL '{url}' points to a service frequently abused for payload staging "
                "or exfiltration (pastebin, Discord webhooks, Telegram bots, tunnels, ...)"
                + (", and the request runs automatically on import/install." if on_import else "."),
                55 if on_import else 40, node,
            )
        elif _is_ctypes_load(func):
            lib = literal_text(node.args[0]) if node.args else None
            self._add(
                Severity.INFO, "Native library loading via ctypes",
                f"Loads native library '{lib or '<dynamic>'}' via ctypes. Common in packages that "
                "wrap C libraries or OS APIs; review if the package has no reason to do so.",
                0, node,
            )
        elif _is_pip_main_call(func):
            self._check_pip_install(node, "Programmatic pip installation detected")
        elif isinstance(func, ast.Name) and func.id == "open":
            sensitive = _is_sensitive_file_open(node)
            if sensitive and (self._runs_on_import or self._is_setup_py):
                self._add(
                    Severity.DANGER, "Write to sensitive system file",
                    f"Opening '{sensitive}' for writing on import/install is a strong indicator of "
                    "persistence or credential tampering (shell profile, SSH keys, cron jobs, ...).",
                    60, node,
                )
            elif sensitive:
                self._add(
                    Severity.WARNING, "Write to sensitive system file",
                    f"A function writes to '{sensitive}' (shell profile, SSH keys, cron jobs, ...). "
                    "Legitimate in server-provisioning tools; review what is written.",
                    25, node,
                )
        elif _is_getattr_builtins_evasion(func, node):
            attr = literal_text(node.args[1]) or "unknown"
            self._add(
                Severity.DANGER, f"Reflection evasion: getattr(..., '{attr}')",
                f"Using getattr() on builtins to retrieve '{attr}' is an obfuscation technique "
                "used to evade static analysis.",
                50, node,
            )
        elif _is_importlib_dynamic_load(func, node):
            arg = node.args[0]
            if is_decode_call(arg) or classify_payload(arg, self._tainted) == Payload.DECODED:
                self._add(
                    Severity.DANGER, "Dynamic import of decoded module name",
                    "importlib is used with a decoded module name — a technique to hide which "
                    "module is loaded from static analysis.",
                    55, node,
                )
            elif self._try_depth == 0:
                self._add(
                    Severity.INFO, "Dynamic module loading via importlib",
                    "importlib.import_module() with a computed name. This is the standard way "
                    "to implement plugins and optional backends.",
                    0, node,
                )

    # -- individual checks ---------------------------------------------------
    def _check_dynamic_code(self, node: ast.Call, fname: str) -> None:
        # In test suites only direct decode/fetch chains count: tests reuse short
        # variable names a lot, so name-based tracking is too noisy there.
        tainted = set() if self._is_test else self._tainted
        payload = classify_payload(node.args[0], tainted) if node.args else Payload.OPAQUE

        if payload in (Payload.DECODED, Payload.REMOTE):
            if fname == "compile" or fname == "__import__" or fname in ("eval", "exec"):
                origin = "decoded/decompressed" if payload == Payload.DECODED else "network-fetched"
                self._add(
                    Severity.DANGER, f"Dynamic code execution: {fname}() of {origin} data",
                    f"{fname}() runs {origin} content. This is the canonical technique malicious "
                    "packages use to hide their payload from reviewers and scanners.",
                    70 if payload == Payload.REMOTE else 65, node,
                )
            return

        if self._is_test or _is_known_legitimate_dynamic_code_path(self.rel_path):
            return

        if fname == "__import__":
            if self._runs_on_import:
                self._add(
                    Severity.INFO, "Dynamic code execution: __import__()",
                    "__import__() at module level is common for lazy loading and optional "
                    "dependencies. Usually legitimate.",
                    0, node,
                )
            return

        if fname == "compile":
            # compile() alone does not execute anything; exec(compile(...)) is
            # handled when the outer exec() is visited.
            return

        # eval / exec
        if node.args and _is_compile_exec_pattern(node.args[0]):
            self._add(
                Severity.INFO, f"Dynamic code execution: {fname}(compile(...))",
                f"{fname}(compile(..., 'exec')) is the standard pattern for loading a Python "
                "file into a namespace (config files, version files). Usually legitimate.",
                0, node,
            )
            return

        if payload == Payload.SUSPICIOUS_LITERAL:
            if self._runs_on_import:
                self._add(
                    Severity.DANGER, f"Dynamic code execution: {fname}()",
                    f"{fname}() runs a hardcoded snippet that touches the OS, network or "
                    "encoding modules, and it runs automatically on import. Legitimate code "
                    "has no reason to hide such calls inside a string.",
                    50, node,
                )
            else:
                self._add(
                    Severity.WARNING, f"Dynamic code execution: {fname}()",
                    f"{fname}() runs a hardcoded snippet that touches the OS, network or "
                    "encoding modules.",
                    20, node,
                )
            return

        if payload in (Payload.LITERAL, Payload.LOCAL_FILE):
            what = "a hardcoded string" if payload == Payload.LITERAL else "a local file"
            self._add(
                Severity.INFO, f"Dynamic code execution: {fname}()",
                f"{fname}() runs {what}. Common in code generators, version loaders and "
                "parsers; harmless unless combined with other signals.",
                0, node,
            )
            return

        # opaque argument (a variable / computed value)
        if self._runs_on_import:
            self._add(
                Severity.WARNING, f"Dynamic code execution: {fname}()",
                f"{fname}() at module level executes a computed value when the package is "
                "imported. Review where the value comes from.",
                20, node,
            )
        else:
            self._add(
                Severity.INFO, f"Dynamic code execution: {fname}()",
                f"{fname}() inside a function can execute arbitrary code. This is common in "
                "REPLs, template engines and expression evaluators.",
                5, node,
            )

    def _check_shell(self, node: ast.Call, title: str, cmd_node: Optional[ast.AST]) -> None:
        text = literal_text(cmd_node)
        risk = command_risk(text)
        at_install = self._runs_on_import or self._is_setup_py

        if risk == CmdRisk.HIGH:
            self._add(
                Severity.DANGER, title,
                "The command downloads and runs code, opens a reverse shell or uses a known "
                "living-off-the-land binary. Legitimate packages do not do this.",
                65, node,
            )
            return
        if self._is_test:
            return
        if risk == CmdRisk.MEDIUM:
            if at_install:
                self._add(
                    Severity.DANGER, title,
                    "A network, reconnaissance or persistence command runs automatically on "
                    "import/install. This is typical of malicious packages.",
                    50, node,
                )
            else:
                self._add(
                    Severity.WARNING, title,
                    "The command performs network, reconnaissance or persistence actions.",
                    20, node,
                )
            return

        if text is not None and _SAFE_SHELL_COMMANDS_RE.match(text):
            self._add(
                Severity.INFO, title,
                "Runs a routine developer command (git, make, an opener, --version). Usually legitimate.",
                0, node,
            )
            return

        if at_install and not self._has_cli_import:
            self._add(
                Severity.WARNING, title,
                "A shell command runs automatically when the package is imported or installed. "
                "Review the command to make sure it is expected.",
                25, node,
            )
            return

        self._add(
            Severity.INFO, title,
            "Runs a shell command inside a function (editors, pagers, build helpers). "
            "Common in tooling; review if the command can be influenced by untrusted input.",
            5 if not self._has_cli_import else 0, node,
        )

    def _check_pip_install(self, node: ast.Call, title: str) -> None:
        if self._is_test:
            return
        at_install = self._runs_on_import or self._is_setup_py
        if at_install:
            self._add(
                Severity.DANGER, title,
                "Packages are installed automatically on import/install. This is a known "
                "technique to pull in secondary malicious payloads.",
                55, node,
            )
        else:
            self._add(
                Severity.WARNING, title,
                "The code can install other packages at runtime (common in tools that manage "
                "environments, but also used to chain-load malware).",
                15, node,
            )

    def _check_socket(self, node: ast.Call) -> None:
        ip = _extract_ip(node.args[0])
        if _is_harmless_ip(ip):
            self._add(
                Severity.INFO, f"Socket connection to well-known public IP {ip}",
                f"{ip} is a public resolver, loopback or private address. Connecting to it is "
                "commonly used for local-IP detection and is usually harmless.",
                0, node,
            )
            return
        self._add(
            Severity.DANGER if self._runs_on_import else Severity.WARNING,
            f"Outbound socket connection to IP {ip}",
            "A raw socket connects to a hardcoded public IP address — a strong indicator of "
            "a reverse shell or exfiltration channel.",
            55 if self._runs_on_import else 30, node,
        )


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _safe_taint(tree: ast.AST) -> set[str]:
    try:
        return find_tainted_names(tree)
    except RecursionError:
        return set()


def _is_harmless_ip(ip: str) -> bool:
    return ip in _SAFE_PUBLIC_IPS or bool(_PRIVATE_IP_RE.match(ip))


def _is_os_shell_call(func: ast.expr) -> bool:
    return (
        isinstance(func, ast.Attribute)
        and func.attr in ("system", "popen")
        and isinstance(func.value, ast.Name)
        and func.value.id == "os"
    )


def _is_subprocess_call(func: ast.expr) -> bool:
    return (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "subprocess"
        and func.attr in ("run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput")
    )


def _find_shadowed_builtins(tree: ast.AST) -> set[str]:
    """Names in the module that shadow eval/exec/compile/__import__."""
    shadowed: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[-1]
                if name in _DANGEROUS_BUILTINS:
                    shadowed.add(name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in _DANGEROUS_BUILTINS:
                    shadowed.add(target.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in _DANGEROUS_BUILTINS:
            shadowed.add(node.name)
    return shadowed


def _is_compile_exec_pattern(node: ast.expr) -> bool:
    """True for compile(..., 'exec') — the standard file-loading pattern."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if not (isinstance(func, ast.Name) and func.id == "compile"):
        return False
    if len(node.args) >= 3:
        mode_arg = node.args[2]
        if isinstance(mode_arg, ast.Constant) and mode_arg.value == "exec":
            return True
    for kw in node.keywords:
        if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and kw.value.value == "exec":
            return True
    return False


def _collapse_findings(findings: list[Finding], rel_path: str) -> list[Finding]:
    """Cap the number of identical-title findings per file to avoid noise."""
    if not findings:
        return findings
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.title, []).append(f)
    collapsed: list[Finding] = []
    for title, items in groups.items():
        if len(items) <= _MAX_FINDINGS_PER_TITLE:
            collapsed.extend(items)
            continue
        items.sort(key=lambda f: -f.score)
        collapsed.extend(items[:_MAX_FINDINGS_PER_TITLE])
        extra = len(items) - _MAX_FINDINGS_PER_TITLE
        collapsed.append(Finding(
            scanner=items[0].scanner,
            severity=Severity.INFO,
            title=f"{title} (additional occurrences)",
            detail=f"{extra} more occurrence(s) of the same pattern were found in this file.",
            score=0,
            file_path=rel_path,
        ))
    return collapsed


def _is_pip_main_call(func: ast.expr) -> bool:
    """pip.main([...]) or pip._internal.cli.main.main([...])."""
    if isinstance(func, ast.Attribute) and func.attr == "main":
        if isinstance(func.value, ast.Name) and func.value.id == "pip":
            return True
        if (
            isinstance(func.value, ast.Attribute)
            and func.value.attr == "main"
            and isinstance(func.value.value, ast.Attribute)
            and func.value.value.attr == "cli"
        ):
            return True
    return False


def _is_subprocess_pip_install(node: ast.Call) -> bool:
    text = " ".join(t for t in (literal_text(a) for a in node.args) if t)
    tokens = text.replace(",", " ").split()
    return "pip" in " ".join(tokens) and "install" in tokens


def _is_sensitive_file_open(node: ast.Call) -> Optional[str]:
    """Return the path string if open() targets a sensitive file for writing."""
    if not node.args:
        return None
    path = literal_text(node.args[0])
    if not path:
        return None
    mode = None
    if len(node.args) >= 2:
        mode = literal_text(node.args[1])
    for kw in node.keywords:
        if kw.arg == "mode":
            mode = literal_text(kw.value)
    if mode and any(c in mode for c in "wax") and _SENSITIVE_PATH_RE.search(path):
        return path
    return None


def _is_ctypes_load(func: ast.expr) -> bool:
    if not isinstance(func, ast.Attribute):
        return False
    libs = {"windll", "cdll", "oledll", "pydll"}
    if func.attr in {"CDLL", "WinDLL", "OleDLL", "PyDLL"} | libs:
        if isinstance(func.value, ast.Name) and func.value.id == "ctypes":
            return True
    if func.attr == "LoadLibrary" and isinstance(func.value, ast.Attribute) and func.value.attr in libs:
        return isinstance(func.value.value, ast.Name) and func.value.value.id == "ctypes"
    return False


def _is_getattr_builtins_evasion(func: ast.expr, node: ast.Call) -> bool:
    if not isinstance(func, ast.Name) or func.id != "getattr" or len(node.args) < 2:
        return False
    target, attr = node.args[0], node.args[1]
    if not _is_builtins_reference(target):
        return False
    return isinstance(attr, ast.Constant) and attr.value in {"eval", "exec", "compile", "__import__"}


def _is_builtins_reference(node: ast.expr) -> bool:
    if isinstance(node, ast.Name) and node.id in {"__builtins__", "builtins"}:
        return True
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.value.id in {"__builtins__", "builtins"}
    return False


def _is_importlib_dynamic_load(func: ast.expr, node: ast.Call) -> bool:
    if not isinstance(func, ast.Attribute) or func.attr not in {"import_module", "find_loader", "find_spec"}:
        return False
    if not isinstance(func.value, ast.Name) or func.value.id != "importlib":
        return False
    if not node.args:
        return False
    first = node.args[0]
    return not (isinstance(first, ast.Constant) and isinstance(first.value, str))


def _has_shell_true(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


_IP_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')


def _is_ip_tuple(node: ast.expr) -> bool:
    if not isinstance(node, ast.Tuple) or not node.elts:
        return False
    first = node.elts[0]
    return isinstance(first, ast.Constant) and isinstance(first.value, str) and bool(_IP_RE.match(first.value))


def _extract_ip(node: ast.expr) -> str:
    if isinstance(node, ast.Tuple) and node.elts and isinstance(node.elts[0], ast.Constant):
        return str(node.elts[0].value)
    return "unknown"


_HTTP_CALL_ATTRS = frozenset({"get", "post", "put", "request", "urlopen", "urlretrieve", "Request", "open"})


def _is_network_call_to_ip(func: ast.expr, node: ast.Call) -> bool:
    """urllib.request.urlopen("http://1.2.3.4/...") and similar."""
    name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
    if name not in _HTTP_CALL_ATTRS or not node.args:
        return False
    url = literal_text(node.args[0]) or ""
    if not url.lower().startswith(("http://", "https://")):
        return False
    host = url.split("/")[2].split(":")[0]
    return bool(_IP_RE.match(host))


def _is_network_call_to_suspicious_url(func: ast.expr, node: ast.Call) -> bool:
    name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
    if name not in _HTTP_CALL_ATTRS or not node.args:
        return False
    url = literal_text(node.args[0]) or ""
    return bool(url) and bool(_SUSPICIOUS_DOMAIN_RE.search(url))


def _is_known_legitimate_dynamic_code_path(rel_path: str) -> bool:
    normalized = "/" + rel_path.lower().replace("\\", "/")
    return any(re.search(p, normalized) for p in _SAFE_DYNAMIC_CODE_PATTERNS)


def _has_cli_framework_import(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(alias.name.split(".")[0] in _CLI_MODULES for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] in _CLI_MODULES:
                return True
    return False


def _extract_line(source: str, offset: int) -> Optional[str]:
    line_start = source.rfind("\n", 0, offset) + 1
    line_end = source.find("\n", offset)
    if line_end == -1:
        line_end = len(source)
    return source[line_start:line_end].strip()
