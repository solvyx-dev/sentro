"""Scanner: detect code obfuscation (base64/marshal chains, high entropy)."""

from __future__ import annotations

import ast
import math
import re

from ..models import Finding, PackageFiles, Severity
from ._common import parse_source, is_decode_call, is_test_path
from .base import BaseScanner

_EXEC_NAMES = frozenset({"exec", "eval", "compile"})
_BASE64_RE = re.compile(r'^[A-Za-z0-9+/_\-]+=*$')
_HEX_RE = re.compile(r'^[0-9a-fA-F]+$')
_MIN_ENCODED_LEN = 500

# Variable names that indicate legitimate embedded data (skip encoded-constant check)
_SAFE_VAR_RE = re.compile(
    r'(font|image|icon|logo|schema|grammar|test|fixture|vector|cert|certificate|'
    r'digest|checksum|hash|sample|example|stub|mock|banner|template|svg|png|jpg)',
    re.IGNORECASE,
)

# Entropy threshold raised from 5.5 to 6.2 — only genuinely random/encrypted data
# exceeds this (most crypto test vectors, compressed resources stay below it).
_ENTROPY_THRESHOLD = 6.2


class ObfuscationScanner(BaseScanner):
    name = "obfuscation"
    description = "Detects base64/marshal exec chains, encoded payloads, and high-entropy strings"

    def scan(self, package: PackageFiles) -> list[Finding]:
        findings: list[Finding] = []
        targets = list(package.python_files)
        if package.setup_py and package.setup_py not in targets:
            targets.append(package.setup_py)

        for path in targets:
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            try:
                tree = parse_source(source)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                # If it won't parse, malicious_code scanner handles that
                continue

            try:
                rel = str(path.relative_to(package.source_dir))
            except ValueError:
                rel = path.name
            is_test = is_test_path(rel)

            # Decode-exec chains: always check — no legitimate code has this pattern
            chain_findings = self._check_decode_exec_chain(tree, rel)
            findings.extend(chain_findings)

            if is_test:
                # Test files legitimately contain encoded fixtures, test vectors,
                # high-entropy key material, etc. Only keep the decode-chain check.
                continue

            # Build-tool directories often contain large encoded constants
            # (certificates, templates, binary stubs) that are not suspicious.
            if _is_build_tool_path(rel):
                continue

            # Encoded constants: WARNING only when the same file can execute
            # code (exec/eval/compile/marshal); otherwise it is embedded data.
            encoded_findings = self._check_long_encoded_constants(
                tree, rel, can_execute=_file_can_execute(tree)
            )
            findings.extend(encoded_findings)

            # High-entropy strings: only flag when there are already other suspicious
            # findings in this file. Avoids false positives from crypto test vectors,
            # embedded fonts, compressed resources in large legitimate libraries.
            if chain_findings or any(f.severity != Severity.INFO for f in encoded_findings):
                findings.extend(self._check_high_entropy_strings(tree, rel))

        return findings

    def _check_decode_exec_chain(self, tree: ast.AST, rel_path: str) -> list[Finding]:
        findings: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Name) and func.id in _EXEC_NAMES):
                continue
            # Check if the argument is itself a decode call
            if node.args and _is_decode_call(node.args[0]):
                depth = _decode_depth(node.args[0])
                score = min(80, 50 + depth * 10)
                findings.append(Finding(
                    scanner=self.name,
                    severity=Severity.DANGER,
                    title=f"{func.id}(decode(...)) obfuscation chain detected",
                    detail=(
                        f"The code uses {func.id}() with a nested decode/decompress call "
                        f"(depth {depth}). This is the canonical obfuscation pattern used "
                        "by malicious packages to hide their payload."
                    ),
                    score=score,
                    file_path=rel_path,
                    line_number=node.lineno,
                ))
        return findings

    def _check_long_encoded_constants(
        self, tree: ast.AST, rel_path: str, can_execute: bool = True
    ) -> list[Finding]:
        """Flag large base64/hex string constants assigned to variables.

        Only checks assignment targets so we have variable-name context.
        Constants assigned to names that look like legitimate embedded data
        (fonts, icons, schemas, test vectors) are skipped.
        """
        findings: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            val_node = node.value
            if not isinstance(val_node, ast.Constant):
                continue
            val = val_node.value
            if not isinstance(val, (str, bytes)):
                continue
            text = val if isinstance(val, str) else val.decode("latin-1")
            if len(text) < _MIN_ENCODED_LEN:
                continue

            # Skip if the variable name looks like legitimate embedded data
            var_name = ""
            if node.targets and isinstance(node.targets[0], ast.Name):
                var_name = node.targets[0].id
            if var_name and _SAFE_VAR_RE.search(var_name):
                continue

            # Real base64/hex blobs contain no spaces (prose like lorem ipsum
            # does); line breaks are allowed.
            if text.count(" ") > len(text) // 100:
                continue
            clean = "".join(text.split())
            severity = Severity.WARNING if can_execute else Severity.INFO
            if _BASE64_RE.match(clean) and len(clean) > _MIN_ENCODED_LEN and _looks_like_base64(clean):
                purity = sum(
                    c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
                    for c in clean
                ) / len(clean)
                if purity > 0.92:
                    findings.append(Finding(
                        scanner=self.name,
                        severity=severity,
                        title="Large base64-encoded string constant",
                        detail=(
                            f"A string of {len(text)} characters appears to be base64 encoded "
                            f"({purity:.0%} purity). This may be an encoded payload."
                        ),
                        score=25 if can_execute else 0,
                        file_path=rel_path,
                        line_number=getattr(val_node, "lineno", None),
                    ))
            elif _HEX_RE.match(clean) and len(clean) > _MIN_ENCODED_LEN:
                findings.append(Finding(
                    scanner=self.name,
                    severity=severity,
                    title="Large hex-encoded string constant",
                    detail=(
                        f"A string of {len(text)} characters appears to be hex encoded. "
                        "This may be an encoded payload."
                    ),
                    score=20 if can_execute else 0,
                    file_path=rel_path,
                    line_number=getattr(val_node, "lineno", None),
                ))
        return findings

    def _check_high_entropy_strings(self, tree: ast.AST, rel_path: str) -> list[Finding]:
        """Flag string constants with Shannon entropy above the threshold.

        Only called when other suspicious findings already exist in the same file,
        so a high-entropy string alone never triggers a finding.
        """
        findings: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant):
                continue
            val = node.value
            if not isinstance(val, str) or len(val) < 64:
                continue
            entropy = _shannon_entropy(val)
            if entropy > _ENTROPY_THRESHOLD:
                findings.append(Finding(
                    scanner=self.name,
                    severity=Severity.WARNING,
                    title="High-entropy string constant",
                    detail=(
                        f"String of length {len(val)} has Shannon entropy {entropy:.2f} bits/char "
                        f"(>{_ENTROPY_THRESHOLD}). This is typical of encrypted or randomly "
                        "generated data embedded in source code."
                    ),
                    score=20,
                    file_path=rel_path,
                    line_number=getattr(node, "lineno", None),
                ))
        return findings


def _looks_like_base64(clean: str) -> bool:
    """Character-class and entropy sanity check: base64 mixes upper, lower and
    digits and has ~6 bits of entropy per char; words or identifiers do not."""
    has_upper = any(c.isupper() for c in clean)
    has_lower = any(c.islower() for c in clean)
    has_digit = any(c.isdigit() for c in clean)
    return has_upper and has_lower and has_digit and _shannon_entropy(clean) > 4.5


def _file_can_execute(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id in _EXEC_NAMES:
                return True
            if isinstance(f, ast.Attribute) and f.attr == "loads" and isinstance(f.value, ast.Name) and f.value.id == "marshal":
                return True
    return False


def _is_build_tool_path(rel_path: str) -> bool:
    """True for files inside build-tool directories that legitimately embed binary data."""
    lower = "/" + rel_path.lower().replace("\\", "/")
    return any(fragment in lower for fragment in ("/distutils/", "/setuptools/", "/build/", "/_vendor/"))


_is_decode_call = is_decode_call


def _decode_depth(node: ast.expr, depth: int = 1) -> int:
    """Count how many nested decode calls are chained."""
    if not isinstance(node, ast.Call) or not node.args:
        return depth
    inner = node.args[0]
    if _is_decode_call(inner):
        return _decode_depth(inner, depth + 1)
    return depth


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())
