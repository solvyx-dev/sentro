"""Helpers shared by the AST-based scanners.

The central idea behind sentro's false-positive handling lives here: a call
like ``exec()`` or ``subprocess(..., shell=True)`` is not suspicious by itself.
What matters is *what* is being executed (a literal, a local file, a decoded
blob, something fetched from the network) and *when* it runs (on import / at
install time versus inside a function that may never be called).
"""

from __future__ import annotations

import ast
import re
import warnings
from enum import Enum
from pathlib import PurePath

# Attribute names whose call returns decoded / decompressed / deserialised bytes.
DECODE_ATTRS = frozenset({
    "b64decode", "b32decode", "b16decode", "b85decode", "a85decode",
    "urlsafe_b64decode", "decodebytes", "decodestring", "decompress",
    "unhexlify", "a2b_base64", "a2b_hex", "fromhex",
})
# marshal.loads / pickle.loads are decode steps only on these modules
# (json.loads etc. are not code-carrying).
_LOADS_MODULES = frozenset({"marshal", "pickle", "cPickle", "dill"})

# Calls that fetch remote content.
_NETWORK_FUNCS = frozenset({"urlopen", "urlretrieve"})
_HTTP_CLIENT_MODULES = frozenset({"requests", "httpx", "urllib3", "aiohttp"})
_HTTP_METHODS = frozenset({"get", "post", "put", "request", "urlopen"})

# Strings inside exec()/eval() payloads that indicate system access.
_SUSPICIOUS_CODE_RE = re.compile(
    r"(os\.system|os\.popen|subprocess|socket|base64|b64decode|marshal|zlib|"
    r"urllib|urlopen|requests\.|http://|https://|__import__\s*\(\s*['\"]os|"
    r"pty\.spawn|ctypes|/bin/sh|/bin/bash|cmd\.exe|powershell)",
    re.IGNORECASE,
)

# Shell command fragments that are malicious in practically any context.
_HIGH_RISK_CMD_RE = re.compile(
    r"("
    r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|"      # curl ... | sh
    r"\b(curl|wget)\b[^|;&]*\|\s*python|"
    r"/dev/tcp/|/dev/udp/|"
    r"\bnc(at)?\b[^|;&]*\s-[a-z]*e\b|"                              # nc -e
    r"\bbase64\s+(-d|--decode)\b[^|;&]*\|\s*(ba)?sh|"
    r"powershell(\.exe)?\b.*\s-(e|ec|enc|encodedcommand)\b|"
    r"powershell(\.exe)?\b.*\s-w(indowstyle)?\s+hidden|"
    r"\b(iex|invoke-expression)\b|"
    r"\b(certutil|bitsadmin|mshta)\b|"
    r"\brm\s+-rf\s+(/|~|\$HOME)(\s|$)"
    r")",
    re.IGNORECASE,
)

# Fragments that are suspicious when run on import / at install time.
_MEDIUM_RISK_CMD_RE = re.compile(
    r"("
    r"\b(curl|wget|invoke-webrequest|iwr)\b|"
    r"\bchmod\s+\+?[0-7]*x\b|\bcrontab\b|"
    r"\b(whoami|hostname|ifconfig|ipconfig|printenv|systeminfo)\b|"
    r"^\s*(id|env|uname(\s+-a)?)\s*$|"
    r"/etc/(passwd|shadow)|\.ssh/|\.aws/|"
    r"\bschtasks\b|\breg\s+add\b"
    r")",
    re.IGNORECASE,
)


class CmdRisk(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    NONE = "none"


def command_risk(text: str | None) -> CmdRisk:
    if not text:
        return CmdRisk.NONE
    if _HIGH_RISK_CMD_RE.search(text):
        return CmdRisk.HIGH
    if _MEDIUM_RISK_CMD_RE.search(text):
        return CmdRisk.MEDIUM
    return CmdRisk.NONE


def is_suspicious_code_text(text: str | None) -> bool:
    return bool(text) and bool(_SUSPICIOUS_CODE_RE.search(text))


def literal_text(node: ast.AST | None) -> str | None:
    """Best-effort reconstruction of the literal text of a string expression.

    Handles constants, f-strings, ``"a" + "b"`` concatenation and
    ``" ".join([...])`` / list arguments. Returns None when nothing literal can
    be recovered.
    """
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        v = node.value
        return v if isinstance(v, str) else v.decode("latin-1")
    if isinstance(node, ast.JoinedStr):
        parts = [
            v.value for v in node.values
            if isinstance(v, ast.Constant) and isinstance(v.value, str)
        ]
        return "".join(parts) if parts else ""
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left = literal_text(node.left)
        right = literal_text(node.right) if isinstance(node.op, ast.Add) else None
        if left is None and right is None:
            return None
        return (left or "") + (right or "")
    if isinstance(node, (ast.List, ast.Tuple)):
        parts = [literal_text(e) for e in node.elts]
        parts = [p for p in parts if p is not None]
        return " ".join(parts) if parts else None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("join", "format")
    ):
        base = literal_text(node.func.value) or ""
        args = " ".join(t for t in (literal_text(a) for a in node.args) if t)
        return (base + " " + args).strip() or None
    return None


def is_literal_expr(node: ast.AST) -> bool:
    """True if the expression is built only from string literals (and names
    interpolated into f-strings / concatenation)."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (str, bytes))
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return literal_text(node) is not None
    return False


def is_decode_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute):
        if func.attr in DECODE_ATTRS:
            return True
        if func.attr == "loads" and isinstance(func.value, ast.Name) and func.value.id in _LOADS_MODULES:
            return True
        # codecs.decode(x, "rot13") / codecs.decode(x, "hex")
        if func.attr == "decode" and isinstance(func.value, ast.Name) and func.value.id == "codecs":
            return True
    if isinstance(func, ast.Name) and func.id in DECODE_ATTRS:
        return True
    return False


def is_network_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name) and func.id in _NETWORK_FUNCS:
        return True
    if isinstance(func, ast.Attribute):
        if func.attr in _NETWORK_FUNCS:
            return True
        if func.attr in _HTTP_METHODS and isinstance(func.value, ast.Name) and func.value.id in _HTTP_CLIENT_MODULES:
            return True
    return False


def _is_local_read(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name) and func.id == "open":
        return True
    if isinstance(func, ast.Attribute) and func.attr in ("read_text", "read_bytes", "get_data"):
        return True
    return False


def contains(node: ast.AST, pred) -> bool:
    return any(pred(n) for n in ast.walk(node))


class Payload(str, Enum):
    """What an exec()/eval()/compile() argument is made of."""

    DECODED = "decoded"            # base64/zlib/marshal/... of something
    REMOTE = "remote"              # fetched over the network
    SUSPICIOUS_LITERAL = "suspicious_literal"   # literal that touches os/socket/...
    LITERAL = "literal"            # harmless literal / f-string
    LOCAL_FILE = "local_file"      # open(...).read() — config/version loaders
    OPAQUE = "opaque"              # a variable or computed value


def classify_payload(node: ast.AST, tainted: set[str]) -> Payload:
    if contains(node, is_decode_call):
        return Payload.DECODED
    if contains(node, is_network_call):
        return Payload.REMOTE
    if any(isinstance(n, ast.Name) and n.id in tainted for n in ast.walk(node)):
        return Payload.DECODED
    if is_literal_expr(node):
        text = literal_text(node)
        return Payload.SUSPICIOUS_LITERAL if is_suspicious_code_text(text) else Payload.LITERAL
    if contains(node, _is_local_read):
        return Payload.LOCAL_FILE
    return Payload.OPAQUE


_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def walk_scope(root: ast.AST):
    """Like ast.walk, but does not descend into nested function scopes."""
    todo = list(ast.iter_child_nodes(root))
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, _SCOPE_NODES):
            todo.extend(ast.iter_child_nodes(node))


def find_tainted_names(tree: ast.AST) -> set[str]:
    """Names assigned from a decode or network call in one scope (the module
    body or a single function body; nested functions are separate scopes).

    Catches the two-step evasion ``code = b64decode(blob); exec(code)``.
    Runs to a fixed point so ``a = b64decode(x); b = a.decode(); exec(b)`` is
    tainted as well.
    """
    assigns: list[tuple[list[str], ast.AST]] = []
    for node in walk_scope(tree):
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if names:
                assigns.append((names, node.value))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(node.target, ast.Name) and node.value:
            assigns.append(([node.target.id], node.value))
        elif isinstance(node, ast.NamedExpr):
            assigns.append(([node.target.id], node.value))

    tainted: set[str] = set()
    changed = True
    while changed:
        changed = False
        for names, value in assigns:
            if all(n in tainted for n in names):
                continue
            hit = contains(value, is_decode_call) or contains(value, is_network_call) or any(
                isinstance(n, ast.Name) and n.id in tainted for n in ast.walk(value)
            )
            if hit:
                tainted.update(names)
                changed = True
    return tainted


def has_nosec(source_lines: list[str], line_number: int | None) -> bool:
    if line_number is None or not (1 <= line_number <= len(source_lines)):
        return False
    return "# nosec" in source_lines[line_number - 1]


_TEST_DIRS = frozenset({"tests", "test", "testing", "_tests"})


def is_test_path(rel_path: str) -> bool:
    """True for files that belong to a test suite (judged on the path *inside*
    the package, never on the temp directory it was extracted to)."""
    p = PurePath(rel_path)
    name = p.name
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
        or any(part in _TEST_DIRS for part in p.parts[:-1])
    )


def parse_source(source: str, filename: str = "<unknown>") -> ast.AST:
    """ast.parse without leaking SyntaxWarnings (invalid escapes etc. in the
    scanned package) to the user's terminal."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.simplefilter("ignore", DeprecationWarning)
        return ast.parse(source, filename=filename)
