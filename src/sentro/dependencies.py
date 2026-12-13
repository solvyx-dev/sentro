"""Read the dependencies declared in requirements files and pyproject.toml.

Supported sources:

* ``requirements*.txt`` (pip format): nested ``-r`` includes, line
  continuations, inline comments, ``--hash`` options, environment markers.
  Index options (``-i``, ``--extra-index-url``, ``--find-links``, ...) are kept
  so they can be forwarded to the installer.
* ``pyproject.toml``: ``[project].dependencies``, ``[project.optional-dependencies]``,
  ``[dependency-groups]`` (PEP 735), ``[build-system].requires``, Poetry
  (``[tool.poetry.dependencies]`` and groups), PDM and uv dev dependencies.

Entries that cannot come from PyPI (editable installs, VCS / URL / local path
requirements) are returned as *skipped* with a reason: sentro cannot download
and scan them.
"""

from __future__ import annotations

import re
import shlex
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

# Options that apply to the whole requirements file and that pip / uv accept
# on the command line; forwarded to the installer.
_INSTALLER_OPTS_WITH_VALUE = {
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--trusted-host",
}
_INSTALLER_FLAGS = {"--pre", "--no-index", "--prefer-binary"}
_IGNORED_OPTS_WITH_VALUE = {"--no-binary", "--only-binary", "--use-feature", "-c", "--constraint"}
_IGNORED_FLAGS = {"--require-hashes"}


@dataclass(frozen=True)
class Dependency:
    name: str
    specifier: str = ""            # e.g. ">=2.28,<3" ("" = any version)
    extras: tuple[str, ...] = ()
    marker: Optional[str] = None
    source: str = ""               # "requirements.txt:3", "pyproject.toml [project]"

    @property
    def pinned_version(self) -> Optional[str]:
        """The exact version for ``==X`` / ``===X`` pins, else None."""
        m = re.fullmatch(r"\s*===?\s*([^\s,*]+)\s*", self.specifier)
        return m.group(1) if m else None

    @property
    def requirement(self) -> str:
        """PEP 508 string suitable for passing to an installer."""
        extras = f"[{','.join(self.extras)}]" if self.extras else ""
        marker = f"; {self.marker}" if self.marker else ""
        return f"{self.name}{extras}{self.specifier}{marker}"

    @property
    def display(self) -> str:
        return f"{self.name}{self.specifier}"


@dataclass(frozen=True)
class SkippedEntry:
    entry: str
    source: str
    reason: str


@dataclass
class DependencySet:
    dependencies: list[Dependency] = field(default_factory=list)
    skipped: list[SkippedEntry] = field(default_factory=list)
    installer_args: list[str] = field(default_factory=list)
    files: list[Path] = field(default_factory=list)

    def add(self, dep: Dependency) -> None:
        key = canonicalize_name(dep.name)
        for existing in self.dependencies:
            if canonicalize_name(existing.name) == key:
                return
        self.dependencies.append(dep)

    def merge(self, other: "DependencySet") -> None:
        for d in other.dependencies:
            self.add(d)
        self.skipped.extend(other.skipped)
        for arg in other.installer_args:
            self.installer_args.append(arg)
        self.files.extend(f for f in other.files if f not in self.files)


class DependencyFileError(Exception):
    """The file cannot be read or is not a supported dependency file."""


# ---------------------------------------------------------------------------
# entry points
# ---------------------------------------------------------------------------

def load_dependency_file(path: Path, main_only: bool = False) -> DependencySet:
    """Parse a requirements file or pyproject.toml (chosen by file name)."""
    path = Path(path)
    if not path.is_file():
        raise DependencyFileError(f"{path}: file not found")
    if path.suffix == ".toml":
        return parse_pyproject(path, main_only=main_only)
    return parse_requirements(path)


def discover_dependency_files(directory: Path) -> list[Path]:
    """Dependency files in ``directory``: pyproject.toml first, then requirement files."""
    found: list[Path] = []
    pyproject = directory / "pyproject.toml"
    if pyproject.is_file() and _pyproject_has_dependencies(pyproject):
        found.append(pyproject)
    patterns = ("requirements*.txt", "*requirements.txt", "requirements/*.txt")
    for pattern in patterns:
        for p in sorted(directory.glob(pattern)):
            if p.is_file() and p not in found:
                found.append(p)
    return found


def looks_like_dependency_file(arg: str) -> bool:
    """True if a CLI argument names an existing dependency file rather than a package."""
    p = Path(arg)
    return p.is_file() and (p.suffix in (".txt", ".in", ".toml") or p.name.startswith("requirements"))


# ---------------------------------------------------------------------------
# requirements.txt
# ---------------------------------------------------------------------------

def parse_requirements(path: Path, _seen: Optional[set[Path]] = None) -> DependencySet:
    path = Path(path)
    seen = _seen if _seen is not None else set()
    resolved = path.resolve()
    result = DependencySet(files=[path])
    if resolved in seen:
        return result
    seen.add(resolved)

    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise DependencyFileError(f"{path}: {exc.strerror or exc}") from exc

    for lineno, line in _logical_lines(text):
        source = f"{path.name}:{lineno}"
        if line.startswith("-"):
            _handle_option(line, path, source, result, seen)
            continue
        # strip per-requirement options such as --hash=sha256:...
        line = re.sub(r"\s--\w[\w-]*(=\S+|\s+\S+)?", "", " " + line).strip()
        if not line:
            continue
        dep = _parse_requirement(line, source, result)
        if dep is not None:
            result.add(dep)
    return result


def _logical_lines(text: str):
    """Yield (first_line_number, line) with comments stripped and continuations joined."""
    buf = ""
    start = 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not buf:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        if buf.strip():
            yield start, buf.strip()
        buf = ""
    if buf.strip():
        yield start, buf.strip()


def _handle_option(line: str, path: Path, source: str, result: DependencySet, seen: set[Path]) -> None:
    try:
        tokens = shlex.split(line)
    except ValueError:
        tokens = line.split()
    if not tokens:
        return
    opt, _, inline_value = tokens[0].partition("=")
    value = inline_value or (tokens[1] if len(tokens) > 1 else "")

    if opt in ("-r", "--requirement"):
        nested = (path.parent / value) if value else None
        if nested is None or not nested.is_file():
            result.skipped.append(SkippedEntry(line, source, "included file not found"))
            return
        result.merge(parse_requirements(nested, seen))
    elif opt in ("-e", "--editable"):
        result.skipped.append(SkippedEntry(value or line, source, "editable install (local/VCS code is not on PyPI)"))
    elif opt in _INSTALLER_OPTS_WITH_VALUE and value:
        result.installer_args.extend([opt, value])
    elif opt in _INSTALLER_FLAGS:
        result.installer_args.append(opt)
    elif opt in _IGNORED_OPTS_WITH_VALUE or opt in _IGNORED_FLAGS:
        return
    else:
        result.skipped.append(SkippedEntry(line, source, f"unsupported option {opt}"))


_URL_RE = re.compile(r"^(\w[\w+.-]*://|git\+|hg\+|svn\+|bzr\+|file:)", re.IGNORECASE)


def _parse_requirement(text: str, source: str, result: DependencySet) -> Optional[Dependency]:
    if _URL_RE.match(text) or text.startswith((".", "/", "~")) or text.endswith((".whl", ".tar.gz", ".zip")):
        result.skipped.append(SkippedEntry(text, source, "direct URL or local path (not on PyPI)"))
        return None
    try:
        req = Requirement(text)
    except InvalidRequirement as exc:
        result.skipped.append(SkippedEntry(text, source, f"invalid requirement: {exc}"))
        return None
    if req.url:
        result.skipped.append(SkippedEntry(text, source, "direct URL requirement (not on PyPI)"))
        return None
    return Dependency(
        name=req.name,
        specifier=str(req.specifier),
        extras=tuple(sorted(req.extras)),
        marker=str(req.marker) if req.marker else None,
        source=source,
    )


# ---------------------------------------------------------------------------
# pyproject.toml
# ---------------------------------------------------------------------------

def parse_pyproject(path: Path, main_only: bool = False) -> DependencySet:
    """Dependencies declared in pyproject.toml.

    By default everything that can end up installed is returned: runtime,
    optional extras, dependency groups, dev dependencies and build requirements.
    ``main_only`` restricts the result to runtime dependencies.
    """
    path = Path(path)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise DependencyFileError(f"{path}: {exc.strerror or exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise DependencyFileError(f"{path}: invalid TOML ({exc})") from exc

    result = DependencySet(files=[path])
    project = data.get("project") or {}
    tool = data.get("tool") or {}
    poetry = tool.get("poetry") or {}
    own_name = canonicalize_name(project.get("name") or poetry.get("name") or "")

    def add_pep508(items, section: str) -> None:
        for item in items or []:
            if not isinstance(item, str):
                continue
            dep = _parse_requirement(item.strip(), f"{path.name} [{section}]", result)
            if dep is not None and canonicalize_name(dep.name) != own_name:
                result.add(dep)

    add_pep508(project.get("dependencies"), "project.dependencies")
    _add_poetry_table(poetry.get("dependencies") or {}, f"{path.name} [tool.poetry.dependencies]", result, own_name)

    if main_only:
        return result

    for extra, items in (project.get("optional-dependencies") or {}).items():
        add_pep508(items, f"project.optional-dependencies.{extra}")

    groups = data.get("dependency-groups") or {}
    for group in groups:
        add_pep508(_expand_group(groups, group, set()), f"dependency-groups.{group}")

    _add_poetry_table(poetry.get("dev-dependencies") or {}, f"{path.name} [tool.poetry.dev-dependencies]", result, own_name)
    for group, table in (poetry.get("group") or {}).items():
        _add_poetry_table((table or {}).get("dependencies") or {},
                          f"{path.name} [tool.poetry.group.{group}]", result, own_name)

    for group, items in ((tool.get("pdm") or {}).get("dev-dependencies") or {}).items():
        add_pep508(items, f"tool.pdm.dev-dependencies.{group}")
    add_pep508((tool.get("uv") or {}).get("dev-dependencies"), "tool.uv.dev-dependencies")

    add_pep508((data.get("build-system") or {}).get("requires"), "build-system.requires")
    return result


def _expand_group(groups: dict, name: str, stack: set[str]) -> list[str]:
    if name in stack:
        return []
    out: list[str] = []
    for item in groups.get(name) or []:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict) and "include-group" in item:
            out.extend(_expand_group(groups, item["include-group"], stack | {name}))
    return out


def _add_poetry_table(table: dict, source: str, result: DependencySet, own_name: str) -> None:
    for name, constraint in table.items():
        if name.lower() == "python" or canonicalize_name(name) == own_name:
            continue
        entries = constraint if isinstance(constraint, list) else [constraint]
        for entry in entries[:1]:  # multiple-constraint lists: first one is enough to scan
            extras: tuple[str, ...] = ()
            marker = None
            if isinstance(entry, dict):
                if any(k in entry for k in ("git", "path", "url")):
                    result.skipped.append(SkippedEntry(name, source, "git/path/url dependency (not on PyPI)"))
                    break
                extras = tuple(sorted(entry.get("extras") or ()))
                marker = entry.get("markers")
                entry = entry.get("version", "*")
            try:
                spec = poetry_to_pep440(str(entry))
            except ValueError:
                result.skipped.append(SkippedEntry(f"{name} = {entry!r}", source, "unsupported version constraint"))
                break
            result.add(Dependency(name=name, specifier=spec, extras=extras, marker=marker, source=source))


def poetry_to_pep440(constraint: str) -> str:
    """Translate a Poetry version constraint (``^1.2``, ``~1.2.3``, ``1.*``) to PEP 440."""
    parts_out: list[str] = []
    for part in re.split(r"\s*,\s*|\s+(?=[<>=!~^])", constraint.strip()):
        part = part.strip()
        if not part or part == "*":
            continue
        if "||" in part:
            raise ValueError(constraint)
        if part.startswith("^"):
            parts_out.extend(_caret(part[1:]))
        elif part.startswith("~") and not part.startswith("~="):
            parts_out.extend(_tilde(part[1:]))
        elif re.fullmatch(r"[\d.]+\.\*", part):
            parts_out.append("==" + part)
        elif re.fullmatch(r"\d[\w.+-]*", part):
            parts_out.append("==" + part)
        else:
            parts_out.append(part)
    return ",".join(parts_out)


def _release(v: str) -> list[int]:
    nums = re.match(r"^\d+(\.\d+)*", v.strip())
    if not nums:
        raise ValueError(v)
    return [int(x) for x in nums.group(0).split(".")]


def _caret(v: str) -> list[str]:
    rel = _release(v)
    for i, n in enumerate(rel):
        if n != 0 or i == len(rel) - 1:
            upper = rel[: i + 1]
            upper[-1] += 1
            break
    return [f">={v.strip()}", "<" + ".".join(map(str, upper))]


def _tilde(v: str) -> list[str]:
    rel = _release(v)
    upper = [rel[0] + 1] if len(rel) == 1 else [rel[0], rel[1] + 1]
    return [f">={v.strip()}", "<" + ".".join(map(str, upper))]


def _pyproject_has_dependencies(path: Path) -> bool:
    try:
        return bool(parse_pyproject(path).dependencies)
    except DependencyFileError:
        return False
