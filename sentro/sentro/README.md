# Sentro

[![PyPI](https://img.shields.io/pypi/v/sentro)](https://pypi.org/project/sentro/)
[![Python](https://img.shields.io/pypi/pyversions/sentro)](https://pypi.org/project/sentro/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/solvyx-dev/sentro/blob/main/LICENSE)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/sentro?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/sentro)
**Supply-chain security scanner for Python packages.** Sentro inspects packages from PyPI for malicious code, typosquatting and dependency confusion *before* they are installed — one package at a time, or every dependency declared in `requirements.txt` and `pyproject.toml`.

```console
$ sentro analyze requirements.txt
Dependencies from: requirements.txt
  ✓ requests 2.31.0  SAFE (score 0)
  ✓ Django 4.2.30  SAFE (score 2)
  ✓ numpy 1.26.4  SAFE (score 1)
╭───────────── sentro scan ─────────────╮
│   Package : reqeusts unknown          │
│   PyPI    : NOT FOUND                 │
│   Risk    : DANGER  (score 95/100)    │
╰───────────────────────────────────────╯
  Severity   Scanner                Finding
  DANGER     dependency_confusion   Package not found on PyPI
  WARNING    typosquatting          Package name resembles popular package(s): requests

  4 scanned · 3 safe · 0 warning · 1 danger · 1 not scanned
```

---

## Contents

- [How it works](#how-it-works)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Understanding the results](#understanding-the-results)
- [Detection reference](#detection-reference)
- [Configuration](#configuration)
- [CI integration](#ci-integration)
- [Handling false positives](#handling-false-positives)
- [Limitations](#limitations)
- [Changelog](#changelog)
- [License](#license)

---

## How it works

For each package, Sentro:

1. **Resolves the version** that would actually be installed (`django>=4.2,<5` → the newest matching release).
2. **Downloads the distribution from PyPI** into a temporary directory and verifies its SHA-256 checksum. Nothing is installed or executed.
3. **Statically analyses the source code** (Python AST) and the PyPI metadata with six scanners.
4. **Produces a verdict** — `SAFE`, `WARNING` or `DANGER` — with the findings that explain it.

Severity depends on **context**, not on the mere presence of a function call. Sentro asks *what* is executed (a literal, a local file, decoded data, downloaded code) and *when* (on import or install, or only inside a function). This is what keeps widely used libraries free of false alarms while real attack patterns are reported as `DANGER`.

---

## Installation

```bash
pip install sentro        # or: uv tool install sentro / pipx install sentro
```

Requires Python 3.11 or later. Sentro only needs network access to `pypi.org`, `files.pythonhosted.org` and `pypistats.org`.

---

## Quick start

```bash
# Analyse a package without installing it
sentro analyze requests

# Analyse every dependency of the project in the current directory
# (pyproject.toml and requirements*.txt are detected automatically)
sentro analyze

# Analyse a specific dependency file
sentro analyze requirements.txt
sentro analyze -f pyproject.toml --main-only

# Analyse, then install with your package manager if nothing dangerous is found
sentro install requests
sentro install -r requirements.txt
```

---

## Commands

| Command | Purpose |
|---------|---------|
| `sentro analyze` | Scan packages or dependency files. **Never installs anything.** |
| `sentro install` | Scan, then install with the detected package manager. |
| `sentro detect-installer` | Show which package manager `install` would use. |

### `sentro analyze [PACKAGE | FILE]...`

Accepts any mix of package specifiers and file paths. With no arguments it scans `pyproject.toml` and `requirements*.txt` in the current directory.

| Input | What is scanned |
|-------|-----------------|
| `requests` | The latest release |
| `requests==2.31.0` | Exactly that version |
| `"django>=4.2,<5"` | The newest release matching the range (pre-releases only if nothing else matches, like pip) |
| `requirements.txt` | Every requirement in the file, following nested `-r` includes |
| `pyproject.toml` | Runtime dependencies, optional extras, dependency groups, dev and build dependencies |

**Options**

| Option | Description |
|--------|-------------|
| `-r, --requirements FILE` | Requirements file to scan. Repeatable. |
| `-f, --file FILE` | `pyproject.toml` or requirements file to scan. Repeatable. |
| `--main-only` | For `pyproject.toml`, scan runtime dependencies only. |
| `--strict` | Also exit with code `1` when a package is `WARNING`. |
| `-j, --jobs N` | Number of packages scanned in parallel (default `4`). |
| `-v, --verbose` | Show all findings, including informational ones, plus package age, downloads and trust factor. |
| `--output-format text\|json` | Output format (default `text`). |
| `--config FILE` | Load settings from a TOML file. |

**Exit codes**

| Code | Meaning |
|------|---------|
| `0` | No package scored `DANGER` (nor `WARNING` with `--strict`). |
| `1` | At least one package scored `DANGER` (or `WARNING` with `--strict`). |
| `2` | Invalid input, or a package could not be scanned (for example, PyPI unreachable). |

**Supported dependency formats**

- **requirements files** — version specifiers, extras, environment markers, `--hash` options, line continuations, nested `-r` files. Index options (`--index-url`, `--extra-index-url`, `--find-links`, `--trusted-host`) are recognised and passed on by `sentro install`.
- **pyproject.toml** — `[project].dependencies`, `[project.optional-dependencies]`, `[dependency-groups]` (PEP 735, including `include-group`), `[build-system].requires`, Poetry (`[tool.poetry.dependencies]`, `dev-dependencies` and groups; `^` and `~` constraints are translated), PDM and uv dev dependencies.

Entries that do not come from PyPI — editable installs (`-e`), VCS URLs (`git+https://…`), direct URLs and local paths — cannot be downloaded from PyPI. They are listed in the report as *not scanned*.

### `sentro install [PACKAGE]...`

Runs the same analysis as `analyze`, then hands the packages to your package manager.

- If a package scores **`DANGER`**, Sentro asks for confirmation before installing. In a non-interactive shell (CI, scripts) the installation is **blocked** unless `--yes` is given.
- With pip and uv, `-r requirements.txt` is passed to the installer unchanged, so hashes, index options and editable or URL entries keep working.
- `-f pyproject.toml` installs the runtime dependencies declared in the file.
- Any option Sentro does not recognise (`--upgrade`, `--index-url URL`, …) is forwarded to the installer.

| Option | Description |
|--------|-------------|
| `-r, --requirements FILE` | Scan and install a requirements file. |
| `-f, --file FILE` | Scan and install the runtime dependencies of a `pyproject.toml`. |
| `-y, --yes` | Install without asking, even if a package scores `DANGER`. |
| `--strict` | Never prompt; block the installation if any package is `WARNING` or `DANGER`, or could not be scanned. |
| `--skip-scan` | Run the installer without scanning. |
| `--installer NAME` | `pip`, `uv`, `conda`, `mamba`, `poetry`, `pipenv`, `pdm` or `auto` (default). |
| `-j`, `-v`, `--output-format`, `--config` | Same as for `analyze`. |

When `--installer auto` is used, Sentro picks `uv` if it manages the current environment, then conda/mamba, Poetry, Pipenv or PDM when the project uses them, and pip otherwise. Run `sentro detect-installer` to check the choice.

---

## Understanding the results

### Verdicts

| Verdict | Meaning | Recommended action |
|---------|---------|--------------------|
| `SAFE` | No significant risk signal. | None. |
| `WARNING` | Signals worth a look — e.g. a very new package, a shell command run at import time. | Review the findings before relying on the package. |
| `DANGER` | A high-confidence attack pattern, or a package that does not exist on PyPI. | Do not install until the finding has been investigated. |

### Risk score

Every finding carries a score, and the package score (0–100) is computed as follows:

- **Any `DANGER` finding makes the verdict `DANGER`**, whatever the total score.
- Repeated occurrences of the same finding count with decreasing weight (the first in full, each further one at 25%), so large codebases are not penalised for their size.
- Without a `DANGER` finding, the total is multiplied by the package's **trust factor** and capped at 65: weak signals can add up to `WARNING`, never to `DANGER`.
- The total becomes `WARNING` from `thresholds.warning` (default `30`).

### Trust factor

Established packages receive a reduction on non-`DANGER` findings:

| Downloads in the last month | Package age | Factor |
|-----------------------------|-------------|--------|
| more than 50,000 | more than 1 year | 0.25 |
| more than 10,000 | more than 90 days | 0.5 |
| more than 1,000 | more than 30 days | 0.75 |
| otherwise | | 1.0 |

If download statistics are unavailable, the release history is used instead (more than 3 years and 30 releases → 0.25; 2 years and 15 releases → 0.5; 1 year and 5 releases → 0.75).

The trust factor **never hides a `DANGER` finding**: a compromised release of a popular package is still reported as `DANGER`.

### Output

In text mode, when several packages are scanned, safe packages take one line each, packages with findings get a detailed report, and a summary lists the packages that need attention and any entry that could not be scanned. Informational findings are only shown with `--verbose`.

With `--output-format json`, a single package produces one report object. A dependency file or several packages produce a single JSON document:

```json
{
  "sentro_version": "0.2.0",
  "sources": ["requirements.txt"],
  "summary": {"scanned": 12, "safe": 11, "warning": 1, "danger": 0, "failed": 0, "skipped": 1},
  "packages": [
    {"package": "requests", "version": "2.31.0", "pypi_verified": true,
     "risk_level": "SAFE", "risk_score": 0, "findings_count": 0, "findings": []}
  ],
  "errors": [],
  "skipped": [{"entry": "./local", "source": "requirements.txt:4", "reason": "editable install (local/VCS code is not on PyPI)"}]
}
```

Each finding contains `scanner`, `severity`, `title`, `detail`, `score` and, when available, `file_path`, `line_number` and `code_snippet`. With `--verbose`, each package also includes `metadata` (age, download statistics, trust factor) and `scanner_summary`.

---

## Detection reference

### Malicious code — `malicious_code`

| Pattern | Severity |
|---------|----------|
| `exec` / `eval` / `compile` of decoded data (`base64`, `zlib`, `marshal`, …), including two-step forms such as `code = b64decode(x); exec(code)` | `DANGER` |
| `exec` / `eval` of downloaded content (`requests.get(url).text`, `urlopen(url).read()`) | `DANGER` |
| Shell command that downloads and runs code, opens a reverse shell or uses encoded PowerShell (`curl … \| sh`, `/dev/tcp/`, `nc -e`, `powershell -enc`, `certutil`, `mshta`) | `DANGER` |
| Network, reconnaissance or persistence command (`curl`, `whoami`, `crontab`, `chmod +x`) run on import or install | `DANGER` — `WARNING` inside a function |
| Hidden code that touches the OS or network, e.g. `exec("import os; os.system(…)")`, run on import | `DANGER` — `WARNING` inside a function |
| Raw socket connection to a hardcoded public IP on import | `DANGER` — `WARNING` inside a function |
| Request to an exfiltration or staging service (Pastebin, Discord webhooks, Telegram bots, ngrok, transfer.sh, webhook.site, …) on import | `DANGER` — `WARNING` inside a function |
| Writing to shell profiles, SSH keys, cron, systemd units, startup folders or credential files on import | `DANGER` — `WARNING` inside a function |
| `pip install` run programmatically on import or install | `DANGER` — `WARNING` inside a function |
| `getattr(__builtins__, "eval")` and similar evasion | `DANGER` |
| `importlib.import_module()` of a decoded name | `DANGER` |
| `exec` / `eval` of a computed value on import; any other shell command on import | `WARNING` |
| HTTP request to a hardcoded public IP address | `WARNING` |
| `exec` of a literal or of a local file, `eval` inside functions, `shell=True` inside functions, `ctypes`, `importlib.import_module(variable)` | `INFO` (no score) |

Files that cannot be parsed (Python 2 code, templates, syntax newer than the running interpreter) are not considered suspicious; only high-confidence patterns are searched for in them. In test suites only decode/download-and-execute chains and high-risk shell commands are reported.

### Obfuscation — `obfuscation`

| Pattern | Severity |
|---------|----------|
| Decode-and-execute chains (`exec(base64.b64decode(…))`, `marshal.loads`) | `DANGER` |
| Large base64 or hex constant in a file that can execute code | `WARNING` |
| Large base64 or hex constant elsewhere (icons, certificates, embedded data) | `INFO` |
| High-entropy strings, when the same file already has other suspicious findings | `WARNING` |

### Install hooks — `setup_hooks`

`setup.py` runs on every installation from a source distribution, so it is analysed separately.

| Pattern | Severity |
|---------|----------|
| Network, download or reconnaissance command at module level | `DANGER` |
| Execution of decoded or downloaded code | `DANGER` |
| Other shell command, or `exec` of a computed value, at module level | `WARNING` |
| `install_requires` computed by running a command or fetching a URL | `WARNING` |
| `cmdclass` overrides | `INFO` — dangerous code inside them is still reported |

Standard practices — `exec(open("pkg/version.py").read())`, `git describe`, reading `install_requires` from `requirements.txt` — are not reported.

### Typosquatting — `typosquatting`

| Pattern | Severity |
|---------|----------|
| Non-ASCII lookalike characters in the name (homoglyph attack) | `DANGER` |
| Name close to a popular package (similar spelling, or suffixes such as `-dev`, `-fix`, `2`) **and** the package is new or barely downloaded | `DANGER` |
| Name close to a popular package, otherwise | `WARNING` |
| Name close to a popular package, but the package itself is well established (e.g. `boto3`) | Not reported |

### Dependency confusion — `dependency_confusion`

| Pattern | Severity |
|---------|----------|
| Package does not exist on PyPI | `DANGER` |
| Package name shadows a standard-library module | `DANGER` — `WARNING` for long-established backports such as `dataclasses` |

A network failure is reported as a scan **error** (exit code `2`), never as "not found on PyPI".

### Metadata — `metadata`

Metadata describes how much a package has been used, not whether it is malicious, so it never produces `DANGER` on its own.

| Pattern | Severity |
|---------|----------|
| First published less than 7 days ago | `WARNING` |
| First published less than 30 days ago | `WARNING` |
| Fewer than 100 downloads last month | `WARNING` for packages younger than 90 days, `INFO` otherwise |
| A single release, package younger than 180 days | `WARNING` |
| No author, maintainer, project URL or description | `WARNING` |

### Integrity

Every downloaded file is checked against the SHA-256 digest published by PyPI. A mismatch is reported as `DANGER`.

---

## Configuration

Settings are merged from the following sources, from lowest to highest priority:

1. Built-in defaults
2. `~/.config/sentro/config.toml`
3. `[tool.sentro]` in `pyproject.toml` (current directory)
4. `.sentro.toml` (current directory)
5. The file given with `--config`
6. `SENTRO_*` environment variables
7. Command-line options

**Example `.sentro.toml`**

```toml
[sentro]
strict = false
output_format = "text"
whitelist_packages = ["my-internal-lib"]   # not scanned at all
scanners_disabled = ["metadata"]           # or: scanners_enabled = [...]
pypi_timeout = 15                          # seconds
prefer_wheel = true                        # scan the wheel rather than the sdist

[sentro.thresholds]
warning = 30
danger = 70
```

Available scanners: `malicious_code`, `obfuscation`, `setup_hooks`, `typosquatting`, `dependency_confusion`, `metadata`.

**Environment variables**

| Variable | Effect |
|----------|--------|
| `SENTRO_STRICT=1` | Enable strict mode |
| `SENTRO_VERBOSE=1` | Enable verbose output |
| `SENTRO_OUTPUT_FORMAT=json` | Set the output format |
| `SENTRO_WARNING_THRESHOLD=30` | Score from which a package is `WARNING` |
| `SENTRO_DANGER_THRESHOLD=70` | Score from which a package is `DANGER` |
| `SENTRO_WHITELIST=pkg1,pkg2` | Packages to skip |
| `SENTRO_INSTALLER=uv` | Installer used by `sentro install` |

---

## CI integration

Fail the build when a dependency scores `DANGER`:

```yaml
# .github/workflows/dependencies.yml
name: Dependency scan
on: [pull_request]

jobs:
  sentro:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install sentro
      - run: sentro analyze -r requirements.txt
```

- Add `--strict` to fail on `WARNING` as well.
- Add `--output-format json > sentro-report.json` to keep a machine-readable report as a build artifact.
- To scan and install in one step: `sentro install -r requirements.txt --strict`.

---

## Handling false positives

1. Run the scan again with `--verbose` to see which scanner and rule produced the finding, with file and line.
2. If you have reviewed a package and trust it, add it to `whitelist_packages`.
3. If a scanner does not suit your environment, disable it with `scanners_disabled`.
4. In code you maintain, a `# nosec` comment on a line suppresses findings for that line.

If a widely used package is reported as `DANGER` without a real reason, please [open an issue](https://github.com/solvyx-dev/sentro/issues) with the package name, the version and the output of `sentro analyze <package> -v`.

---

## Limitations

- **Direct dependencies only.** Sentro scans the dependencies you declare, not their transitive dependencies. Pin your full dependency tree (e.g. `pip freeze` or `uv export`) and scan that file for complete coverage.
- **Static analysis.** Code is never executed. Heavily obfuscated or encrypted payloads, or code downloaded only at run time, may go undetected.
- **PyPI only.** Packages from private indexes, VCS URLs or local paths are not scanned. For internal packages, use `whitelist_packages` so that they are not reported as missing from PyPI.
- **One distribution per release.** Sentro scans one file per release (by default a pure-Python wheel when available). Platform-specific wheels may contain different code.

---

## Changelog

### 0.2.0

**New**
- `sentro analyze`: scans packages, requirements files and `pyproject.toml` without installing. With no arguments it scans the project in the current directory.
- Version specifiers are resolved to the release pip would install.
- Parallel scanning (`--jobs`), a summary for multi-package scans, and a single JSON document for batch output.

**Detection**
- Context-aware severity: what is executed and when it runs determine the severity.
- New detections: two-step decode-and-execute, execution of downloaded code, `curl | sh`, reverse shells, encoded PowerShell, reconnaissance at install time, exfiltration to webhooks on import, typosquats combined with a brand-new package.
- Far fewer false positives on popular packages: ctypes, `importlib`, `shell=True` inside functions, unparseable files, embedded data and established lookalike names no longer raise the score.

**Fixes**
- A `DANGER` finding now always produces a `DANGER` verdict.
- Network errors are reported as scan errors instead of "package not found on PyPI".
- Pinned versions keep their reputation (age and release history).
- Installer options such as `--upgrade` are no longer treated as package names.
- Python warnings raised while parsing scanned code no longer appear in the output.

**Behaviour changes in `sentro install`**
- Packages scored `DANGER` require confirmation; non-interactive runs are blocked unless `--yes` is given.
- `--strict` also blocks on `WARNING` and on packages that could not be scanned.
- `--no-install` is deprecated in favour of `sentro analyze`.

### 0.1.x

Initial releases: scanning with `sentro install`, reputation-aware scoring, `--verbose` output, JSON reports, `# nosec` support.

---

## License

MIT © [Solvyx.dev](https://solvyx.dev)
