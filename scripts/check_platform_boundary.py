#!/usr/bin/env python3
"""G1 platform-boundary gate (spec 2026-10-08-shared-platform-unification section 8.1).

Every call out to a security platform goes through ``shared/platform/*`` and ``shared.http``.
This checker walks each file's AST (``ast.walk``, so function-local imports count) and
reports the constructs that bypass that layer:

* ``import:<module>``  import / from-import of requests, msal, aiohttp, httpx, urllib3,
                       falconpy, urllib.request, http.client (including ``from urllib import
                       request`` and ``from http import client``).
* ``import:dynamic``   ``importlib.import_module("<forbidden>")`` / ``__import__("<forbidden>")``
                       with a constant argument.
* ``bearer``           a string constant starting with ``Bearer `` or an f-string whose first
                       part starts with ``Bearer ``.
* ``authorization``    a dict key or subscript equal to the constant ``"Authorization"``.
* ``nextlink``         a string constant equal to ``nextLink`` or ending in ``@odata.nextLink``.
* ``secret-read``      a call whose callee text ends with ``getenv_required``, ``getenv``,
                       ``environ.get`` or ``env.get`` (or a subscript of ``os.environ``) whose
                       first argument is a string constant -- or an f-string whose last part is
                       a constant -- ending in ``_CLIENT_SECRET`` or ``_API_KEY``.
* ``syntax-error``     a file that does not parse (never skipped).
* ``pragma-no-reason`` ``# platform-boundary: allow`` with an empty reason. A pragma WITH a
                       reason, on the first line of a flagged node, suppresses that node.

Baseline (``--baseline PATH``): lines ``path:rule:count``, sorted. For every (path, rule) a
current count above the baseline is a new violation (exit 1); a count below it is a stale
baseline line (exit 1, run ``--write-baseline``) so every fix lands with its shrink.
``syntax-error`` and ``pragma-no-reason`` can never be baselined.

Allowlist (``--allowlist PATH``): ``glob<TAB>reason`` lines (``#`` comments and blank lines
allowed), ``fnmatch`` on the repo-relative posix path, reason required. An allowlisted file's
rule findings are ignored; ``syntax-error`` and ``pragma-no-reason`` still count. A glob that
matches no tracked ``*.py`` file is a stale entry (exit 1).

Usage:
    check_platform_boundary.py [--files-from -] [--baseline PATH] [--allowlist PATH]
                               [--write-baseline PATH] [paths...]

Paths are relative to the cwd (run from the repo root). With no paths and no ``--files-from -``
the file set is ``git ls-files '*.py'`` minus ``tests/``, ``.claude/``, ``docs/``; explicit
paths (and ``--files-from -``) are scanned as given. A partial scan only judges baseline lines
of the files it read.

Output: stdout carries only finding lines (``path:LINE: [rule] message``, count and stale
lines without a line number); the summary goes to stderr. With ``--write-baseline`` every
diagnostic (including ``0 files scanned``) goes to stderr and stdout carries only the
baseline lines (so ``--write-baseline /dev/stdout | wc -c`` is the baseline size); the
baseline given by ``--baseline`` is not read in that mode.

Exit 0 = clean, 1 = new finding / stale baseline line / stale allowlist entry / syntax error /
pragma without reason, 2 = usage error, unreadable or malformed baseline or allowlist, or
zero files scanned (``0 files scanned`` is printed).

Stdlib only (pre-commit hooks run with the system python3).
"""
from __future__ import annotations

import argparse
import ast
import fnmatch
import io
import os
import re
import subprocess
import sys
import tokenize
from dataclasses import dataclass, replace
from pathlib import Path

FORBIDDEN_MODULES = (
    "requests", "msal", "aiohttp", "httpx", "urllib3", "falconpy",
    "urllib.request", "http.client",
)
DYNAMIC_IMPORTERS = frozenset({"importlib.import_module", "import_module", "__import__"})
SECRET_CALL_SUFFIXES = ("getenv_required", "getenv", "environ.get", "env.get")
SECRET_KEY_SUFFIXES = ("_CLIENT_SECRET", "_API_KEY")
DEFAULT_EXCLUDED_PREFIXES = ("tests/", ".claude/", "docs/")
# Findings that no baseline or allowlist can cover.
NEVER_BASELINED = frozenset({"syntax-error", "pragma-no-reason"})
PRAGMA = re.compile(r"#\s*platform-boundary:\s*allow(?![\w-])(?P<reason>.*)$")
BASELINE_COUNT = re.compile(r"[0-9]+")


@dataclass(frozen=True, order=True)
class Finding:
    path: str
    line: int  # 0 = no line (count / stale lines)
    rule: str
    msg: str

    @property
    def text(self) -> str:
        where = f"{self.path}:{self.line}:" if self.line else f"{self.path}:"
        return f"{where} [{self.rule}] {self.msg}"


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def forbidden_module(name: str) -> str | None:
    for mod in FORBIDDEN_MODULES:
        if name == mod or name.startswith(mod + "."):
            return mod
    return None


def _str_const(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_secret_key(node: ast.AST | None) -> bool:
    """Constant, or f-string whose last part is a constant, ending in a secret-key suffix."""
    text = _str_const(node)
    if text is None and isinstance(node, ast.JoinedStr) and node.values:
        text = _str_const(node.values[-1])
    return text is not None and text.endswith(SECRET_KEY_SUFFIXES)


def _unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover - unparse of a parsed tree does not fail
        return ""


def rule_findings(tree: ast.AST, path: str) -> list[Finding]:
    """Every rule hit in `tree` (pragmas not yet applied)."""
    found: list[Finding] = []

    def add(node: ast.AST, rule: str, msg: str) -> None:
        found.append(Finding(path, getattr(node, "lineno", 1), rule, msg))

    # Constant parts of an f-string are reported through the JoinedStr, not on their own
    # (bearer); every other string rule looks at them like any constant.
    fstring_parts = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = forbidden_module(alias.name)
                if mod:
                    add(node, f"import:{mod}", f"forbidden import of {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module:
                continue
            mod = forbidden_module(node.module)
            if mod:
                add(node, f"import:{mod}", f"forbidden import from {node.module}")
                continue
            for alias in node.names:
                sub = forbidden_module(f"{node.module}.{alias.name}")
                if sub:
                    add(node, f"import:{sub}", f"forbidden import of {node.module}.{alias.name}")
        elif isinstance(node, ast.Call):
            callee = _unparse(node.func)
            if callee in DYNAMIC_IMPORTERS and node.args:
                name = _str_const(node.args[0])
                if name is not None and forbidden_module(name):
                    add(node, "import:dynamic", f"dynamic import of {name}")
            if callee.endswith(SECRET_CALL_SUFFIXES) and node.args and _is_secret_key(node.args[0]):
                add(node, "secret-read", f"credential read via {callee}(...) outside shared.config")
        elif isinstance(node, ast.Subscript):
            if _str_const(node.slice) == "Authorization":
                add(node, "authorization", 'subscript of "Authorization"')
            target = _unparse(node.value)
            if (target == "environ" or target.endswith(".environ")) and _is_secret_key(node.slice):
                add(node, "secret-read", f"credential read via {target}[...] outside shared.config")
        elif isinstance(node, ast.Dict):
            for key in node.keys:
                if _str_const(key) == "Authorization":
                    add(key, "authorization", 'dict key "Authorization"')
        elif isinstance(node, ast.JoinedStr):
            if node.values and (_str_const(node.values[0]) or "").startswith("Bearer "):
                add(node, "bearer", "hand-built bearer header (f-string)")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value.startswith("Bearer ") and id(node) not in fstring_parts:
                add(node, "bearer", "hand-built bearer header")
            if node.value == "nextLink" or node.value.endswith("@odata.nextLink"):
                add(node, "nextlink", "hand-rolled continuation key (use shared.pagination)")
    return found


def pragmas(data: bytes) -> dict[int, str]:
    """{line: reason} for every `# platform-boundary: allow` comment (comments only, never strings)."""
    found: dict[int, str] = {}
    try:
        for tok in tokenize.tokenize(io.BytesIO(data).readline):
            if tok.type == tokenize.COMMENT:
                m = PRAGMA.search(tok.string)
                if m:
                    found[tok.start[0]] = m["reason"].strip()
    except (tokenize.TokenError, SyntaxError):
        pass
    return found


def check_source(path: str, data: bytes) -> list[Finding]:
    try:
        tree = ast.parse(data, filename=path)
    except (SyntaxError, ValueError, UnicodeDecodeError, RecursionError, MemoryError) as exc:
        line = getattr(exc, "lineno", None) or 1
        return [Finding(path, line, "syntax-error", f"does not parse: {getattr(exc, 'msg', None) or exc}")]
    marks = pragmas(data)
    out = [f for f in rule_findings(tree, path) if not marks.get(f.line)]
    out += [Finding(path, line, "pragma-no-reason", "platform-boundary pragma without a reason")
            for line, reason in marks.items() if not reason]
    return out


# ---------------------------------------------------------------------------
# Baseline / allowlist files
# ---------------------------------------------------------------------------

def parse_baseline(text: str, label: str) -> dict[tuple[str, str], int]:
    pairs: dict[tuple[str, str], int] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        head, sep, count = line.rpartition(":")
        path, sep2, rule = head.partition(":")
        if not (sep and sep2 and path and rule and BASELINE_COUNT.fullmatch(count) and int(count) > 0):
            raise ValueError(f"baseline {label}:{n}: expected 'path:rule:count' with a positive count, got {raw!r}")
        if (path, rule) in pairs:
            raise ValueError(f"baseline {label}:{n}: duplicate pair {path}:{rule}")
        pairs[(path, rule)] = int(count)
    return pairs


def read_baseline(path: str) -> dict[tuple[str, str], int]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"cannot read baseline {path}: {exc}") from exc
    return parse_baseline(text, path)


def read_allowlist(path: str) -> list[tuple[str, str, int]]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"cannot read allowlist {path}: {exc}") from exc
    entries = []
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        glob, _tab, reason = raw.partition("\t")
        if not glob.strip() or not reason.strip():
            raise ValueError(f"allowlist {path}:{n}: expected 'glob<TAB>reason' with a non-empty reason")
        entries.append((glob.strip(), reason.strip(), n))
    return entries


# ---------------------------------------------------------------------------
# File selection
# ---------------------------------------------------------------------------

# A tree without .git (a `git archive` copy holds exactly the tracked files) is walked, pruning these.
WALK_SKIP_DIRS = frozenset({".venv", "__pycache__", ".git", "node_modules"})


def git_py_files(root: Path) -> list[str]:
    """Tracked plus untracked-not-ignored *.py files (a new file is checked before it is staged); a tree walk
    when ``root`` has no .git. A .git whose git fails raises (never a walk: that would scan ignored files)."""
    if not (root / ".git").exists():
        found = []
        for dirpath, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in WALK_SKIP_DIRS]
            found += [Path(dirpath, n).relative_to(root).as_posix() for n in names if n.endswith(".py")]
        return sorted(f for f in found if (root / f).is_file())
    try:
        out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.py"],
                             cwd=root, check=True, capture_output=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"git ls-files failed: {exc}") from exc
    return sorted({f for f in out.decode("utf-8").split("\0") if f and (root / f).is_file()})


def normalise_given(root: Path, given: str) -> str:
    rel = os.path.relpath(os.path.abspath(root / given), root)
    if rel == ".." or rel.startswith(".." + os.sep):
        raise ValueError(f"{given}: outside the working directory {root}")
    return Path(rel).as_posix()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="check_platform_boundary.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--files-from", default=None, choices=["-"],
                    help="read the file list from stdin, one path per line")
    ap.add_argument("--baseline", default=None, help="path:rule:count lines")
    ap.add_argument("--allowlist", default=None, help="glob<TAB>reason lines")
    ap.add_argument("--write-baseline", default=None, metavar="PATH",
                    help="write the current counts as a baseline to PATH (stdout then carries nothing else)")
    ap.add_argument("paths", nargs="*")
    args = ap.parse_args(argv)

    write_mode = args.write_baseline is not None
    diag = sys.stderr if write_mode else sys.stdout
    root = Path.cwd()

    try:
        allow = read_allowlist(args.allowlist) if args.allowlist else []
        baseline = read_baseline(args.baseline) if args.baseline and not write_mode else {}
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    explicit = bool(args.paths) or args.files_from == "-"
    tracked: set[str] = set()
    try:
        if explicit:
            given = list(args.paths)
            if args.files_from == "-":
                given += [ln.strip() for ln in sys.stdin.read().splitlines()]
            files = sorted({normalise_given(root, g) for g in given if g.endswith(".py")})
            missing = [f for f in files if not (root / f).is_file()]
            if missing:
                print(f"error: no such file: {missing[0]}", file=sys.stderr)
                return 2
            try:
                tracked = set(git_py_files(root))
            except ValueError:
                tracked = set()  # not a git checkout: only the scanned files can match a glob
        else:
            tracked = set(git_py_files(root))
            files = [f for f in sorted(tracked) if not f.startswith(DEFAULT_EXCLUDED_PREFIXES)]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not files:
        print("0 files scanned", file=diag)
        return 2

    findings: list[Finding] = []
    for rel in files:
        try:
            data = (root / rel).read_bytes()
        except OSError as exc:
            print(f"error: cannot read {rel}: {exc}", file=sys.stderr)
            return 2
        globs = [g for g, _r, _n in allow if fnmatch.fnmatchcase(rel, g)]
        findings += [f for f in check_source(rel, data) if not globs or f.rule in NEVER_BASELINED]

    scanned = set(files)
    stale_allow = [Finding("ALLOWLIST", n, "stale-allowlist", f"glob {g!r} matches no tracked file")
                   for g, _r, n in allow if not any(fnmatch.fnmatchcase(p, g) for p in tracked | scanned)]

    counts: dict[tuple[str, str], int] = {}
    for f in findings:
        if f.rule not in NEVER_BASELINED:
            counts[(f.path, f.rule)] = counts.get((f.path, f.rule), 0) + 1

    if write_mode:
        return write_baseline(args.write_baseline, findings, counts, stale_allow, len(files))

    report: list[Finding] = [f for f in findings if f.rule in NEVER_BASELINED]
    for key in sorted(set(counts) | {k for k in baseline if not explicit or k[0] in scanned}):
        path, rule = key
        cur, base = counts.get(key, 0), baseline.get(key, 0)
        if cur > base:
            hits = [f for f in findings if (f.path, f.rule) == key]
            if base:  # the pair is baselined: list its findings plus the count delta
                report += hits
                report.append(Finding(path, 0, rule, f"new violation (current {cur} > baseline {base})"))
            else:  # a pair the baseline does not know: the findings alone are the new violations
                report += [replace(f, msg=f"{f.msg}; new violation (not in baseline)") for f in hits]
        elif cur < base:
            report.append(Finding(path, 0, rule,
                                  f"baseline is stale (current {cur} < baseline {base}); run --write-baseline"))
    report += stale_allow

    for f in sorted(report):
        print(f.text)
    print(f"{len(files)} files scanned, {len(report)} finding(s)", file=sys.stderr)
    return 1 if report else 0


def write_baseline(dest: str, findings: list[Finding], counts: dict[tuple[str, str], int],
                   stale_allow: list[Finding], n_files: int) -> int:
    blocking = sorted(f for f in findings if f.rule in NEVER_BASELINED)
    if blocking:
        for f in blocking:
            print(f.text, file=sys.stderr)
        print(f"{n_files} files scanned; refusing to write a baseline: {len(blocking)} finding(s) "
              "(syntax-error / pragma-no-reason) can never be baselined", file=sys.stderr)
        return 1
    lines = sorted(f"{path}:{rule}:{n}" for (path, rule), n in counts.items())
    try:
        with open(dest, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("".join(ln + "\n" for ln in lines))
    except OSError as exc:
        print(f"error: cannot write baseline {dest}: {exc}", file=sys.stderr)
        return 2
    for f in stale_allow:
        print(f"note: {f.text}", file=sys.stderr)
    print(f"{n_files} files scanned, {sum(counts.values())} finding(s) in {len(lines)} baseline line(s)",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
