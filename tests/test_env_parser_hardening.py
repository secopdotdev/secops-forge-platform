"""One dotenv parser: BOM, ``export``, quoted ``#`` and inline-comment behaviour, pinned on synthetic text.

Every value below is invented. Nothing here reads a real dotenv file. OD-4=A: an UNQUOTED value
is truncated at whitespace-then-``#`` (dotenv convention); quote values that contain ``#``.
"""
from __future__ import annotations

import ast
import subprocess
import textwrap
from pathlib import Path

import pytest
from tests._repo_files import repo_files

pytestmark = pytest.mark.repo_guard

ROOT = Path(__file__).resolve().parent.parent
BOM = "\ufeff"

# (label, text, expected parse_env_text result)
CASES = [
    ("bom", BOM + "FOO=bar\nBAZ=1\n", {"FOO": "bar", "BAZ": "1"}),
    ("bom-then-comment", BOM + "# c\nFOO=1\n", {"FOO": "1"}),
    ("export", "export FOO=bar\n", {"FOO": "bar"}),
    ("export-tab", "export\tFOO=bar\n", {"FOO": "bar"}),
    ("export-quoted-hash", 'export FOO="a # b"\n', {"FOO": "a # b"}),
    ("export-needs-whitespace", "exportFOO=bar\n", {"exportFOO": "bar"}),
    ("commented-export", "# export FOO=bar\n", {}),
    ("double-quoted-hash-then-comment", 'FOO="a # b" # note\n', {"FOO": "a # b"}),
    ("single-quoted-hash", "FOO='x # y'\n", {"FOO": "x # y"}),
    ("quoted-hash-no-space", 'FOO="a#b"\n', {"FOO": "a#b"}),
    ("quoted-leading-hash", 'SECRET="#abc123"\n', {"SECRET": "#abc123"}),
    ("unquoted-space-hash-is-comment", "FOO=ab #c\n", {"FOO": "ab"}),
    ("unquoted-tab-hash-is-comment", "FOO=ab\t#c\n", {"FOO": "ab"}),
    ("unquoted-inline-hash-kept", "FOO=a#b\n", {"FOO": "a#b"}),
    ("trailing-comment", "FOO=val  # note\n", {"FOO": "val"}),
    ("bare-comment-value-is-unset", "KEY=   # fill me\n", {}),
    ("hash-leading-value-is-unset", "FOO=# comment\n", {}),
    ("template-style-blank", "REQUESTS_CA_BUNDLE=                  # CA bundle for requests\n", {}),
    ("crlf", "FOO=bar\r\nBAZ=2\r\n", {"FOO": "bar", "BAZ": "2"}),
    ("spaces-around-equals", "FOO = bar\n", {"FOO": "bar"}),
    ("indented", "  FOO=bar  \n", {"FOO": "bar"}),
    ("empty-quoted-is-unset", 'FOO=""\n', {}),
    ("unbalanced-quote-kept-verbatim", 'FOO="abc\n', {"FOO": '"abc'}),
    ("quote-then-hash-no-space-kept-verbatim", 'FOO="abc"#c\n', {"FOO": '"abc"#c'}),
    ("value-with-equals", "FOO=a=b\n", {"FOO": "a=b"}),
    ("duplicate-last-wins", "FOO=1\nFOO=2\n", {"FOO": "2"}),
]


def _parsers():
    import run
    from shared import config as cfg
    from shared import secrets as sec
    return [
        ("secrets.parse_env_text", sec.parse_env_text),
        ("config._parse_env_text", cfg._parse_env_text),
        ("run._parse_env_text", run._parse_env_text),
    ]


@pytest.mark.parametrize("label,text,expected", CASES, ids=[c[0] for c in CASES])
def test_every_parser_entry_point_agrees_on_the_synthetic_corpus(label, text, expected):
    for name, parse in _parsers():
        assert parse(text) == expected, f"{name} disagrees on case {label!r}"


def test_config_alias_is_the_canonical_function():
    from shared import config as cfg
    from shared import secrets as sec
    assert cfg._parse_env_text is sec.parse_env_text


def test_parse_env_keys_includes_blank_keys_and_ignores_comments():
    from shared.secrets import parse_env_keys
    text = BOM + "export A=1\nB=\n# C=1\nD\n  E = \n"
    assert parse_env_keys(text) == {"A", "B", "E"}


def test_run_key_scanner_delegates():
    import run
    assert run._parse_env_keys("export A=1\nB=\n# C=1\n") == {"A", "B"}


# ----------------------------------------------------------- single-parser AST gate

SKIP_DIRS = frozenset({
    ".git", ".venv", "venv_linux", "node_modules", "tests", "docs", ".claude", "training",
    "dist", "build", "__pycache__", ".secrets-archive", ".scratch", ".superpowers", ".readme",
    ".planning", "active", "research",
})
CANONICAL = "shared/secrets.py"
# Other `=` splitters that are NOT dotenv parsers, with the reason.
ALLOWED_SPLITTERS = {
    "shared/platform/tenancy.py": "parses tenant=method / tenant=workspace config values, not dotenv files",
    "utilities/zscaler/verify-zscaler-trust.py": "splits printenv-style subprocess output, not a dotenv file",
}


def _python_files(root: Path) -> list[str]:
    """Repo .py files that exist on disk: tracked plus untracked-not-ignored (a plain walk without .git).

    A tracked file that is deleted in the working tree is skipped; one that cannot be parsed is
    reported by `_scan` as a gate failure, never as a raw traceback.
    """
    return sorted(f for f in repo_files(root, "*.py") if f.split("/")[0] not in SKIP_DIRS)


# Modules whose purpose is parsing dotenv / ini-style KEY=VALUE text.
PARSER_MODULES = frozenset({"dotenv", "configparser"})
SPLIT_ATTRS = frozenset({"split", "rsplit", "partition", "rpartition"})
SEARCH_ATTRS = frozenset({"index", "rindex", "find", "rfind"})


def _is_eq(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value == "="


def _is_dotenv_splitter(node: ast.AST) -> bool:
    """True for a call that splits or searches text on a literal ``=``, or an import of a dotenv parser.

    Covers split/rsplit/partition/rpartition with ``"="`` as any positional arg or as a ``sep=``
    keyword (so ``str.partition(line, "=")`` is caught too), index/rindex/find/rfind of ``"="``,
    and ``import dotenv`` / ``import configparser`` (incl. ``from ... import`` and submodules).
    """
    if isinstance(node, ast.Import):
        return any(a.name.split(".")[0] in PARSER_MODULES for a in node.names)
    if isinstance(node, ast.ImportFrom):
        return node.level == 0 and (node.module or "").split(".")[0] in PARSER_MODULES
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
        return False
    attr = node.func.attr
    if attr in SPLIT_ATTRS:
        return any(_is_eq(a) for a in node.args) or any(k.arg == "sep" and _is_eq(k.value) for k in node.keywords)
    if attr in SEARCH_ATTRS:
        return any(_is_eq(a) for a in node.args[:1])
    return False


def _scan(root: Path) -> tuple[dict[str, int], list[str]]:
    """(rel path -> count of dotenv-splitter sites, one-line problems for files that cannot be scanned)."""
    hits: dict[str, int] = {}
    errors: list[str] = []
    for rel in _python_files(root):
        try:
            tree = ast.parse((root / rel).read_text(encoding="utf-8"))
        except (SyntaxError, ValueError, OSError) as exc:  # ValueError covers null bytes and bad UTF-8
            detail = f"{type(exc).__name__} at line {exc.lineno}" if isinstance(exc, SyntaxError) else type(exc).__name__
            errors.append(f"{rel}: cannot parse ({detail}). Fix: repair or commit the file; the single-parser gate cannot scan it.")
            continue
        count = sum(1 for node in ast.walk(tree) if _is_dotenv_splitter(node))
        if count:
            hits[rel] = count
    return hits, errors


def second_parser_problems(root: Path) -> list[str]:
    hits, problems = _scan(root)
    if CANONICAL not in hits and not any(p.startswith(f"{CANONICAL}:") for p in problems):
        problems.append(f"{CANONICAL} has no dotenv line splitter. Fix: the gate is scanning the wrong root.")
    problems += [
        f"{rel}: second dotenv line splitter. Fix: call shared.secrets.parse_env_text / parse_env_keys."
        for rel in hits
        if rel != CANONICAL and rel not in ALLOWED_SPLITTERS
    ]
    return problems


def _mk(root: Path, files: dict[str, str]) -> None:
    for rel, src in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(src), encoding="utf-8")


CANON_SRC = 'def parse_env_text(t):\n    return [l.partition("=") for l in t.splitlines()]\n'


def test_second_parser_gate_fails_on_empty_fixture(tmp_path):
    assert "wrong root" in second_parser_problems(tmp_path)[0]


def test_second_parser_gate_fails_when_a_second_splitter_exists(tmp_path):
    _mk(tmp_path, {CANONICAL: CANON_SRC, "utilities/copy.py": 'k = "A=1".partition("=")\n'})
    assert any("utilities/copy.py" in p for p in second_parser_problems(tmp_path))


def test_second_parser_gate_also_catches_split_form(tmp_path):
    _mk(tmp_path, {CANONICAL: CANON_SRC, "run.py": 'k, v = "A=1".split("=", 1)\n'})
    assert any("run.py" in p for p in second_parser_problems(tmp_path))


def test_second_parser_gate_passes_with_only_the_canonical_parser(tmp_path):
    _mk(tmp_path, {CANONICAL: CANON_SRC})
    assert second_parser_problems(tmp_path) == []


# One synthetic second-parser per spelling the first matcher missed (review finding Important 1).
# The first two are the brief's original literal forms and must stay caught.
SECOND_PARSER_VARIANTS = {
    "partition": 'k, _, v = line.partition("=")\n',
    "split-maxsplit-positional": 'k, v = line.split("=", 1)\n',
    "split-no-maxsplit": 'parts = line.split("=")\n',
    "split-maxsplit-keyword": 'k, v = line.split("=", maxsplit=1)\n',
    "split-sep-keyword": 'k, v = line.split(sep="=", maxsplit=1)\n',
    "rsplit": 'k, v = line.rsplit("=", 1)\n',
    "rpartition": 'k, _, v = line.rpartition("=")\n',
    "unbound-partition": 'k, _, v = str.partition(line, "=")\n',
    "unbound-split": 'k, v = str.split(line, "=", 1)\n',
    "index": 'i = line.index("=")\n',
    "find": 'i = line.find("=")\n',
    "rfind": 'i = line.rfind("=")\n',
    "rindex": 'i = line.rindex("=")\n',
    "import-dotenv": "import dotenv\n",
    "from-dotenv": "from dotenv import dotenv_values\n",
    "from-dotenv-submodule": "from dotenv.main import DotEnv\n",
    "import-configparser": "import configparser\n",
    "from-configparser": "from configparser import ConfigParser\n",
}


@pytest.mark.parametrize("label", sorted(SECOND_PARSER_VARIANTS))
def test_second_parser_gate_catches_every_spelling(tmp_path, label):
    _mk(tmp_path, {CANONICAL: CANON_SRC, "utilities/copy.py": SECOND_PARSER_VARIANTS[label]})
    problems = second_parser_problems(tmp_path)
    assert any("utilities/copy.py" in p for p in problems), f"{label} escaped the gate: {problems}"


@pytest.mark.parametrize("src", [
    'parts = text.split(",")\n',
    'a, b = text.split(":", 1)\n',
    'i = text.index(":")\n',
    'j = text.find("==")\n',
    'k = "-".join(parts).partition("::")\n',
    "import json\nfrom pathlib import Path\n",
    'text.replace("=", ":")\n',
])
def test_second_parser_gate_ignores_unrelated_string_calls(tmp_path, src):
    _mk(tmp_path, {CANONICAL: CANON_SRC, "utilities/ok.py": src})
    assert second_parser_problems(tmp_path) == []


def test_allowlist_still_exempts_a_listed_file_with_a_splitter(tmp_path):
    listed = next(iter(ALLOWED_SPLITTERS))
    _mk(tmp_path, {CANONICAL: CANON_SRC, listed: 'a, _, b = x.partition("=")\n'})
    assert second_parser_problems(tmp_path) == []


def _track(root: Path, *rels: str) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(root), "add", "--", *rels], check=True)


def test_gate_skips_tracked_file_deleted_in_working_tree(tmp_path):
    _mk(tmp_path, {CANONICAL: CANON_SRC, "utilities/gone.py": "x = 1\n"})
    _track(tmp_path, CANONICAL, "utilities/gone.py")
    (tmp_path / "utilities/gone.py").unlink()
    assert second_parser_problems(tmp_path) == []


def test_gate_reports_syntax_broken_tracked_file_as_one_clear_line(tmp_path):
    _mk(tmp_path, {CANONICAL: CANON_SRC, "utilities/broken.py": "def f(:\n"})
    _track(tmp_path, CANONICAL, "utilities/broken.py")
    problems = second_parser_problems(tmp_path)
    assert len(problems) == 1
    assert problems[0].startswith("utilities/broken.py: cannot parse")
    assert ". Fix: " in problems[0]
    assert "\n" not in problems[0] and "Traceback" not in problems[0]


def test_gate_reports_syntax_broken_file_in_plain_directory_walk(tmp_path):
    _mk(tmp_path, {CANONICAL: CANON_SRC, "run.py": "def f(:\n"})
    problems = second_parser_problems(tmp_path)
    assert len(problems) == 1 and problems[0].startswith("run.py: cannot parse")


def test_real_tree_has_exactly_one_dotenv_parser():
    assert second_parser_problems(ROOT) == []
