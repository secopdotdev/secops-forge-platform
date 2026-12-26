"""G2 cross-module static gate (spec 2026-10-08-shared-platform-unification section 8.2).

Every test drives the checker as a CLI (`scripts/check_cross_module_calls.py`) against a
fixture tree under `tests/fixtures/cross_module/<case>` passed as `--root`. In that mode the
file set is every `*.py` under the root and folded paths are relative to it. stdout carries
only finding lines; notes and the summary go to stderr.
"""
from __future__ import annotations

import ast
import re
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.repo_guard

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "check_cross_module_calls.py"
FIX = "tests/fixtures/cross_module"


def run_checker(*args: str, stdin: str | None = None, cwd: Path = REPO):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=cwd, input=stdin, capture_output=True, text=True, timeout=120,
    )


def run_case(case: str, *extra: str, stdin: str | None = None):
    return run_checker("--root", f"{FIX}/{case}", *extra, stdin=stdin)


def lines(result) -> list[str]:
    return [ln for ln in result.stdout.splitlines() if ln.strip()]


def tagged(result, tag: str) -> list[str]:
    return [ln for ln in lines(result) if ln.startswith(tag + " ")]


def line_of(case: str, rel: str, needle: str) -> int:
    text = (REPO / FIX / case / rel).read_text(encoding="utf-8").splitlines()
    hits = [i for i, ln in enumerate(text, 1) if needle in ln]
    assert len(hits) == 1, (needle, hits)
    return hits[0]


def finding_lineno(line: str) -> int:
    return int(re.match(r"^[A-Z-]+ [^:]+:(\d+):", line).group(1))


def only_missing(result, expected: list[tuple[str, str]]):
    """Assert stdout is exactly one MISSING-ATTR line per (`var.attr`, target path)."""
    out = lines(result)
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert len(out) == len(expected), out
    assert not [ln for ln in out if ln.startswith("unresolved:")], out
    for ref, target in expected:
        hits = [ln for ln in out if ln.startswith("MISSING-ATTR ") and f" {ref} " in ln]
        assert len(hits) == 1, (ref, out)
        assert f"top level of {target})" in hits[0], (ref, target, hits[0])


# --- 1-5: one positive folding case per grammar rule --------------------------------

def test_fold_rule1_string_literal():
    only_missing(run_case("folding/rule1"), [("mod.missing_rule1", "pkg/target.py")])


def test_fold_rule2_path_file_chain():
    only_missing(run_case("folding/rule2"), [
        ("me.missing_self", "a/self_load.py"),
        ("mod.missing_parents", "a/target.py"),
        ("mod.missing_parent_parent", "a/b/target.py"),
    ])


def test_fold_rule3_folded_path_div_literal_segments():
    only_missing(run_case("folding/rule3"), [("mod.missing_rule3", "pkg/deep/target-file.py")])


def test_fold_rule4_name_assigned_once_module_and_function_scope():
    only_missing(run_case("folding/rule4"), [
        ("mod_a.missing_module_scope", "t_module.py"),
        ("mod_b.missing_function_scope", "t_function.py"),
    ])


def test_fold_rule5_helper_with_literal_call_sites():
    only_missing(run_case("folding/rule5"), [
        ("a_mod.missing_in_a", "pkg/a-one.py"),
        ("b_mod.missing_in_b", "pkg/b-two.py"),
    ])


# --- 6-9: bindings ------------------------------------------------------------------

def test_binding_module_from_spec_name_and_inline_call():
    only_missing(run_case("folding/bind_module_from_spec"), [
        ("mod.missing_via_function", "target.py"),
        ("inline.missing_inline", "other.py"),
    ])


def test_binding_parametric_helper_each_call_site_gets_its_own_literal():
    # beta must be checked against beta.py, not alpha.py: only_in_alpha exists in alpha only.
    only_missing(run_case("folding/bind_helper_param"), [("beta.only_in_alpha", "beta.py")])


def test_binding_no_arg_helper():
    only_missing(run_case("folding/bind_noarg_helper"), [("_M11.missing_noarg", "intel.py")])


def test_binding_one_hop_alias():
    only_missing(run_case("folding/bind_alias"), [("A.missing_alias", "target.py")])


# --- 10-15: findings (a) (b) (c) ----------------------------------------------------

def test_finding_a_missing_attribute():
    r = run_case("findings/a_missing")
    assert r.returncode == 1
    out = lines(r)
    assert len(out) == 1 and out[0].startswith("MISSING-ATTR "), out
    assert "mod.absent_one" in out[0]
    assert finding_lineno(out[0]) == line_of("findings/a_missing", "main.py", "mod.absent_one")


def test_finding_a_target_with_module_getattr_is_skipped_and_noted():
    r = run_case("findings/a_getattr")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert lines(r) == []
    assert "__getattr__" in r.stderr and "skipped" in r.stderr


def test_finding_b_run_in_executor_async_callable():
    r = run_case("findings/b_executor")
    assert r.returncode == 1
    out = tagged(r, "ASYNC-IN-EXEC")
    assert len(out) == len(lines(r)) == 4, lines(r)
    expected = {
        line_of("findings/b_executor", "main.py", needle)
        for needle in ("run_in_executor(None, X.async_fn, 1)",
                       "partial(X.async_fn, 2)", "lambda: X.async_fn(3)",
                       "run_in_executor(None, local_async, 4)")
    }
    assert {finding_lineno(ln) for ln in out} == expected
    assert sum("X.async_fn" in ln for ln in out) == 3
    assert sum("local_async" in ln for ln in out) == 1


def test_finding_b_asyncio_to_thread_async_callable():
    r = run_case("findings/b_to_thread")
    assert r.returncode == 1
    out = lines(r)
    assert len(out) == 1 and out[0].startswith("ASYNC-IN-EXEC ") and "X.async_fn" in out[0], out
    assert finding_lineno(out[0]) == line_of("findings/b_to_thread", "main.py", "to_thread(X.async_fn, 1)")
    assert "to_thread" in out[0]


def test_finding_c_arity_cannot_bind():
    r = run_case("findings/c_arity")
    assert r.returncode == 1
    out = lines(r)
    assert len(out) == 6 and all(ln.startswith("ARITY ") for ln in out), out
    bad = ("M.f(1, 2, 3)", "M.f(1)\n", "M.f(1, 2, z=9)", "M.f(1, a=2)", "M.g(1)\n", "M.h(a=1, b=2)")
    text = (REPO / FIX / "findings/c_arity/main.py").read_text(encoding="utf-8")
    expected = set()
    for n, ln in enumerate(text.splitlines(), 1):
        if any(ln == b.rstrip("\n") for b in bad):
            expected.add(n)
    assert len(expected) == 6
    assert {finding_lineno(ln) for ln in out} == expected


def test_finding_c_call_with_star_expansion_is_skipped_and_noted():
    r = run_case("findings/c_star")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert lines(r) == []
    assert "arity check skipped" in r.stderr


# --- 16-17: real-code reproductions (copies of 6b36b428) ----------------------------

def test_af17_reproduction_exact_findings():
    r = run_case("af17")
    assert r.returncode == 1
    out = lines(r)
    assert len(out) == 2, out
    pats = (
        r"^MISSING-ATTR investigations/identity-risk-correlate\.py:\d+: cs_mod\.build_idp ",
        r"^ASYNC-IN-EXEC investigations/identity-risk-correlate\.py:\d+: cs_mod\.collect ",
    )
    for pat in pats:
        assert sum(bool(re.match(pat, ln)) for ln in out) == 1, (pat, out)


def test_af26_reproduction_exact_findings():
    r = run_case("af26")
    assert r.returncode == 1
    out = lines(r)
    assert len(out) == 3, out
    pats = (
        r"^MISSING-ATTR investigations/vuln-report\.py:\d+: spot_mod\.build_falcon_spotlight ",
        r"^ASYNC-IN-EXEC investigations/vuln-report\.py:\d+: spot_mod\.collect_rows ",
        r"^ARITY investigations/vuln-report\.py:\d+: mdvm_mod\.collect ",
    )
    for pat in pats:
        assert sum(bool(re.match(pat, ln)) for ln in out) == 1, (pat, out)


# --- 18-22: exit codes, allowlist, syntax errors ------------------------------------

def test_clean_tree_exits_zero_with_empty_stdout():
    r = run_case("clean")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout == ""


def test_unresolved_site_without_allowlist_fails():
    r = run_case("unresolved")
    assert r.returncode == 1
    assert lines(r) == ["unresolved: main.py:_locate()"]


def test_unresolved_site_with_matching_allowlist_line_passes(tmp_path):
    allow = tmp_path / "allow.txt"
    allow.write_text("main.py\t_locate()\tfixture: dynamic locator on purpose\n", encoding="utf-8")
    r = run_case("unresolved", "--allowlist", str(allow))
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout == ""


def test_stale_allowlist_line_fails(tmp_path):
    allow = tmp_path / "allow.txt"
    allow.write_text("main.py\tnever_matches()\tstale on purpose\n", encoding="utf-8")
    r = run_case("clean", "--allowlist", str(allow))
    assert r.returncode == 1
    assert len(lines(r)) == 1 and lines(r)[0].startswith("stale-allowlist: main.py:never_matches()")
    # a stale line next to a live one: only the stale one is reported
    both = tmp_path / "both.txt"
    both.write_text("main.py\t_locate()\tlive\nmain.py\tnever_matches()\tstale\n", encoding="utf-8")
    r2 = run_case("unresolved", "--allowlist", str(both))
    assert r2.returncode == 1
    assert [ln.split(" (")[0] for ln in lines(r2)] == ["stale-allowlist: main.py:never_matches()"]


def test_syntax_error_is_a_finding_never_skipped():
    r = run_case("syntax_error")
    assert r.returncode == 1
    out = lines(r)
    assert len(out) == 1 and out[0].startswith("SYNTAX-ERROR bad.py:1:"), out


# --- 23-24: file selection ----------------------------------------------------------

def test_files_from_stdin_with_zero_lines_is_usage_error():
    r = run_checker("--root", f"{FIX}/clean", "--files-from", "-", stdin="")
    assert r.returncode == 2
    assert "0 files scanned" in r.stdout


def _git(cwd: Path, *args: str):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def test_default_scope_excludes_tests_claude_docs(tmp_path):
    bad = "import importlib.util\nspec = importlib.util.spec_from_file_location('x', locate())\n"
    (tmp_path / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
    for d in ("tests", ".claude", "docs"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "bad.py").write_text(bad, encoding="utf-8")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-f", "ok.py", "tests/bad.py", ".claude/bad.py", "docs/bad.py")
    r = run_checker(cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout == ""
    # control: the same violating file anywhere else is found, so the exclusion is real
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "bad.py").write_text(bad, encoding="utf-8")
    _git(tmp_path, "add", "-f", "src/bad.py")
    r2 = run_checker(cwd=tmp_path)
    assert r2.returncode == 1
    assert lines(r2) == ["unresolved: src/bad.py:locate()"]


_BAD = "import importlib.util\nspec = importlib.util.spec_from_file_location('x', locate())\n"


def test_default_scan_sees_a_new_untracked_file_but_not_an_ignored_one(tmp_path):
    (tmp_path / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("ignored.py\n", encoding="utf-8")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-f", "ok.py", ".gitignore")
    (tmp_path / "brand_new.py").write_text(_BAD, encoding="utf-8")        # never `git add`ed
    (tmp_path / "ignored.py").write_text(_BAD, encoding="utf-8")
    r = run_checker(cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert lines(r) == ["unresolved: brand_new.py:locate()"]


def test_default_scan_without_dot_git_walks_the_tree_like_a_git_archive_copy(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "bad.py").write_text(_BAD, encoding="utf-8")
    for skipped in (".venv/lib", "node_modules/n", "pkg/__pycache__", "tests"):
        (tmp_path / skipped).mkdir(parents=True)
        (tmp_path / skipped / "bad.py").write_text(_BAD, encoding="utf-8")
    r = run_checker(cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert lines(r) == ["unresolved: src/bad.py:locate()"]


def test_default_scan_in_a_checkout_whose_git_fails_is_a_one_line_usage_error(tmp_path):
    (tmp_path / "a.py").write_text(_BAD, encoding="utf-8")
    (tmp_path / ".git").mkdir()        # looks like a checkout, is not a repository: never walk (ignored files)
    r = run_checker(cwd=tmp_path)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "git ls-files failed" in r.stderr


# --- extra coverage -----------------------------------------------------------------

def test_grammar_name_assigned_twice_is_unresolved():
    r = run_case("folding/neg_twice_assigned")
    assert r.returncode == 1
    assert lines(r) == ["unresolved: main.py:_P"]


def test_grammar_helper_with_a_non_literal_call_site_is_unresolved():
    r = run_case("folding/neg_nonliteral_callsite")
    assert r.returncode == 1
    assert lines(r) == ["unresolved: main.py:_REPO / rel_path"]


def test_files_from_stdin_limits_the_scan():
    ok = run_case("syntax_error", "--files-from", "-", stdin="ok.py\n")
    assert ok.returncode == 0, (ok.stdout, ok.stderr)
    bad = run_case("syntax_error", "--files-from", "-", stdin="bad.py\n")
    assert bad.returncode == 1
    assert lines(bad)[0].startswith("SYNTAX-ERROR bad.py:1:")


def test_explicit_path_argument_limits_the_scan():
    r = run_checker("--root", f"{FIX}/syntax_error", "ok.py")
    assert r.returncode == 0, (r.stdout, r.stderr)


def test_partial_scan_does_not_judge_allowlist_lines_for_unread_files(tmp_path):
    allow = tmp_path / "allow.txt"
    allow.write_text("main.py\t_locate()\tlive for a full scan\n", encoding="utf-8")
    r = run_checker("--root", f"{FIX}/syntax_error", "ok.py", "--allowlist", str(allow))
    assert r.returncode == 0, (r.stdout, r.stderr)


@pytest.mark.parametrize("content", [
    "main.py\t_locate()\n",
    "main.py\t_locate()\t\n",
    "main.py\t_locate()\t   \n",
])
def test_allowlist_line_without_reason_is_usage_error(tmp_path, content):
    allow = tmp_path / "allow.txt"
    allow.write_text(content, encoding="utf-8")
    r = run_case("unresolved", "--allowlist", str(allow))
    assert r.returncode == 2
    assert "allowlist" in r.stderr and "non-empty reason" in r.stderr


def test_unreadable_allowlist_is_usage_error(tmp_path):
    r = run_case("clean", "--allowlist", str(tmp_path / "missing.txt"))
    assert r.returncode == 2
    assert "cannot read allowlist" in r.stderr


def test_checker_is_stdlib_only():
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    assert names <= set(sys.stdlib_module_names) | {"__future__"}, names


# --- round 1: cached-global loaders (I1), grammar negatives (I2), TARGET-MISSING (M1) ---

def test_cached_global_no_arg_loader_is_bound_finding_a():
    r = run_case("findings/cached_global")
    out = tagged(r, "MISSING-ATTR")
    assert len(out) == 1 and "m.missing_cached_attr" in out[0], lines(r)
    assert finding_lineno(out[0]) == line_of("findings/cached_global", "main.py", "m.missing_cached_attr")


def test_cached_global_no_arg_loader_is_bound_finding_b():
    r = run_case("findings/cached_global")
    out = tagged(r, "ASYNC-IN-EXEC")
    assert len(out) == 1 and "m.async_fn" in out[0], lines(r)


def test_cached_global_no_arg_loader_is_bound_finding_c():
    r = run_case("findings/cached_global")
    out = tagged(r, "ARITY")
    assert len(out) == 1 and "m.two" in out[0], lines(r)
    assert finding_lineno(out[0]) == line_of("findings/cached_global", "main.py", "m.two(1, 2, 3)")
    assert r.returncode == 1 and len(lines(r)) == 3, lines(r)


def test_grammar_plus_operator_is_not_a_path_join():
    r = run_case("folding/neg_plus_operator")
    assert r.returncode == 1
    assert lines(r) == ["unresolved: main.py:_HERE + 'target.py'"]


def test_grammar_absolute_literal_paths_are_unresolved():
    r = run_case("folding/neg_absolute_literal")
    assert r.returncode == 1
    assert lines(r) == [
        "unresolved: main.py:'/abs/target.py'",
        "unresolved: main.py:_HERE / '/abs/target.py'",
        "unresolved: main.py:'C:/abs/target.py'",
    ]


def test_target_missing_when_folded_target_is_absent():
    r = run_case("target_missing")
    assert r.returncode == 1
    out = lines(r)
    assert len(out) == 1 and out[0].startswith("TARGET-MISSING main.py:"), out
    assert "absent.py" in out[0] and "not found" in out[0]


def test_target_missing_when_folded_target_does_not_parse():
    r = run_case("target_unparseable")
    assert r.returncode == 1
    out = lines(r)
    assert len(out) == 2, out
    assert any(ln.startswith("SYNTAX-ERROR broken.py:1:") for ln in out)
    tm = [ln for ln in out if ln.startswith("TARGET-MISSING main.py:")]
    assert len(tm) == 1 and "broken.py" in tm[0] and "does not parse" in tm[0], out


def test_g2_gate_on_real_tree_with_allowlist_exits_zero_and_af26_without_allowlist_fails():
    r = run_checker("--allowlist", "scripts/cross_module_unresolved_allowlist.txt")
    assert r.returncode == 0 and lines(r) == [], (r.returncode, r.stdout, r.stderr)
    r2 = run_case("af26")
    assert r2.returncode == 1 and len(lines(r2)) == 3, lines(r2)
