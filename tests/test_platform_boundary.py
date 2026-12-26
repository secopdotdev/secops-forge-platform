"""G1 platform-boundary gate (spec 2026-10-08-shared-platform-unification section 8.1).

Every test drives `scripts/check_platform_boundary.py` as a CLI. Rule fixtures live under
`tests/fixtures/platform_boundary/` and are passed as explicit paths (explicit paths are
never filtered by the default `tests/` exclusion); baseline / allowlist / default-scan tests
build a small project in `tmp_path` and run with that directory as the cwd (the checker's
repo-relative paths are relative to the cwd).

Output contract the tests pin: stdout carries only finding lines
(`path:LINE: [rule] message`, `path: [rule] new violation ...` / `baseline is stale ...`,
`ALLOWLIST:N: [stale-allowlist] ...`); the summary goes to stderr; with `--write-baseline`
every diagnostic goes to stderr and stdout carries only baseline lines.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.repo_guard

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "check_platform_boundary.py"
FIX = "tests/fixtures/platform_boundary"
FINDING = re.compile(r"^(?P<path>[^\s:]+):(?P<line>\d+): \[(?P<rule>[^\]]+)\] ")
SUMMARY = re.compile(r"(\d+) files scanned, (\d+) finding\(s\)")


def run_checker(*args: str, stdin: str | None = None, cwd: Path = REPO):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=cwd, input=stdin, capture_output=True, text=True, timeout=120,
    )


def out_lines(result) -> list[str]:
    return [ln for ln in result.stdout.splitlines() if ln.strip()]


def findings(result) -> list[tuple[str, int, str]]:
    """The `path:LINE: [rule]` finding lines on stdout as (path, line, rule), in order."""
    found = []
    for ln in out_lines(result):
        m = FINDING.match(ln)
        if m:
            found.append((m["path"], int(m["line"]), m["rule"]))
    return found


def tagged(result, rule: str) -> list[str]:
    return [ln for ln in out_lines(result) if f"[{rule}]" in ln]


def line_of(rel: str, needle: str, base: Path = REPO) -> int:
    text = (base / rel).read_text(encoding="utf-8").splitlines()
    hits = [i for i, ln in enumerate(text, 1) if needle in ln]
    assert len(hits) == 1, (rel, needle, hits)
    return hits[0]


def expect_fixture(name: str, expected: list[tuple[str, str]]):
    """Run the checker on one rules fixture; stdout must be exactly the expected findings.

    `expected` is a list of (rule, needle) where `needle` selects the unique source line.
    A missing script, a crash, or a different rule all fail here (exit 1 + exact lines).
    """
    rel = f"{FIX}/rules/{name}"
    r = run_checker(rel)
    want = sorted((rel, line_of(rel, needle), rule) for rule, needle in expected)
    assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
    assert len(out_lines(r)) == len(want), r.stdout  # no stray non-finding lines
    assert sorted(findings(r)) == want, (findings(r), want)
    assert SUMMARY.search(r.stderr), r.stderr
    return r


def write_tree(base: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return base


def git(cwd: Path, *args: str):
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    )


def git_project(base: Path, files: dict[str, str]) -> Path:
    write_tree(base, files)
    git(base, "init", "-q")
    git(base, "add", "-A")
    return base


# --- import rules ------------------------------------------------------------------

def test_import_httpx_plain():
    expect_fixture("import_httpx_plain.py", [("import:httpx", "import httpx")])


def test_import_httpx_from_import():
    expect_fixture("import_httpx_from.py", [("import:httpx", "from httpx import")])


def test_import_httpx_function_local():
    expect_fixture("import_httpx_local.py", [("import:httpx", "    import httpx")])


def test_import_falconpy():
    expect_fixture("import_falconpy.py", [("import:falconpy", "from falconpy import")])


def test_import_msal():
    expect_fixture("import_msal.py", [("import:msal", "import msal")])


def test_import_urllib_request_plain_and_from_urllib_import_request():
    expect_fixture("import_urllib_request.py", [("import:urllib.request", "import urllib.request")])
    expect_fixture("import_urllib_from_request.py", [("import:urllib.request", "from urllib import request")])


def test_import_http_client_plain_and_from_http_import_client():
    expect_fixture("import_http_client.py", [("import:http.client", "import http.client")])
    expect_fixture("import_http_from_client.py", [("import:http.client", "from http import client")])


def test_import_requests_aiohttp_urllib3_each_get_their_own_rule():
    expect_fixture("import_other_modules.py", [
        ("import:requests", "import requests"),
        ("import:aiohttp", "import aiohttp"),
        ("import:urllib3", "from urllib3 import"),
    ])


def test_import_dynamic_import_module_and_dunder_import_with_forbidden_constant():
    expect_fixture("import_dynamic.py", [
        ("import:dynamic", "importlib.import_module("),
        ("import:dynamic", "__import__("),
    ])


def test_import_of_a_submodule_of_a_forbidden_package_is_flagged_once_per_statement(tmp_path):
    write_tree(tmp_path, {"a.py": "import requests.adapters\nfrom httpx._client import Client\n"
                                  "from httpx import AsyncClient, Client as C\nimport falconpy.oauth2 as o\n"})
    r = run_checker("a.py", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert [(f[1], f[2]) for f in findings(r)] == [
        (1, "import:requests"), (2, "import:httpx"), (3, "import:httpx"), (4, "import:falconpy")]


def test_relative_and_stdlib_lookalikes_are_not_imports(tmp_path):
    write_tree(tmp_path, {"a.py": "from . import httpx\nfrom .requests import x\nfrom .. import msal\n"
                                  "import urllib\nimport http\nimport urllib.parse\nfrom urllib import parse\n"
                                  "from http import HTTPStatus\nimport requests_toolbelt_not_a_match\n"})
    r = run_checker("a.py", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)


# --- bearer / authorization / nextlink ---------------------------------------------

def test_bearer_plain_string():
    expect_fixture("bearer_plain.py", [("bearer", "Bearer abc123")])


def test_bearer_fstring_reports_once_not_per_constant_part():
    expect_fixture("bearer_fstring.py", [("bearer", 'f"Bearer')])


def test_authorization_dict_key():
    expect_fixture("authorization_dict.py", [("authorization", '{"Authorization"')])


def test_authorization_subscript():
    expect_fixture("authorization_subscript.py", [("authorization", 'headers["Authorization"]')])


def test_nextlink_plain():
    expect_fixture("nextlink_plain.py", [("nextlink", '"nextLink"')])


def test_nextlink_odata_suffix():
    expect_fixture("nextlink_odata.py", [("nextlink", "alerts@odata.nextLink")])


# --- secret-read -------------------------------------------------------------------

def test_secret_read_getenv_required():
    expect_fixture("secret_read_getenv_required.py", [("secret-read", 'getenv_required("X_CLIENT_SECRET")')])


def test_secret_read_os_environ_subscript():
    expect_fixture("secret_read_environ_subscript.py", [("secret-read", 'os.environ["X_CLIENT_SECRET"]')])


def test_secret_read_os_environ_get():
    expect_fixture("secret_read_environ_get.py", [("secret-read", 'os.environ.get("X_API_KEY")')])


def test_secret_read_os_getenv():
    expect_fixture("secret_read_getenv.py", [("secret-read", 'os.getenv("X_API_KEY")')])


def test_secret_read_env_get_with_fstring_suffix():
    expect_fixture("secret_read_env_get_fstring.py", [("secret-read", 'env.get(f"{p}_CLIENT_SECRET")')])


# --- syntax-error, clean -----------------------------------------------------------

def test_syntax_error_is_a_finding_never_skipped():
    expect_fixture("syntax_error.py", [("syntax-error", "def broken(:")])


def test_syntax_error_next_to_a_clean_file_still_fails():
    r = run_checker(f"{FIX}/rules/clean.py", f"{FIX}/rules/syntax_error.py")
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert [f[2] for f in findings(r)] == ["syntax-error"]
    assert "2 files scanned, 1 finding(s)" in r.stderr


def test_clean_fixture_with_near_misses_passes():
    r = run_checker(f"{FIX}/rules/clean.py")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout == ""
    assert "1 files scanned, 0 finding(s)" in r.stderr


# --- pragma ------------------------------------------------------------------------

def test_pragma_with_reason_suppresses_its_node():
    r = run_checker(f"{FIX}/pragma/suppressed.py")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout == ""


def test_pragma_suppresses_only_the_node_on_its_line():
    rel = f"{FIX}/pragma/partial.py"
    r = run_checker(rel)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert findings(r) == [(rel, line_of(rel, "import msal"), "import:msal")]


def test_pragma_with_empty_reason_is_its_own_finding_and_does_not_suppress():
    rel = f"{FIX}/pragma/empty_reason.py"
    r = run_checker(rel)
    lineno = line_of(rel, "import httpx")
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert sorted(findings(r)) == sorted([(rel, lineno, "import:httpx"), (rel, lineno, "pragma-no-reason")])


def test_pragma_must_sit_on_the_first_line_of_the_flagged_node():
    rel = f"{FIX}/pragma/wrong_line.py"
    r = run_checker(rel)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert findings(r) == [(rel, line_of(rel, '"Authorization"'), "authorization")]


def test_pragma_lookalike_inside_a_string_is_not_a_pragma(tmp_path):
    write_tree(tmp_path, {
        "a.py": 'S = "Bearer q # platform-boundary: allow looks like a pragma"\n'
                'T = "# platform-boundary: allow"\n'
                'import httpx\n'})
    r = run_checker("a.py", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert [(f[1], f[2]) for f in findings(r)] == [(1, "bearer"), (3, "import:httpx")]  # nothing suppressed, no pragma-no-reason


def test_pragma_may_follow_another_comment_on_the_line(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx  # noqa: E401  # platform-boundary: allow vendor probe\n"})
    r = run_checker("a.py", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)


def test_pragma_word_must_be_exactly_allow(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx  # platform-boundary: allowed because\n"})
    r = run_checker("a.py", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert [f[2] for f in findings(r)] == ["import:httpx"]


def test_pragma_no_reason_cannot_be_covered_by_a_baseline(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx  # platform-boundary: allow\n",
                          "base.txt": "a.py:import:httpx:1\na.py:pragma-no-reason:1\n"})
    r = run_checker("a.py", "--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert [f[2] for f in findings(r)] == ["pragma-no-reason"]  # the baselined import stays covered


def test_syntax_error_cannot_be_covered_by_a_baseline(tmp_path):
    write_tree(tmp_path, {"bad.py": "def f(:\n", "base.txt": "bad.py:syntax-error:1\n"})
    r = run_checker("bad.py", "--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert [f[2] for f in findings(r)] == ["syntax-error"]


def test_a_file_the_parser_overflows_on_is_a_syntax_error_not_a_crash(tmp_path):
    write_tree(tmp_path, {"deep.py": "x = " + "+".join(["1"] * 200000) + "\n"})
    r = run_checker("deep.py", cwd=tmp_path)
    assert r.returncode == 1, (r.returncode, r.stdout, r.stderr[-300:])
    assert [f[2] for f in findings(r)] == ["syntax-error"]
    assert "Traceback" not in r.stderr


def test_findings_within_a_file_are_sorted_by_line(tmp_path):
    write_tree(tmp_path, {"a.py": "def f():\n    import httpx\nimport msal\nX = 'Bearer q'\n"})
    r = run_checker("a.py", cwd=tmp_path)
    assert [(f[1], f[2]) for f in findings(r)] == [(2, "import:httpx"), (3, "import:msal"), (4, "bearer")]


# --- allowlist ---------------------------------------------------------------------

def test_allowlisted_file_passes_and_unlisted_sibling_fails(tmp_path):
    src = REPO / FIX / "allow"
    shutil.copytree(src, tmp_path / "proj")
    proj = tmp_path / "proj"
    (proj / "al.txt").write_text("shared/http_like.py\tthe single httpx client factory\n", encoding="utf-8")
    ok = run_checker("shared/http_like.py", "--allowlist", "al.txt", cwd=proj)
    assert ok.returncode == 0, (ok.stdout, ok.stderr)
    both = run_checker("shared/http_like.py", "violator.py", "--allowlist", "al.txt", cwd=proj)
    assert both.returncode == 1, (both.stdout, both.stderr)
    assert findings(both) == [("violator.py", 1, "import:httpx")]


def test_allowlist_glob_uses_fnmatch_on_repo_relative_posix_path(tmp_path):
    write_tree(tmp_path, {
        "shared/platform/deep/x.py": "import httpx\n",
        "shared/other.py": "import httpx\n",
        "al.txt": "shared/platform/**\tplatform clients and the resolver\n",
    })
    r = run_checker("shared/platform/deep/x.py", "shared/other.py", "--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert findings(r) == [("shared/other.py", 1, "import:httpx")]


def test_allowlist_does_not_exempt_a_syntax_error(tmp_path):
    write_tree(tmp_path, {"bad.py": "def f(:\n", "al.txt": "bad.py\tlisted by mistake\n"})
    r = run_checker("bad.py", "--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert [f[2] for f in findings(r)] == ["syntax-error"]


def test_stale_allowlist_entry_fails_in_default_scan(tmp_path):
    git_project(tmp_path, {"a.py": "x = 1\n", "al.txt": "gone/*.py\tfile was deleted\n"})
    r = run_checker("--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    stale = tagged(r, "stale-allowlist")
    assert len(stale) == 1 and "gone/*.py" in stale[0] and "ALLOWLIST:1:" in stale[0], r.stdout


def test_stale_allowlist_entry_fails_with_explicit_files(tmp_path):
    write_tree(tmp_path, {"a.py": "x = 1\n", "al.txt": "nope/*.py\tnever existed\n"})
    r = run_checker("a.py", "--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert len(tagged(r, "stale-allowlist")) == 1, r.stdout


def test_stale_allowlist_line_number_counts_comment_and_blank_lines(tmp_path):
    write_tree(tmp_path, {"a.py": "x = 1\n", "al.txt": "# header\n\na.py\tlive\ngone.py\tdeleted\n"})
    r = run_checker("a.py", "--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert tagged(r, "stale-allowlist")[0].startswith("ALLOWLIST:4:"), r.stdout


def test_partial_scan_does_not_call_an_entry_for_an_unscanned_tracked_file_stale(tmp_path):
    git_project(tmp_path, {"a.py": "x = 1\n", "other.py": "import httpx\n", "al.txt": "other.py\tfactory\n"})
    r = run_checker("a.py", "--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)


def test_live_allowlist_entry_is_not_stale(tmp_path):
    git_project(tmp_path, {"shared/http.py": "import httpx\n", "al.txt": "shared/http.py\tclient factory\n"})
    r = run_checker("--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)


def test_allowlist_line_without_a_reason_is_a_usage_error(tmp_path):
    write_tree(tmp_path, {"a.py": "x = 1\n", "al.txt": "a.py\t\n"})
    r = run_checker("a.py", "--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "allowlist" in r.stderr and "reason" in r.stderr


def test_allowlist_line_without_a_tab_is_a_usage_error(tmp_path):
    write_tree(tmp_path, {"a.py": "x = 1\n", "al.txt": "a.py just spaces\n"})
    r = run_checker("a.py", "--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "al.txt:1" in r.stderr and "<TAB>" in r.stderr


def test_unreadable_allowlist_is_a_usage_error(tmp_path):
    write_tree(tmp_path, {"a.py": "x = 1\n"})
    r = run_checker("a.py", "--allowlist", "missing.txt", cwd=tmp_path)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "allowlist" in r.stderr


def test_allowlist_accepts_blank_and_comment_lines(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx\n", "al.txt": "# note\n\na.py\treason here\n"})
    r = run_checker("a.py", "--allowlist", "al.txt", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)


# --- baseline ratchet --------------------------------------------------------------

def many(tmp_path: Path) -> Path:
    shutil.copy(REPO / FIX / "counts" / "many.py", tmp_path / "many.py")
    return tmp_path


def test_baseline_equal_to_current_exits_zero(tmp_path):
    many(tmp_path)
    (tmp_path / "base.txt").write_text("many.py:bearer:1\nmany.py:import:httpx:3\n", encoding="utf-8")
    r = run_checker("many.py", "--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout == ""


def test_current_above_baseline_is_a_new_violation(tmp_path):
    many(tmp_path)
    (tmp_path / "base.txt").write_text("many.py:bearer:1\nmany.py:import:httpx:2\n", encoding="utf-8")
    r = run_checker("many.py", "--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    new = tagged(r, "import:httpx")
    assert any("new violation" in ln and "3" in ln and "2" in ln for ln in new), r.stdout
    assert len(findings(r)) == 3  # the pair's findings are listed so the new one can be found
    assert not tagged(r, "bearer")  # the covered pair stays silent


def test_pair_missing_from_baseline_is_a_new_violation(tmp_path):
    many(tmp_path)
    (tmp_path / "base.txt").write_text("many.py:import:httpx:3\n", encoding="utf-8")
    r = run_checker("many.py", "--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert any("new violation" in ln for ln in tagged(r, "bearer")), r.stdout


def test_no_baseline_flag_means_every_finding_is_new(tmp_path):
    many(tmp_path)
    r = run_checker("many.py", cwd=tmp_path)
    assert r.returncode == 1
    assert len(findings(r)) == 4


def test_current_below_baseline_is_stale_and_names_write_baseline(tmp_path):
    many(tmp_path)
    (tmp_path / "base.txt").write_text("many.py:bearer:1\nmany.py:import:httpx:5\n", encoding="utf-8")
    r = run_checker("many.py", "--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    stale = [ln for ln in tagged(r, "import:httpx") if "stale" in ln]
    assert len(stale) == 1 and "--write-baseline" in stale[0], r.stdout
    assert "3" in stale[0] and "5" in stale[0]


def test_baseline_line_for_a_vanished_pair_is_stale(tmp_path):
    many(tmp_path)
    (tmp_path / "base.txt").write_text(
        "many.py:bearer:1\nmany.py:import:httpx:3\nmany.py:nextlink:1\n", encoding="utf-8")
    r = run_checker("many.py", "--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert any("stale" in ln for ln in tagged(r, "nextlink")), r.stdout


def test_partial_scan_does_not_call_unscanned_baseline_lines_stale(tmp_path):
    write_tree(tmp_path, {"a.py": "x = 1\n", "base.txt": "other.py:import:httpx:2\n"})
    r = run_checker("a.py", "--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)


def test_default_scan_calls_baseline_line_for_a_deleted_file_stale(tmp_path):
    git_project(tmp_path, {"a.py": "x = 1\n", "base.txt": "deleted.py:import:httpx:2\n"})
    r = run_checker("--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert any("stale" in ln for ln in tagged(r, "import:httpx")), r.stdout


def test_missing_baseline_file_is_a_usage_error(tmp_path):
    write_tree(tmp_path, {"a.py": "x = 1\n"})
    r = run_checker("a.py", "--baseline", "nope.txt", cwd=tmp_path)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "baseline" in r.stderr


@pytest.mark.parametrize("bad", [
    "many.py:import:httpx\n",          # no count
    "many.py:import:httpx:x\n",        # non-integer count
    "many.py:import:httpx:0\n",        # zero count is never written
    "many.py:import:httpx:1\nmany.py:import:httpx:2\n",  # duplicate pair
    "garbage\n",
])
def test_malformed_baseline_is_a_usage_error(tmp_path, bad):
    many(tmp_path)
    (tmp_path / "base.txt").write_text(bad, encoding="utf-8")
    r = run_checker("many.py", "--baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "baseline" in r.stderr


# --- --write-baseline --------------------------------------------------------------

def test_write_baseline_writes_sorted_lines_and_a_second_run_exits_zero(tmp_path):
    write_tree(tmp_path, {"b.py": "import msal\n", "a.py": "import httpx\nimport httpx\nX = 'Bearer q'\n",
                          "c.py": "x = 1\n"})
    w = run_checker("a.py", "b.py", "c.py", "--write-baseline", "base.txt", cwd=tmp_path)
    assert w.returncode == 0, (w.stdout, w.stderr)
    assert w.stdout == ""  # nothing but baseline lines may reach stdout, and the file is not stdout
    text = (tmp_path / "base.txt").read_text(encoding="utf-8")
    lines = text.splitlines()
    assert lines == ["a.py:bearer:1", "a.py:import:httpx:2", "b.py:import:msal:1"]
    assert lines == sorted(lines) and text.endswith("\n")
    again = run_checker("a.py", "b.py", "c.py", "--baseline", "base.txt", cwd=tmp_path)
    assert again.returncode == 0, (again.stdout, again.stderr)
    rewrite = run_checker("a.py", "b.py", "c.py", "--baseline", "base.txt",
                          "--write-baseline", "base.txt", cwd=tmp_path)
    assert rewrite.returncode == 0 and (tmp_path / "base.txt").read_text(encoding="utf-8") == text


def test_write_baseline_to_stdout_keeps_diagnostics_on_stderr(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx\n"})
    r = run_checker("a.py", "--write-baseline", "/dev/stdout", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout == "a.py:import:httpx:1\n"
    assert SUMMARY.search(r.stderr), r.stderr


def test_write_baseline_zero_files_diagnostic_goes_to_stderr_only(tmp_path):
    r = run_checker("--files-from", "-", "--write-baseline", "/dev/stdout", stdin="", cwd=tmp_path)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert r.stdout == ""
    assert "0 files scanned" in r.stderr


def test_write_baseline_ignores_the_baseline_file_so_it_can_be_created(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx\n"})
    r = run_checker("a.py", "--baseline", "does-not-exist.txt", "--write-baseline", "does-not-exist.txt", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert (tmp_path / "does-not-exist.txt").read_text(encoding="utf-8") == "a.py:import:httpx:1\n"


def test_write_baseline_respects_pragmas_and_allowlist(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx  # platform-boundary: allow probe\nimport msal\n",
                          "ok.py": "import httpx\n", "al.txt": "ok.py\tfactory\n"})
    r = run_checker("a.py", "ok.py", "--allowlist", "al.txt", "--write-baseline", "/dev/stdout", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout == "a.py:import:msal:1\n"


def test_write_baseline_notes_a_stale_allowlist_entry_on_stderr_only(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx\n", "al.txt": "gone.py\tdeleted\n"})
    r = run_checker("a.py", "--allowlist", "al.txt", "--write-baseline", "/dev/stdout", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout == "a.py:import:httpx:1\n"
    assert "stale-allowlist" in r.stderr


def test_write_baseline_refuses_when_a_finding_cannot_be_baselined(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx\n", "bad.py": "def f(:\n"})
    r = run_checker("a.py", "bad.py", "--write-baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert not (tmp_path / "base.txt").exists()
    assert "bad.py:1: [syntax-error]" in r.stderr  # the blocking finding itself is shown, on stderr
    assert r.stdout == ""


def test_write_baseline_of_a_clean_scan_writes_an_empty_file(tmp_path):
    write_tree(tmp_path, {"a.py": "x = 1\n"})
    r = run_checker("a.py", "--write-baseline", "base.txt", cwd=tmp_path)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert (tmp_path / "base.txt").read_text(encoding="utf-8") == ""


# --- file selection, exit codes ----------------------------------------------------

def test_files_from_stdin_with_zero_lines_exits_two_with_zero_files_scanned():
    r = run_checker("--files-from", "-", stdin="")
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "0 files scanned" in r.stdout


def test_files_from_stdin_with_only_blank_lines_is_also_zero_files():
    r = run_checker("--files-from", "-", stdin="\n  \n")
    assert r.returncode == 2 and "0 files scanned" in r.stdout


def test_files_from_stdin_scans_the_listed_files():
    r = run_checker("--files-from", "-", stdin=f"{FIX}/rules/import_msal.py\n{FIX}/rules/clean.py\n")
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert [f[2] for f in findings(r)] == ["import:msal"]
    assert "2 files scanned, 1 finding(s)" in r.stderr


def test_files_from_stdin_combines_with_positional_paths():
    r = run_checker(f"{FIX}/rules/clean.py", "--files-from", "-", stdin=f"{FIX}/rules/import_msal.py\n")
    assert r.returncode == 1 and "2 files scanned" in r.stderr


def test_non_python_paths_are_ignored(tmp_path):
    write_tree(tmp_path, {"notes.txt": "import httpx\n"})
    r = run_checker("notes.txt", cwd=tmp_path)
    assert r.returncode == 2 and "0 files scanned" in r.stdout


def test_explicit_path_that_does_not_exist_is_a_usage_error(tmp_path):
    r = run_checker("ghost.py", cwd=tmp_path)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "ghost.py" in r.stderr


def test_explicit_path_outside_the_cwd_is_a_usage_error(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    inner = tmp_path / "inner"
    inner.mkdir()
    r = run_checker(str(outside), cwd=inner)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "outside" in r.stderr and "outside.py" in r.stderr


def test_absolute_path_inside_the_cwd_is_reported_repo_relative(tmp_path):
    write_tree(tmp_path, {"sub/a.py": "import httpx\n"})
    r = run_checker(str(tmp_path / "sub" / "a.py"), cwd=tmp_path)
    assert r.returncode == 1
    assert findings(r) == [("sub/a.py", 1, "import:httpx")]


def test_unknown_flag_is_a_usage_error():
    r = run_checker("--no-such-flag")
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "usage" in r.stderr.lower()


def test_default_scan_skips_tests_claude_and_docs_but_reads_everything_else(tmp_path):
    git_project(tmp_path, {
        "tests/t.py": "import httpx\n", ".claude/c.py": "import httpx\n", "docs/d.py": "import httpx\n",
        "pkg/mod.py": "import msal\n", "pkg/readme.md": "import httpx\n",
    })
    r = run_checker(cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert findings(r) == [("pkg/mod.py", 1, "import:msal")]
    assert "1 files scanned" in r.stderr


def test_default_scan_without_dot_git_walks_the_tree(tmp_path):
    """A `git archive` copy has no .git: the default scan walks it (skipping .venv, __pycache__, node_modules)."""
    write_tree(tmp_path, {"a.py": "import httpx\n", ".venv/lib/v.py": "import httpx\n",
                          "node_modules/n/m.py": "import httpx\n", "pkg/__pycache__/c.py": "import httpx\n",
                          "tests/t.py": "import httpx\n"})
    r = run_checker(cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert findings(r) == [("a.py", 1, "import:httpx")]


def test_default_scan_sees_a_new_untracked_file_but_not_an_ignored_one(tmp_path):
    git_project(tmp_path, {"ok.py": "X = 1\n", ".gitignore": "ignored.py\n"})
    write_tree(tmp_path, {"brand_new.py": "import httpx\n", "ignored.py": "import httpx\n"})   # never `git add`ed
    r = run_checker(cwd=tmp_path)
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert findings(r) == [("brand_new.py", 1, "import:httpx")]


def test_default_scan_in_a_checkout_whose_git_fails_is_a_one_line_usage_error(tmp_path):
    write_tree(tmp_path, {"a.py": "import httpx\n"})
    (tmp_path / ".git").mkdir()        # looks like a checkout, is not a repository: never walk (ignored files)
    r = run_checker(cwd=tmp_path)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "git ls-files" in r.stderr


def test_default_scan_with_no_python_files_exits_two(tmp_path):
    git_project(tmp_path, {"readme.md": "hi\n"})
    r = run_checker(cwd=tmp_path)
    assert r.returncode == 2 and "0 files scanned" in r.stdout


def test_findings_are_sorted_and_stdout_has_no_summary(tmp_path):
    write_tree(tmp_path, {"b.py": "import msal\n", "a.py": "import httpx\n"})
    r = run_checker("b.py", "a.py", cwd=tmp_path)
    assert [f[0] for f in findings(r)] == ["a.py", "b.py"]
    assert "files scanned" not in r.stdout and "files scanned" in r.stderr


def test_checker_source_is_clean_once_allowlisted_as_the_spec_lists_it(tmp_path):
    """Spec 8.1 allowlists the checker for its own rule literals; nothing else may be wrong with it."""
    al = tmp_path / "al.txt"
    al.write_text("scripts/check_platform_boundary.py\tthe checker's own rule literals\n", encoding="utf-8")
    r = run_checker("scripts/check_platform_boundary.py", "scripts/check_baseline_not_grown.py",
                    "--allowlist", str(al))
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert "2 files scanned, 0 finding(s)" in r.stderr


@pytest.mark.skipif(not Path(REPO / "scripts" / "platform_boundary_final").exists(),
                    reason="U7's ratchet task creates scripts/platform_boundary_final")
def test_baseline_is_empty():
    assert (REPO / "scripts" / "platform_boundary_baseline.txt").read_text(encoding="utf-8").strip() == ""
