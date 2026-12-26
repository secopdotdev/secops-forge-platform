"""G1 shrink-only check (spec 2026-10-08-shared-platform-unification section 8.1).

`scripts/check_baseline_not_grown.py --base REF` compares the working-tree
`scripts/platform_boundary_baseline.txt` with `git show REF:scripts/platform_boundary_baseline.txt`
and exits 1 when any (path, rule) count increased, any pair is new, or the line total
increased. Every test builds a throw-away git repository with two commits and runs the
script with that repository as the cwd.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.repo_guard

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "check_baseline_not_grown.py"
BASELINE = "scripts/platform_boundary_baseline.txt"


def run_ratchet(cwd: Path, *args: str):
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=cwd,
                          capture_output=True, text=True, timeout=120)


def git(cwd: Path, *args: str):
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
         "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=cwd, check=True, capture_output=True, text=True)


def make_repo(tmp_path: Path, base: str | None, head: str | None) -> Path:
    """Two commits: the first holds `base` as the baseline file (None = no file), the second `head`.

    The working tree afterwards equals the second commit. `head=None` deletes the file.
    """
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    git(repo, "init", "-q")
    (repo / "README").write_text("x\n", encoding="utf-8")
    if base is not None:
        (repo / BASELINE).write_text(base, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    if head is None:
        (repo / BASELINE).unlink(missing_ok=True)
    else:
        (repo / BASELINE).write_text(head, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "head")
    return repo


BASE = "a.py:bearer:1\na.py:import:httpx:3\nb.py:import:msal:2\n"


def test_increased_count_exits_one_and_names_the_pair(tmp_path):
    repo = make_repo(tmp_path, BASE, "a.py:bearer:1\na.py:import:httpx:4\nb.py:import:msal:2\n")
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 1, (r.stdout, r.stderr)
    hits = [ln for ln in r.stdout.splitlines() if "a.py" in ln and "import:httpx" in ln]
    assert len(hits) == 1 and "3" in hits[0] and "4" in hits[0], r.stdout


def test_new_pair_exits_one_even_when_the_total_shrinks(tmp_path):
    repo = make_repo(tmp_path, BASE, "a.py:bearer:1\nb.py:import:msal:1\nc.py:import:httpx:1\n")
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert any("c.py" in ln and "new" in ln for ln in r.stdout.splitlines()), r.stdout
    assert not any("total" in ln for ln in r.stdout.splitlines()), r.stdout  # 6 -> 3: only the pair fails


def test_larger_total_exits_one_and_is_reported(tmp_path):
    # a.py shrinks by 2 while c.py (new) adds 3: pair failure plus total 6 -> 7.
    repo = make_repo(tmp_path, BASE, "a.py:bearer:1\na.py:import:httpx:1\nb.py:import:msal:2\nc.py:bearer:3\n")
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 1, (r.stdout, r.stderr)
    total = [ln for ln in r.stdout.splitlines() if "total" in ln]
    assert len(total) == 1 and "6" in total[0] and "7" in total[0], r.stdout


def test_equal_baseline_exits_zero(tmp_path):
    repo = make_repo(tmp_path, BASE, BASE)
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert "no base baseline" not in r.stdout


def test_line_order_does_not_matter(tmp_path):
    repo = make_repo(tmp_path, BASE, "b.py:import:msal:2\na.py:import:httpx:3\na.py:bearer:1\n")
    assert run_ratchet(repo, "--base", "HEAD~1").returncode == 0


def test_smaller_count_exits_zero(tmp_path):
    repo = make_repo(tmp_path, BASE, "a.py:bearer:1\na.py:import:httpx:2\nb.py:import:msal:2\n")
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 0, (r.stdout, r.stderr)


def test_removed_pair_and_emptied_baseline_exit_zero(tmp_path):
    assert run_ratchet(make_repo(tmp_path / "one", BASE, "a.py:bearer:1\n"), "--base", "HEAD~1").returncode == 0
    assert run_ratchet(make_repo(tmp_path / "two", BASE, ""), "--base", "HEAD~1").returncode == 0


def test_empty_to_empty_exits_zero(tmp_path):
    assert run_ratchet(make_repo(tmp_path, "", ""), "--base", "HEAD~1").returncode == 0


def test_base_ref_without_a_baseline_file_exits_zero_and_says_so(tmp_path):
    repo = make_repo(tmp_path, None, BASE)
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert "no base baseline" in r.stdout


def test_baseline_file_present_at_base_but_absent_in_working_tree_is_a_usage_error(tmp_path):
    repo = make_repo(tmp_path, BASE, None)
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "cannot read baseline" in r.stderr and "platform_boundary_baseline.txt" in r.stderr


def test_unknown_base_ref_is_a_usage_error_not_no_base_baseline(tmp_path):
    repo = make_repo(tmp_path, BASE, BASE)
    r = run_ratchet(repo, "--base", "origin/definitely-not-a-ref")
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "no base baseline" not in r.stdout
    assert "origin/definitely-not-a-ref" in r.stderr


def test_base_is_required():
    r = run_ratchet(REPO)
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "--base" in r.stderr


def test_malformed_base_baseline_is_a_usage_error(tmp_path):
    repo = make_repo(tmp_path, "garbage\n", BASE)
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "HEAD~1:scripts/platform_boundary_baseline.txt:1" in r.stderr


def test_malformed_working_baseline_is_a_usage_error(tmp_path):
    repo = make_repo(tmp_path, BASE, "a.py:import:httpx:many\n")
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "scripts/platform_boundary_baseline.txt:1" in r.stderr


def test_zero_count_line_is_a_usage_error(tmp_path):
    repo = make_repo(tmp_path, BASE, "a.py:bearer:0\n")
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "scripts/platform_boundary_baseline.txt:1" in r.stderr


def test_duplicate_pair_in_the_working_baseline_is_a_usage_error(tmp_path):
    repo = make_repo(tmp_path, BASE, "a.py:bearer:1\na.py:bearer:1\n")
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "duplicate" in r.stderr


def test_compares_against_the_named_ref_not_the_previous_commit(tmp_path):
    repo = make_repo(tmp_path, "a.py:bearer:1\n", "a.py:bearer:3\n")
    git(repo, "tag", "grown")
    (repo / BASELINE).write_text("a.py:bearer:1\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "shrunk")
    # HEAD~1 holds count 3 -> shrinking to 1 passes; HEAD~2 holds count 1 -> equal passes;
    # the working tree against a ref with count 0 pairs would fail.
    assert run_ratchet(repo, "--base", "HEAD~1").returncode == 0
    (repo / BASELINE).write_text("a.py:bearer:2\n", encoding="utf-8")
    assert run_ratchet(repo, "--base", "grown").returncode == 0      # 3 -> 2
    assert run_ratchet(repo, "--base", "HEAD~2").returncode == 1     # 1 -> 2


def test_uncommitted_working_tree_growth_is_caught(tmp_path):
    repo = make_repo(tmp_path, BASE, BASE)
    (repo / BASELINE).write_text(BASE + "z.py:bearer:1\n", encoding="utf-8")
    r = run_ratchet(repo, "--base", "HEAD")
    assert r.returncode == 1, (r.stdout, r.stderr)


def test_custom_baseline_path_is_honoured(tmp_path):
    repo = make_repo(tmp_path, None, None)
    (repo / "other.txt").write_text("x.py:bearer:1\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "other")
    (repo / "other.txt").write_text("x.py:bearer:2\n", encoding="utf-8")
    r = run_ratchet(repo, "--base", "HEAD", "--baseline", "other.txt")
    assert r.returncode == 1, (r.stdout, r.stderr)


def test_success_summary_goes_to_stdout_for_equal_and_stays_single_line(tmp_path):
    r = run_ratchet(make_repo(tmp_path, BASE, BASE), "--base", "HEAD~1")
    assert r.returncode == 0
    assert len([ln for ln in r.stdout.splitlines() if ln.strip()]) == 1, r.stdout
    assert "not grown" in r.stdout


@pytest.mark.parametrize("head,expected_fragment", [
    ("a.py:bearer:2\n", "increased"),
    ("z.py:bearer:1\n", "new"),
])
def test_failure_lines_say_why(tmp_path, head, expected_fragment):
    repo = make_repo(tmp_path, "a.py:bearer:1\n", head)
    r = run_ratchet(repo, "--base", "HEAD~1")
    assert r.returncode == 1
    assert expected_fragment in r.stdout
