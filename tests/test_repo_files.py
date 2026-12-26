"""The shared repo-file lister (tests/_repo_files.py) sees untracked-not-ignored files and works without .git.

Every repo-wide guard test lists files through it; a guard that listed only TRACKED files was blind to a brand-new
file until it was staged, and crashed in a ``git archive`` copy (no .git). See docs/testing/process-rca-2026-10-24.md.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tests._repo_files import repo_files

pytestmark = pytest.mark.repo_guard

def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
                   check=True, capture_output=True)


def _write(root: Path, rel: str, text: str = "x = 1\n") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    _write(tmp_path, ".gitignore", "ignored.py\nbuild_out/\n")
    _write(tmp_path, "tracked.py")
    _write(tmp_path, "pkg/inner_addon.py")
    _git(tmp_path, "add", "--", ".gitignore", "tracked.py", "pkg/inner_addon.py")
    _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "seed")
    _write(tmp_path, "untracked.py")
    _write(tmp_path, "ignored.py")
    _write(tmp_path, "build_out/gen.py")
    return tmp_path


def test_a_git_checkout_lists_tracked_plus_untracked_but_not_ignored(checkout: Path):
    files = repo_files(checkout)
    assert {"tracked.py", "pkg/inner_addon.py", "untracked.py", ".gitignore"} <= set(files)
    assert "ignored.py" not in files and "build_out/gen.py" not in files


def test_a_brand_new_untracked_file_is_listed_without_staging(checkout: Path):
    _write(checkout, "brand_new_module.py")
    assert "brand_new_module.py" in repo_files(checkout, "*.py")


def test_the_list_has_no_duplicates_and_uses_posix_relative_paths(checkout: Path):
    _write(checkout, "tracked.py", "x = 2\n")       # modified tracked file must not appear twice
    files = repo_files(checkout)
    assert len(files) == len(set(files))
    assert all("\\" not in f and not f.startswith("/") for f in files)


def test_a_tracked_file_deleted_from_the_working_tree_is_not_listed(checkout: Path):
    (checkout / "tracked.py").unlink()
    assert "tracked.py" not in repo_files(checkout)


def test_without_dot_git_the_tree_is_walked_and_junk_dirs_are_skipped(tmp_path: Path):
    for rel in ("a.py", "pkg/b_addon.py", "doc.md"):
        _write(tmp_path, rel)
    for junk in (".venv/lib/x.py", "__pycache__/c.py", ".git_not/ok.py", "node_modules/m/d.py", "pkg/__pycache__/e.py"):
        _write(tmp_path, junk)
    files = repo_files(tmp_path)
    assert {"a.py", "pkg/b_addon.py", "doc.md", ".git_not/ok.py"} <= set(files)
    assert not [f for f in files if f.startswith((".venv/", "node_modules/")) or "__pycache__" in f]


def test_a_git_archive_copy_lists_the_same_files_as_the_checkout(checkout: Path, tmp_path_factory):
    tarball = tmp_path_factory.mktemp("archive_src") / "a.tar"
    subprocess.run(["git", "-C", str(checkout), "archive", "-o", str(tarball), "HEAD"], check=True)
    copy = tmp_path_factory.mktemp("archive_copy")
    subprocess.run(["tar", "-xf", str(tarball), "-C", str(copy)], check=True)
    assert not (copy / ".git").exists()
    assert set(repo_files(copy)) == {"tracked.py", "pkg/inner_addon.py", ".gitignore"}


def test_pattern_uses_git_pathspec_semantics_star_crosses_directories(checkout: Path):
    assert sorted(repo_files(checkout, "*_addon.py")) == ["pkg/inner_addon.py"]
    assert sorted(repo_files(checkout, "*.py")) == ["pkg/inner_addon.py", "tracked.py", "untracked.py"]


def test_the_same_pattern_filters_the_walk_fallback(tmp_path: Path):
    _write(tmp_path, "pkg/inner_addon.py")
    _write(tmp_path, "other.py")
    assert repo_files(tmp_path, "*_addon.py") == ["pkg/inner_addon.py"]


def test_a_new_untracked_file_in_a_nested_tests_dir_is_listed_without_staging(checkout: Path):
    """Mutation anchor ("tracked only", the old inline git ls-files, cannot see this). A tmp repo, never the live tree:
    a probe file written into the real tests/ dir could fail a parallel session's guard or be left behind by a kill."""
    _write(checkout, "tests/_zz_probe_untracked.py")
    assert "tests/_zz_probe_untracked.py" in repo_files(checkout, "*.py")


def test_a_broken_git_in_a_checkout_fails_with_one_clear_line(tmp_path: Path):
    (tmp_path / ".git").mkdir()                     # looks like a checkout, is not a repository
    with pytest.raises(RuntimeError) as err:
        repo_files(tmp_path)
    msg = str(err.value)
    assert "\n" not in msg and ". Fix: " in msg
