"""Shipped code cites committed evidence, never the gitignored scratch tree (a clone cannot open that path)."""
from __future__ import annotations

from pathlib import Path

import pytest

from tests._repo_files import repo_files

pytestmark = pytest.mark.repo_guard
ROOT = Path(__file__).resolve().parent.parent
_IGNORED = "tmp/" + "health-fallback"  # built from pieces so this file does not match its own scan


def _offenders(root: Path, files) -> list:
    return [f for f in files if _IGNORED in (root / f).read_text(encoding="utf-8", errors="replace")]


def test_no_shipped_python_cites_the_gitignored_scratch_tree():
    files = repo_files(ROOT, "shared/*.py") + repo_files(ROOT, "api/*.py")
    assert files, "the scan found no shipped python. Fix: check the patterns"
    bad = _offenders(ROOT, files)
    assert not bad, f"shipped code cites a gitignored path: {bad}. Fix: cite docs/findings/health-fallback/HF-<name>.md"


def test_the_scan_flags_a_citation_and_passes_a_clean_file(tmp_path):
    (tmp_path / "bad.py").write_text("# see " + _IGNORED + "/W4-vendor-quotes.md\n")
    (tmp_path / "good.py").write_text("# see docs/findings/health-fallback/HF-W4-vendor-quotes.md\n")
    assert _offenders(tmp_path, ["bad.py", "good.py"]) == ["bad.py"]
    assert _offenders(tmp_path, []) == []
