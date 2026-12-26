"""The ONE way a repo-wide guard test lists the files it scans.

``git ls-files`` alone is blind to a brand-new file until it is staged (a guard passed before ``git add`` and
failed after the commit) and raises in a ``git archive`` copy (no .git; what reviewers must use). So: in a git
checkout list tracked PLUS untracked-not-ignored files; without .git walk the tree (a ``git archive`` copy holds
exactly the tracked files). Tracked files deleted from the working tree are not listed.
"""
from __future__ import annotations

import fnmatch
import os
import subprocess
from pathlib import Path

WALK_SKIP_DIRS = frozenset({".venv", "__pycache__", ".git", "node_modules"})


def _git_files(root: Path) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f"cannot list the repo files in {root}: git ls-files failed ({type(exc).__name__}). "
                           f"Fix: run the suite where git works, or from a git archive copy without .git") from exc
    return [f for f in out.split("\0") if f]


def _walk_files(root: Path) -> list[str]:
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in WALK_SKIP_DIRS]
        found += [(Path(dirpath) / name).relative_to(root).as_posix() for name in filenames]
    return found


def repo_files(root: Path, pattern: str | None = None) -> list[str]:
    """Sorted, de-duplicated relative POSIX paths of the files under ``root`` that exist on disk.

    ``pattern`` is a git-pathspec-style glob (``*.py``, ``*_addon.py``): ``*`` also matches ``/``, so it applies to
    the whole relative path, in a checkout and in the no-.git walk alike.
    """
    root = Path(root)
    names = _git_files(root) if (root / ".git").exists() else _walk_files(root)
    if pattern is not None:
        names = [n for n in names if fnmatch.fnmatchcase(n, pattern)]
    return sorted(n for n in set(names) if (root / n).is_file())
