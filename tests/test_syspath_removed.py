"""Regression guard: sys.path.insert must not creep back into production
scripts now that `pip install -e .` makes shared/ importable from
any cwd. tests/ and .claude/skills/*/scripts/ are intentionally excluded —
separate subsystems, not part of the SOC scripting framework."""
from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.repo_guard

REPO_ROOT = Path(__file__).resolve().parent.parent

_IN_SCOPE_DIRS = [
    "incident-response",
    "investigations",
    "kpi-reporting",
    "threat-hunting",
    "utilities",
]
_IN_SCOPE_ROOT_FILES = ["_relaunch.py", "run.py", "server.py", "set-host.py"]


def _iter_in_scope_py_files():
    for d in _IN_SCOPE_DIRS:
        yield from (REPO_ROOT / d).rglob("*.py")
    for f in _IN_SCOPE_ROOT_FILES:
        p = REPO_ROOT / f
        if p.exists():
            yield p


def test_no_sys_path_insert_in_scope():
    offenders = []
    for path in _iter_in_scope_py_files():
        text = path.read_text(encoding="utf-8")
        if "sys.path.insert" in text:
            offenders.append(str(path.relative_to(REPO_ROOT)))
    assert not offenders, f"sys.path.insert found in: {offenders}"
