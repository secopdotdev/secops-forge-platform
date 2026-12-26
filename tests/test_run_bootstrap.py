"""Tests for run.py's install_requirements() editable-install target (CRIT-06).

run.py is loaded via importlib.util.spec_from_file_location, mirroring
tests/test_run.py, since a bare `import run` depends on the repo root being
on sys.path (not guaranteed under every pytest invocation shape).
"""
from __future__ import annotations

import importlib.util
import sys as _sys
from pathlib import Path
from unittest.mock import MagicMock, patch

_SCRIPT = Path(__file__).parent.parent / "run.py"
_spec = importlib.util.spec_from_file_location("run", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("run", _mod)
_spec.loader.exec_module(_mod)  # type: ignore[union-attr]


def _fake_completed(returncode: int = 0) -> MagicMock:
    result = MagicMock()
    result.returncode = returncode
    return result


def test_editable_install_uses_str_repo_root(monkeypatch, tmp_path):
    """install_requirements()'s `pip install -e` argv must target str(REPO_ROOT),
    never a bare "." (which resolves against the process cwd -- broken for a
    Task Scheduler run launched from a deleted working directory)."""
    monkeypatch.setattr(_mod, "REQUIREMENTS", tmp_path / "requirements.txt")
    (tmp_path / "requirements.txt").write_text("httpx\n", encoding="utf-8")
    monkeypatch.setattr(_mod, "_is_installed_mode", lambda: False)

    calls: list[list[str]] = []

    def _fake_run(argv, **kwargs):
        calls.append(list(argv))
        return _fake_completed(0)

    with patch.object(_mod.subprocess, "run", side_effect=_fake_run):
        assert _mod.install_requirements() is True

    # Call 0 = `pip install -r requirements.txt`; call 1 = the editable install.
    assert len(calls) == 2
    editable_argv = calls[1]
    assert "-e" in editable_argv
    e_index = editable_argv.index("-e")
    editable_target = editable_argv[e_index + 1]
    assert editable_target == str(_mod.REPO_ROOT)
    assert editable_target != "."
    assert "." not in editable_argv


def test_editable_install_argv_survives_requirements_step_failure_short_circuit(monkeypatch, tmp_path):
    """When the -r requirements install fails, install_requirements() returns
    False before ever reaching the editable-install call (unrelated regression
    guard for the CRIT-06 edit -- argv construction must not move earlier)."""
    monkeypatch.setattr(_mod, "REQUIREMENTS", tmp_path / "requirements.txt")
    (tmp_path / "requirements.txt").write_text("httpx\n", encoding="utf-8")
    monkeypatch.setattr(_mod, "_is_installed_mode", lambda: False)

    calls: list[list[str]] = []

    def _fake_run(argv, **kwargs):
        calls.append(list(argv))
        return _fake_completed(1)  # -r install fails

    with patch.object(_mod.subprocess, "run", side_effect=_fake_run):
        assert _mod.install_requirements() is False

    assert len(calls) == 1  # editable install never attempted
