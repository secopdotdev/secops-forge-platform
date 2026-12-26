"""Tests for run.py lightweight modes --ping-only and --reload-ro.

These flags are invoked by the FORGE API (api/bootstrap.py step 7 and
api/vault.py /reload). Before the fix run.py only handled --pim, so the flags
were swallowed by parse_known_args and the FULL heavy bootstrap ran instead.
"""
from __future__ import annotations

import asyncio
import importlib.util
import pathlib
import sys as _sys

import pytest

_SCRIPT = pathlib.Path(__file__).parent.parent / "run.py"
_spec = importlib.util.spec_from_file_location("run", _SCRIPT)
assert _spec is not None and _spec.loader is not None
run = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("run", run)
_spec.loader.exec_module(run)


@pytest.fixture
def spies(monkeypatch):
    """Replace heavy bootstrap steps with call-recording spies."""
    calls: list = []
    monkeypatch.setattr(run, "install_requirements", lambda: calls.append("install") or True)

    async def _iev(p):
        calls.append(("import", p))
        return True

    monkeypatch.setattr(run, "import_env_vars", _iev)
    monkeypatch.setattr(run, "validate_env", lambda: calls.append("env"))
    monkeypatch.setattr(run, "validate_tools", lambda: calls.append("tools"))

    async def _vn():
        calls.append("net")

    monkeypatch.setattr(run, "validate_network", _vn)
    monkeypatch.setattr(run, "_errors", 0)
    monkeypatch.setattr(run, "_warnings", 0)

    import shared.config as _cfg

    async def _esl():
        calls.append("secrets")

    monkeypatch.setattr(_cfg, "ensure_secrets_loaded", _esl, raising=False)
    monkeypatch.setattr(_cfg, "bootstrap", lambda *a, **k: calls.append("tunables") or 0, raising=False)
    return calls


def test_ping_only_is_lightweight(monkeypatch, spies):
    """--ping-only validates connectivity but never installs or mutates the keyring."""
    monkeypatch.setattr(_sys, "argv", ["run.py", "--ping-only"])
    rc = asyncio.run(run.main())
    assert "install" not in spies, "ping-only must NOT pip-install"
    assert all(c[0] != "import" for c in spies if isinstance(c, tuple)), \
        "ping-only must NOT import_env_vars (keyring mutation)"
    assert "tools" in spies and "net" in spies, "ping-only must run health validators"
    assert rc == 0


def test_reload_ro_only_imports_ro_secrets(monkeypatch, spies):
    """--reload-ro re-imports secrets-ro.7z then loads secrets; no pip, no network probe."""
    monkeypatch.setattr(_sys, "argv", ["run.py", "--reload-ro"])
    rc = asyncio.run(run.main())
    assert ("import", None) in spies, "reload-ro must import_env_vars(None) (auto-detect secrets-ro.7z)"
    assert "secrets" in spies, "reload-ro must ensure_secrets_loaded"
    assert "install" not in spies, "reload-ro must NOT pip-install"
    assert "net" not in spies, "reload-ro must NOT run the full network validation"
    assert rc == 0


def test_modes_are_mutually_exclusive(monkeypatch):
    """--reload-ro --pim is rejected by argparse with exit code 2."""
    monkeypatch.setattr(_sys, "argv", ["run.py", "--reload-ro", "--pim"])
    with pytest.raises(SystemExit) as exc:
        asyncio.run(run.main())
    assert exc.value.code == 2


def test_help_lists_new_modes(monkeypatch, capsys):
    monkeypatch.setattr(_sys, "argv", ["run.py", "--help"])
    with pytest.raises(SystemExit) as exc:
        asyncio.run(run.main())
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "--ping-only" in out
    assert "--reload-ro" in out


def test_az_install_prompt_skips_when_not_a_tty(monkeypatch):
    """No input() under a non-TTY session — it would block/EOF (A2)."""
    monkeypatch.delenv("AZ_INSTALL_NONINTERACTIVE", raising=False)
    monkeypatch.setattr(run.sys.stdin, "isatty", lambda: False, raising=False)

    def _boom(*a, **k):
        raise AssertionError("input() must not be called in a non-TTY session")

    monkeypatch.setattr("builtins.input", _boom)
    assert run._prompt_install_azure_cli(has_winget=True) is False


def test_az_install_prompt_skips_when_env_set(monkeypatch):
    """AZ_INSTALL_NONINTERACTIVE forces skip even under a TTY (A2)."""
    monkeypatch.setenv("AZ_INSTALL_NONINTERACTIVE", "1")
    monkeypatch.setattr(run.sys.stdin, "isatty", lambda: True, raising=False)

    def _boom(*a, **k):
        raise AssertionError("input() must not be called when escape hatch is set")

    monkeypatch.setattr("builtins.input", _boom)
    assert run._prompt_install_azure_cli(has_winget=False) is False


def test_az_install_prompt_asks_under_tty(monkeypatch):
    """Interactive TTY path still prompts; 'n' answer returns False."""
    monkeypatch.delenv("AZ_INSTALL_NONINTERACTIVE", raising=False)
    monkeypatch.setattr(run.sys.stdin, "isatty", lambda: True, raising=False)
    called = {"n": 0}

    def _ans(*a, **k):
        called["n"] += 1
        return "n"

    monkeypatch.setattr("builtins.input", _ans)
    assert run._prompt_install_azure_cli(has_winget=True) is False
    assert called["n"] == 1, "TTY path must actually prompt"
