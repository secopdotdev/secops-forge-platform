"""shared.secrets module state (_RO_LOADED, _RO_INJECTED_KEYS, _RW_*) is restored between tests.

Root cause (H3): tests/test_resolve_secrets_dir.py unlocked RO through the real S.unlock_ro_password and cleaned only
os.environ, so shared.secrets kept 'RO_VAR' in _RO_INJECTED_KEYS and a later /api/vault/keys test listed it as a 6th key
(seen only in a shuffled run). The proof runs an inner pytest session in BOTH orders: the polluter then the checker (must
pass), and the checker then the polluter (trivially passes; shows the pair is order-independent by construction).
"""
from __future__ import annotations

import pytest

from tests._inner_session import run_inner

_CONFTEST = '''
import pytest
from tests.conftest import (_network_guard, _no_msal_discovery, _no_pac_discovery, _no_tls_bootstrap,  # noqa: F401
                            _restore_global_state, monkeypatch)       # the real fixtures


@pytest.fixture(autouse=True)
def _a_early_autouse_that_requests_monkeypatch(monkeypatch):
    """Autouse fixtures are set up alphabetically: this one sorts before the restore, as the suite's _isolate_* do."""
'''

_POLLUTER = '''
import asyncio
import os

from shared import secrets as S
from tests.test_resolve_secrets_dir import _write_ro_pair


def test_polluter(monkeypatch, tmp_path):
    monkeypatch.setattr(S, "_repo_root", lambda: tmp_path / "baked")
    _write_ro_pair(tmp_path / "baked", password="operator-ro-password")
    monkeypatch.delenv("RO_VAR", raising=False)
    assert asyncio.run(S.unlock_ro_password("operator-ro-password", tmp_path / "baked")) == ["RO_VAR"]
    assert S.ro_injected_keys() == ["RO_VAR"] and S._RO_LOADED is True
    monkeypatch.delenv("RO_VAR", raising=False)        # cleans os.environ only, as the original test did
    S._RW_LOADED, S._RW_INJECTED_KEYS = True, ["RW_VAR"]
    S._HEADLESS_SERVER_MODE = True
'''

_CHECKER = '''
import os

from shared import secrets as S


def test_checker():
    assert S.ro_injected_keys() == [], S.ro_injected_keys()
    assert S._RO_LOADED is False and S._RW_LOADED is False and S._RW_INJECTED_KEYS == [] and S._HEADLESS_SERVER_MODE is False
    assert "RO_VAR" not in os.environ
'''


@pytest.mark.parametrize("order", ["polluter_then_checker", "checker_then_polluter"])
def test_a_real_ro_unlock_in_one_test_leaves_nothing_for_the_next(tmp_path, order):
    tests = (_POLLUTER + _CHECKER) if order.startswith("polluter") else (_CHECKER + _POLLUTER)
    rc, out = run_inner(tmp_path, _CONFTEST, tests, "asyncio_mode = auto\n", drop_env=("RO_VAR",))
    assert rc == 0 and "2 passed" in out, out[-1800:]
