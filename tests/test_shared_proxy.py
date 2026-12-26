"""Tests for shared.proxy — PAC-aware proxy resolution (resolve_proxy()).

Resolution order: explicit ProxyConfig.https_proxy > PAC (pypac/WPAD) > HTTPS_PROXY
env var > direct ("").  PAC discovery/parsing failures must degrade cleanly to the
next tier — never raise. No test here makes a real network call or real WPAD/DNS
lookup: pypac.get_pac is always mocked.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest


def _cfg(proxy=""):
    from shared.config import AppConfig, ProxyConfig
    cfg = AppConfig()
    cfg.proxy = ProxyConfig(https_proxy=proxy, ca_bundle="")
    return cfg


# ── Tier 1: explicit override always wins, PAC never even consulted ─────────

def test_explicit_proxy_wins_and_pypac_never_called(monkeypatch):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    from shared import proxy as proxy_mod

    fake_pypac = MagicMock()
    fake_pypac.get_pac = MagicMock(side_effect=AssertionError("pypac.get_pac must not be called"))
    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy="http://explicit:8080"))

    assert result == "http://explicit:8080"
    fake_pypac.get_pac.assert_not_called()


# ── Tier 2: PAC resolution ────────────────────────────────────────────────────

def test_pac_resolves_first_proxy_entry(monkeypatch):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    from shared import proxy as proxy_mod

    fake_pac = MagicMock()
    fake_pac.find_proxy_for_url.return_value = "PROXY 10.0.0.1:8080; DIRECT"
    fake_pypac = MagicMock()
    fake_pypac.get_pac.return_value = fake_pac

    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == "http://10.0.0.1:8080"


def test_pac_direct_result_falls_through_to_empty(monkeypatch):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    from shared import proxy as proxy_mod

    fake_pac = MagicMock()
    fake_pac.find_proxy_for_url.return_value = "DIRECT"
    fake_pypac = MagicMock()
    fake_pypac.get_pac.return_value = fake_pac

    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == ""


def test_pac_leading_direct_before_proxy_wins_per_pac_semantics(monkeypatch):
    """First token in the PAC fallback list wins — DIRECT before PROXY means DIRECT."""
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    from shared import proxy as proxy_mod

    fake_pac = MagicMock()
    fake_pac.find_proxy_for_url.return_value = "DIRECT; PROXY x:80"
    fake_pypac = MagicMock()
    fake_pypac.get_pac.return_value = fake_pac

    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == ""


def test_pac_none_falls_through_to_env(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://envproxy:9090")
    from shared import proxy as proxy_mod

    fake_pypac = MagicMock()
    fake_pypac.get_pac.return_value = None

    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == "http://envproxy:9090"


def test_pac_none_and_no_env_returns_empty(monkeypatch):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    from shared import proxy as proxy_mod

    fake_pypac = MagicMock()
    fake_pypac.get_pac.return_value = None

    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == ""


# ── Tier 2 failure modes: never raise, always degrade ────────────────────────

def test_pac_get_pac_raises_falls_through_to_env(monkeypatch):
    """Simulates a WPAD timeout / MalformedPacError / ProxyConfigExhaustedError."""
    monkeypatch.setenv("HTTPS_PROXY", "http://envproxy:9090")
    from shared import proxy as proxy_mod

    fake_pypac = MagicMock()
    fake_pypac.get_pac.side_effect = RuntimeError("simulated WPAD timeout")

    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == "http://envproxy:9090"


def test_pac_find_proxy_for_url_raises_falls_through_cleanly(monkeypatch):
    """A malformed PAC JS payload throwing during find_proxy_for_url must degrade cleanly."""
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    from shared import proxy as proxy_mod

    fake_pac = MagicMock()
    fake_pac.find_proxy_for_url.side_effect = ValueError("malformed PAC JS")
    fake_pypac = MagicMock()
    fake_pypac.get_pac.return_value = fake_pac

    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == ""


def test_pypac_import_error_falls_through_cleanly(monkeypatch):
    """import pypac itself raising ImportError (not installed) degrades cleanly."""
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    from shared import proxy as proxy_mod

    with patch.dict("sys.modules", {"pypac": None}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == ""


# ── Tier 3: env var ───────────────────────────────────────────────────────────

def test_env_var_used_when_no_explicit_and_no_pac(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://envproxy:9090")
    from shared import proxy as proxy_mod

    fake_pac = MagicMock()
    fake_pac.find_proxy_for_url.return_value = "DIRECT"
    fake_pypac = MagicMock()
    fake_pypac.get_pac.return_value = fake_pac

    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == "http://envproxy:9090"


# ── Tier 4: direct connection (nothing configured anywhere) ──────────────────

def test_nothing_configured_returns_empty(monkeypatch):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    from shared import proxy as proxy_mod

    fake_pac = MagicMock()
    fake_pac.find_proxy_for_url.return_value = "DIRECT"
    fake_pypac = MagicMock()
    fake_pypac.get_pac.return_value = fake_pac

    with patch.dict("sys.modules", {"pypac": fake_pypac}):
        result = proxy_mod.resolve_proxy(_cfg(proxy=""))

    assert result == ""
