"""Tests for shared.tls_bootstrap -- global CA-trust + proxy-env bootstrap.

Covers the universal seam that reaches MSAL's internal requests.Session and
FalconPy's internal requests-based transport -- everything shared/http.py's
make_client()/make_sync_client() do NOT already cover via truststore.SSLContext.

Every test resets the module's internal idempotency flag and restores
ssl.create_default_context via monkeypatch (auto-reverting) so no test leaks
global state into another test in the same process.
"""
from __future__ import annotations

import ssl
from unittest.mock import MagicMock, patch

import pytest


def _cfg(proxy="", ca_bundle=""):
    from shared.config import AppConfig, ProxyConfig
    cfg = AppConfig()
    cfg.proxy = ProxyConfig(https_proxy=proxy, ca_bundle=ca_bundle)
    return cfg


@pytest.fixture(autouse=True)
def _reset_idempotency_flag(monkeypatch):
    """Every test starts with a fresh, unapplied module state."""
    import shared.tls_bootstrap as tls_bootstrap
    monkeypatch.setattr(tls_bootstrap, "_applied", False)
    yield


@pytest.fixture(autouse=True)
def _restore_create_default_context():
    """_apply_ca_trust() mutates ssl.create_default_context directly (not via
    monkeypatch, since it must survive beyond the calling test in real usage) --
    snapshot and restore it around every test so no test leaks a patched context
    into a later, unrelated test.

    Also snapshots/restores REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE/SSL_CERT_FILE:
    _apply_ca_trust()'s explicit-bundle branch sets these via os.environ.setdefault(),
    which several tests exercise directly (not via monkeypatch), so without this
    restoration a test that sets one of these leaks it into every later test in the
    same process -- an order-dependent failure.
    """
    import os
    env_keys = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE")
    original_ssl_ctx = ssl.create_default_context
    original_env = {key: os.environ.get(key) for key in env_keys}
    yield
    ssl.create_default_context = original_ssl_ctx
    for key, value in original_env.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


# ── Idempotency ───────────────────────────────────────────────────────────────

def test_apply_is_idempotent(monkeypatch):
    """apply() called twice only performs the patch/env-export work once."""
    import shared.tls_bootstrap as tls_bootstrap
    mock_ca_trust = MagicMock()
    mock_proxy_env = MagicMock()
    monkeypatch.setattr(tls_bootstrap, "_apply_ca_trust", mock_ca_trust)
    monkeypatch.setattr(tls_bootstrap, "_apply_proxy_env", mock_proxy_env)

    tls_bootstrap.apply(_cfg())
    tls_bootstrap.apply(_cfg())

    mock_ca_trust.assert_called_once()
    mock_proxy_env.assert_called_once()


# ── CA trust: explicit bundle ────────────────────────────────────────────────

def test_apply_ca_trust_explicit_bundle_sets_env_vars_via_setdefault(tmp_path, monkeypatch):
    import shared.tls_bootstrap as tls_bootstrap
    bundle_path = tmp_path / "ca.pem"
    bundle_path.write_text("")
    bundle = str(bundle_path)

    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)

    with patch("shared.tls_bootstrap.truststore") as mock_truststore:
        tls_bootstrap._apply_ca_trust(_cfg(ca_bundle=bundle))
        mock_truststore.inject_into_ssl.assert_not_called()

    import os
    assert os.environ["REQUESTS_CA_BUNDLE"] == bundle
    assert os.environ["CURL_CA_BUNDLE"] == bundle
    assert os.environ["SSL_CERT_FILE"] == bundle


def test_apply_ca_trust_explicit_bundle_never_overwrites_existing_env(tmp_path, monkeypatch):
    """setdefault semantics -- an operator's pre-existing env var is left untouched."""
    import shared.tls_bootstrap as tls_bootstrap
    bundle_path = tmp_path / "ca.pem"
    bundle_path.write_text("")
    bundle = str(bundle_path)

    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/operator/own/bundle.pem")

    with patch("shared.tls_bootstrap.truststore"):
        tls_bootstrap._apply_ca_trust(_cfg(ca_bundle=bundle))

    import os
    assert os.environ["REQUESTS_CA_BUNDLE"] == "/operator/own/bundle.pem"


def test_patched_create_default_context_loads_bundle(tmp_path, monkeypatch):
    """The patched ssl.create_default_context calls load_verify_locations(bundle)."""
    import shared.tls_bootstrap as tls_bootstrap
    bundle_path = tmp_path / "ca.pem"
    bundle_path.write_text("")
    bundle = str(bundle_path)

    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)

    fake_ctx = MagicMock(spec=ssl.SSLContext)
    orig_cdc = MagicMock(return_value=fake_ctx)
    monkeypatch.setattr(ssl, "create_default_context", orig_cdc)

    with patch("shared.tls_bootstrap.truststore"):
        tls_bootstrap._apply_ca_trust(_cfg(ca_bundle=bundle))

    # ssl.create_default_context has now been replaced by the wrapper.
    patched = ssl.create_default_context
    assert patched is not orig_cdc

    result = patched()
    orig_cdc.assert_called_once()
    fake_ctx.load_verify_locations.assert_called_once_with(bundle)
    assert result is fake_ctx


def test_patched_create_default_context_degrades_on_load_failure(tmp_path, monkeypatch):
    """A load_verify_locations() failure is caught -- the original context still returns."""
    import shared.tls_bootstrap as tls_bootstrap
    bundle_path = tmp_path / "ca.pem"
    bundle_path.write_text("")
    bundle = str(bundle_path)

    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)

    fake_ctx = MagicMock(spec=ssl.SSLContext)
    fake_ctx.load_verify_locations.side_effect = Exception("bad cert")
    orig_cdc = MagicMock(return_value=fake_ctx)
    monkeypatch.setattr(ssl, "create_default_context", orig_cdc)

    with patch("shared.tls_bootstrap.truststore"):
        tls_bootstrap._apply_ca_trust(_cfg(ca_bundle=bundle))

    patched = ssl.create_default_context
    result = patched()  # must not raise
    assert result is fake_ctx


# ── CA trust: bundle configured but missing file ─────────────────────────────

def test_apply_ca_trust_missing_bundle_file_warns_and_falls_through_to_truststore(monkeypatch, caplog):
    import shared.tls_bootstrap as tls_bootstrap
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)

    with patch("shared.tls_bootstrap.truststore") as mock_truststore:
        with caplog.at_level("WARNING"):
            tls_bootstrap._apply_ca_trust(_cfg(ca_bundle="/no/such/file.pem"))
        mock_truststore.inject_into_ssl.assert_called_once()

    assert any("not a readable file" in rec.message for rec in caplog.records)


# ── CA trust: no bundle configured anywhere -> truststore ────────────────────

def test_apply_ca_trust_no_bundle_uses_truststore(monkeypatch):
    import shared.tls_bootstrap as tls_bootstrap
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)

    with patch("shared.tls_bootstrap.truststore") as mock_truststore:
        tls_bootstrap._apply_ca_trust(_cfg(ca_bundle=""))
        mock_truststore.inject_into_ssl.assert_called_once()


# ── CA trust: truststore not importable ──────────────────────────────────────

def test_apply_ca_trust_truststore_import_error_degrades_silently(monkeypatch, caplog):
    """No explicit bundle AND truststore ImportError -> warn, never raise."""
    import shared.tls_bootstrap as tls_bootstrap
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)

    with patch("shared.tls_bootstrap.truststore", None):
        with caplog.at_level("WARNING"):
            tls_bootstrap._apply_ca_trust(_cfg(ca_bundle=""))  # must not raise

    assert any("truststore" in rec.message.lower() for rec in caplog.records)


# ── Proxy env export ──────────────────────────────────────────────────────────

def test_apply_proxy_env_exports_all_four_casings(monkeypatch):
    import shared.tls_bootstrap as tls_bootstrap
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(key, raising=False)

    with patch("shared.tls_bootstrap.resolve_proxy", return_value="http://proxy.corp:8080"):
        tls_bootstrap._apply_proxy_env(_cfg())

    import os
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert os.environ[key] == "http://proxy.corp:8080"


def test_apply_proxy_env_never_overwrites_operators_existing_env(monkeypatch):
    import shared.tls_bootstrap as tls_bootstrap
    monkeypatch.setenv("HTTPS_PROXY", "http://operators-own-proxy:3128")

    with patch("shared.tls_bootstrap.resolve_proxy", return_value="http://pac-resolved:8080"):
        tls_bootstrap._apply_proxy_env(_cfg())

    import os
    assert os.environ["HTTPS_PROXY"] == "http://operators-own-proxy:3128"


def test_apply_proxy_env_empty_result_touches_nothing(monkeypatch):
    import shared.tls_bootstrap as tls_bootstrap
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(key, raising=False)

    with patch("shared.tls_bootstrap.resolve_proxy", return_value=""):
        tls_bootstrap._apply_proxy_env(_cfg())

    import os
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert key not in os.environ


# ── apply() never raises, end-to-end ─────────────────────────────────────────

def test_apply_never_raises_even_if_helpers_fail(monkeypatch):
    import shared.tls_bootstrap as tls_bootstrap
    monkeypatch.setattr(
        tls_bootstrap, "_apply_ca_trust", MagicMock(side_effect=Exception("boom"))
    )
    monkeypatch.setattr(
        tls_bootstrap, "_apply_proxy_env", MagicMock(side_effect=Exception("boom"))
    )
    # apply() itself wraps each helper -- must not propagate.
    tls_bootstrap.apply(_cfg())


def test_apply_loads_cfg_when_none_given(monkeypatch):
    import shared.tls_bootstrap as tls_bootstrap
    fake_cfg = _cfg()
    mock_load_config = MagicMock(return_value=fake_cfg)
    mock_ca_trust = MagicMock()
    mock_proxy_env = MagicMock()
    monkeypatch.setattr(tls_bootstrap, "_load_config", mock_load_config)
    monkeypatch.setattr(tls_bootstrap, "_apply_ca_trust", mock_ca_trust)
    monkeypatch.setattr(tls_bootstrap, "_apply_proxy_env", mock_proxy_env)

    tls_bootstrap.apply(None)

    mock_load_config.assert_called_once()
    mock_ca_trust.assert_called_once_with(fake_cfg)
    mock_proxy_env.assert_called_once_with(fake_cfg)
