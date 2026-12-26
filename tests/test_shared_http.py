"""Tests for shared.http — make_client() and make_sync_client()."""
from __future__ import annotations

import ssl
import pytest
import httpx
from unittest.mock import patch, MagicMock


def _cfg(proxy="", ca_bundle="", connect_timeout=10, read_timeout=30):
    from shared.config import AppConfig, HttpConfig, ProxyConfig
    cfg = AppConfig()
    cfg.http = HttpConfig(
        connect_timeout_seconds=connect_timeout,
        read_timeout_seconds=read_timeout,
    )
    cfg.proxy = ProxyConfig(https_proxy=proxy, ca_bundle=ca_bundle)
    return cfg


# ── Client types ──────────────────────────────────────────────────────────────

def test_make_client_returns_async_client():
    from shared.http import make_client
    client = make_client(_cfg())
    assert isinstance(client, httpx.AsyncClient)


def test_make_sync_client_returns_sync_client():
    from shared.http import make_sync_client
    client = make_sync_client(_cfg())
    assert isinstance(client, httpx.Client)


# ── Timeout ───────────────────────────────────────────────────────────────────

def test_make_client_applies_connect_timeout():
    from shared.http import make_client
    client = make_client(_cfg(connect_timeout=5, read_timeout=15))
    assert client.timeout.connect == 5.0


def test_make_client_applies_read_timeout():
    from shared.http import make_client
    client = make_client(_cfg(connect_timeout=5, read_timeout=15))
    assert client.timeout.read == 15.0


def test_make_client_timeout_override():
    """A per-call timeout overrides the cfg default (fixes azure-sentinel-query --timeout,
    which previously raised TypeError: make_client() got an unexpected keyword 'timeout')."""
    from shared.http import make_client
    client = make_client(_cfg(connect_timeout=5, read_timeout=15), timeout=99)
    assert client.timeout.read == 99.0
    assert client.timeout.connect == 99.0


def test_make_sync_client_applies_timeout():
    from shared.http import make_sync_client
    client = make_sync_client(_cfg(connect_timeout=3, read_timeout=12))
    assert client.timeout.connect == 3.0
    assert client.timeout.read == 12.0


# ── CA bundle / verify ────────────────────────────────────────────────────────

def test_make_client_uses_ca_bundle_path(tmp_path):
    """When ca_bundle points at a real file, _verify() loads it via create_default_context."""
    from unittest.mock import patch, MagicMock
    bundle_path = tmp_path / "ca.pem"
    bundle_path.write_text("")  # _verify guards on os.path.isfile — must exist
    bundle = str(bundle_path)
    fake_ctx = MagicMock(spec=ssl.SSLContext)
    with patch("ssl.create_default_context", return_value=fake_ctx) as mock_create:
        from shared.http import _verify
        result = _verify(_cfg(ca_bundle=bundle))
        mock_create.assert_called_once_with(cafile=bundle)
        assert result is fake_ctx


def test_make_client_uses_requests_ca_bundle_env(monkeypatch, tmp_path):
    """REQUESTS_CA_BUNDLE env var is used when cfg.proxy.ca_bundle is empty."""
    from unittest.mock import patch, MagicMock
    bundle_path = tmp_path / "ca.pem"
    bundle_path.write_text("")  # _verify guards on os.path.isfile — must exist
    bundle = str(bundle_path)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", bundle)
    fake_ctx = MagicMock(spec=ssl.SSLContext)
    with patch("ssl.create_default_context", return_value=fake_ctx) as mock_create:
        from shared.http import _verify
        result = _verify(_cfg(ca_bundle=""))
        mock_create.assert_called_once_with(cafile=bundle)
        assert result is fake_ctx


def test_verify_falls_back_when_ca_bundle_path_missing(monkeypatch):
    """A REQUESTS_CA_BUNDLE pointing at a non-existent file must NOT crash.

    Regression (2026-06-28): an empty ``REQUESTS_CA_BUNDLE=  # comment`` template
    line leaked its comment text into os.environ; _verify fed it to
    ssl.create_default_context(cafile=...) which raised FileNotFoundError and took
    down the whole bootstrap network check. _verify now warns + falls back to the
    OS trust store, matching run.py's "missing CA file = [WARN], not fatal" contract.
    """
    from unittest.mock import patch
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "# CA bundle for the `requests` library")
    with patch("ssl.create_default_context") as mock_create:
        from shared.http import _verify
        result = _verify(_cfg(ca_bundle=""))
        mock_create.assert_not_called()           # bad path never reaches ssl
        assert isinstance(result, ssl.SSLContext)  # truststore fallback


def test_make_client_truststore_fallback(monkeypatch):
    """When no ca_bundle is configured, truststore SSLContext is used."""
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    from shared.http import make_client, _verify
    verify = _verify(_cfg(ca_bundle=""))
    assert isinstance(verify, ssl.SSLContext)


# ── Proxy ─────────────────────────────────────────────────────────────────────

def test_make_client_with_proxy_does_not_raise():
    """Passing a proxy URL builds a client without error."""
    from shared.http import make_client
    client = make_client(_cfg(proxy="http://proxy.corp:8080"))
    assert isinstance(client, httpx.AsyncClient)


def test_make_client_without_proxy_does_not_raise():
    from shared.http import make_client
    client = make_client(_cfg(proxy=""))
    assert isinstance(client, httpx.AsyncClient)


def test_make_client_env_proxy_used(monkeypatch):
    """HTTPS_PROXY env var is used when cfg.proxy.https_proxy is empty."""
    monkeypatch.setenv("HTTPS_PROXY", "http://envproxy:9090")
    from shared.http import make_client
    client = make_client(_cfg(proxy=""))
    assert isinstance(client, httpx.AsyncClient)


def test_make_client_calls_resolve_proxy(monkeypatch):
    """make_client() resolves its proxy via shared.proxy.resolve_proxy(cfg) -- PAC-aware,
    not the old inline cfg.proxy.https_proxy-or-HTTPS_PROXY-env fallback."""
    from shared.http import make_client
    cfg = _cfg(proxy="")
    with patch("shared.http.resolve_proxy", return_value="") as mock_resolve:
        make_client(cfg)
        mock_resolve.assert_called_once_with(cfg)


def test_make_sync_client_calls_resolve_proxy(monkeypatch):
    """make_sync_client() resolves its proxy via shared.proxy.resolve_proxy(cfg)."""
    from shared.http import make_sync_client
    cfg = _cfg(proxy="")
    with patch("shared.http.resolve_proxy", return_value="") as mock_resolve:
        make_sync_client(cfg)
        mock_resolve.assert_called_once_with(cfg)


# ── Transcript logging event hooks ──────────────────────────────────────────

def test_make_client_wires_event_hooks():
    """Every async client built via make_client() logs request/response transcript."""
    from shared.http import make_client, _log_request_async, _log_response_async
    client = make_client(_cfg())
    assert _log_request_async in client.event_hooks["request"]
    assert _log_response_async in client.event_hooks["response"]


def test_make_sync_client_wires_event_hooks():
    from shared.http import make_sync_client, _log_request, _log_response
    client = make_sync_client(_cfg())
    assert _log_request in client.event_hooks["request"]
    assert _log_response in client.event_hooks["response"]


def test_log_response_success_logs_info(caplog):
    """A 2xx response logs at INFO with status/method/elapsed, no body-failure log."""
    import logging
    from shared.http import _log_request, _log_response

    request = httpx.Request("GET", "https://example.com/api/thing")
    _log_request(request)
    response = httpx.Response(200, request=request, json={"ok": True})
    with caplog.at_level(logging.INFO, logger="secops_forge.http"):
        _log_response(response)
    assert any("200" in r.message for r in caplog.records)
    assert not any(r.levelno >= logging.WARNING for r in caplog.records)


def test_log_response_failure_logs_warning_with_redacted_body(caplog):
    """A non-2xx response logs WARNING including a redacted body snippet."""
    import logging
    from shared.http import _log_request, _log_response

    request = httpx.Request(
        "POST", "https://example.com/api/thing", headers={"Authorization": "Bearer sekret"}
    )
    _log_request(request)
    response = httpx.Response(
        403, request=request, text='{"error":"forbidden","token":"Bearer abc.def.ghi"}'
    )
    with caplog.at_level(logging.INFO, logger="secops_forge.http"):
        _log_response(response)
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert warnings, "expected a WARNING-level failure-body log"
    body_text = " ".join(r.message for r in warnings)
    assert "403" in body_text
    assert "sekret" not in body_text
    assert "abc.def.ghi" not in body_text
    assert all(getattr(r, "ui_status", None) == "suppress" for r in warnings), (
        "HTTP failure-body log must carry ui_status=suppress so it never reaches "
        "the curated Activity Log ring — see shared/log_ring.py's suppress marker"
    )


def test_log_response_failure_never_reaches_ui_ring():
    """End-to-end: an HTTP failure logged via _log_response must not appear in the
    curated Activity Log ring, even though it logs at WARNING (which is normally
    an unconditional safety-net admit) — the explicit ui_status=suppress marker
    overrides that safety net for raw transport-layer noise."""
    import logging
    from shared.http import _log_request, _log_response
    from shared.log_ring import RingBufferHandler

    ring = RingBufferHandler()
    logger = logging.getLogger("secops_forge.http")
    logger.addHandler(ring)
    logger.setLevel(logging.INFO)
    try:
        request = httpx.Request(
            "POST",
            "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleRequests",
        )
        _log_request(request)
        response = httpx.Response(400, request=request, text='{"error":"already active"}')
        _log_response(response)
    finally:
        logger.removeHandler(ring)

    entries = ring.since(0)
    assert not any("400" in e["message"] for e in entries), (
        "HTTP status-code noise must be pushed to disk/transcript only, never the UI ring"
    )


def test_auth_header_has_only_authorization():
    from shared.http import auth_header
    assert auth_header("t") == {"Authorization": "Bearer t"}


def test_make_client_verify_false_disables_verification():
    from shared.http import make_client
    with patch("shared.http._RetryingAsyncClient") as ctor, patch("shared.http.urllib3.disable_warnings") as dw:
        make_client(_cfg(), verify=False)
    assert ctor.call_args.kwargs["verify"] is False
    dw.assert_called_once()


def test_make_client_verify_none_keeps_ssl_context():
    from shared.http import make_client
    with patch("shared.http._RetryingAsyncClient") as ctor, patch("shared.http.urllib3.disable_warnings") as dw:
        make_client(_cfg())
    assert isinstance(ctor.call_args.kwargs["verify"], ssl.SSLContext)
    dw.assert_not_called()


def test_make_sync_client_builds_a_retrying_client():
    from shared.http import make_sync_client
    with patch("shared.http._RetryingClient") as ctor:
        make_sync_client(_cfg())
    assert isinstance(ctor.call_args.kwargs["verify"], ssl.SSLContext)


def test_make_local_client_timeout_only():
    from shared.http import make_local_client
    with patch("shared.http.httpx.AsyncClient") as ctor:
        make_local_client(2.0)
    assert ctor.call_args.args == ()
    assert ctor.call_args.kwargs == {"timeout": 2.0}


def test_make_local_sync_client_timeout_only():
    from shared.http import make_local_sync_client
    with patch("shared.http.httpx.Client") as ctor:
        make_local_sync_client(2.0)
    assert ctor.call_args.args == ()
    assert ctor.call_args.kwargs == {"timeout": 2.0}
