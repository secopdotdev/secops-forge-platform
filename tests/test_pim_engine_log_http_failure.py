"""Tests for shared.pim_engine.log_http_failure — best-effort HTTP-failure transcript logging."""
from __future__ import annotations

import logging

import httpx

from shared.pim_engine import log_http_failure


def _status_error(status_code=403, body='{"error":"Forbidden","token":"Bearer abc.def.ghi"}'):
    request = httpx.Request("POST", "https://graph.microsoft.com/v1.0/roleManagement/x")
    response = httpx.Response(status_code, request=request, text=body)
    return httpx.HTTPStatusError("boom", request=request, response=response)


def test_logs_warning_for_4xx(caplog):
    with caplog.at_level(logging.WARNING, logger="shared.pim_engine"):
        log_http_failure(_status_error(403), "Entra activation POST")
    assert any(r.levelno == logging.WARNING for r in caplog.records)
    assert any("403" in r.getMessage() for r in caplog.records)


def test_logs_error_for_5xx(caplog):
    with caplog.at_level(logging.WARNING, logger="shared.pim_engine"):
        log_http_failure(_status_error(503, body="upstream down"), "ARM eligible-role enumeration")
    assert any(r.levelno == logging.ERROR for r in caplog.records)


def test_redacts_body_snippet(caplog):
    with caplog.at_level(logging.WARNING, logger="shared.pim_engine"):
        log_http_failure(_status_error(403), "Entra activation POST")
    combined = " ".join(r.getMessage() for r in caplog.records)
    assert "abc.def.ghi" not in combined


def test_includes_context_string(caplog):
    with caplog.at_level(logging.WARNING, logger="shared.pim_engine"):
        log_http_failure(_status_error(403), "ARM deactivation PUT")
    assert any("ARM deactivation PUT" in r.getMessage() for r in caplog.records)


def test_never_raises_on_generic_exception():
    log_http_failure(RuntimeError("not an httpx error"), "some context")  # must not raise


def test_carries_suppress_marker_so_never_reaches_ui_ring(caplog):
    """log_http_failure is raw HTTP transport diagnostics, not a per-role outcome
    -- pim.py's own _log_role_result already emits the curated Activity Log line.
    The ui_status=suppress marker must be present so RingBufferHandler.emit()
    hard-skips it regardless of WARNING/ERROR severity."""
    with caplog.at_level(logging.WARNING, logger="shared.pim_engine"):
        log_http_failure(_status_error(400), "ARM activation PUT")
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert warnings
    assert all(getattr(r, "ui_status", None) == "suppress" for r in warnings)


def test_never_raises_on_malformed_response():
    class BrokenResponse:
        status_code = 500

        @property
        def request(self):
            raise RuntimeError("no request attached")

        @property
        def text(self):
            raise RuntimeError("body unavailable")

    exc = httpx.HTTPStatusError.__new__(httpx.HTTPStatusError)
    exc.response = BrokenResponse()  # type: ignore[assignment]
    log_http_failure(exc, "malformed response context")  # must not raise
