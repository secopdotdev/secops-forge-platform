"""Hermetic tests for shared.errors.StructuredReadError and classify_and_raise.

No real HTTP traffic — all responses built from httpx primitives.
"""
from __future__ import annotations

import httpx
import pytest


def _fake_resp(status: int, body: str = "") -> httpx.Response:
    """Build a minimal real httpx.Response for testing."""
    req = httpx.Request("GET", "https://api.example.com/test")
    return httpx.Response(status_code=status, content=body.encode(), request=req)


# ---------------------------------------------------------------------------
# classify_and_raise — happy path (no raise for 2xx)
# ---------------------------------------------------------------------------

def test_classify_and_raise_2xx_noop():
    from shared.errors import classify_and_raise

    resp = _fake_resp(200, '{"ok": true}')
    # Must not raise
    classify_and_raise(resp, {"operation": "test"})


def test_classify_and_raise_3xx_noop():
    from shared.errors import classify_and_raise

    resp = _fake_resp(304, "")
    classify_and_raise(resp, {"operation": "test"})


# ---------------------------------------------------------------------------
# classify_and_raise — error path
# ---------------------------------------------------------------------------

def test_classify_and_raise_4xx_raises_structured():
    from shared.errors import classify_and_raise, StructuredReadError

    resp = _fake_resp(429, '{"error": "TooManyRequests"}')
    with pytest.raises(StructuredReadError) as exc_info:
        classify_and_raise(resp, {"workspace_id": "ws123", "operation": "test_op"})

    err = exc_info.value
    assert err.workspace_id == "ws123"
    assert err.operation == "test_op"
    assert err.response.status_code == 429
    assert err.error_class == "RATE_LIMITED"


def test_classify_and_raise_5xx_raises_structured():
    from shared.errors import classify_and_raise, StructuredReadError

    resp = _fake_resp(503, "Service Unavailable")
    with pytest.raises(StructuredReadError) as exc_info:
        classify_and_raise(resp, {"operation": "sentinel_query"})

    err = exc_info.value
    assert err.error_class == "UPSTREAM_DOWN"
    assert err.response.status_code == 503


# ---------------------------------------------------------------------------
# StructuredReadError IS-A httpx.HTTPStatusError
# ---------------------------------------------------------------------------

def test_structured_read_error_is_httpx_http_status_error():
    from shared.errors import classify_and_raise

    resp = _fake_resp(503, "Service Unavailable")
    with pytest.raises(httpx.HTTPStatusError):
        classify_and_raise(resp, {"operation": "sentinel_query"})


def test_structured_read_error_isinstance_check():
    from shared.errors import StructuredReadError

    resp = _fake_resp(400, "Bad Request")
    err = StructuredReadError(response=resp, error_class="UNCLASSIFIED", operation="test")
    assert isinstance(err, httpx.HTTPStatusError)
    assert isinstance(err, StructuredReadError)


# ---------------------------------------------------------------------------
# Context propagation
# ---------------------------------------------------------------------------

def test_classify_and_raise_propagates_tenant_context():
    from shared.errors import classify_and_raise, StructuredReadError

    resp = _fake_resp(403, "Forbidden")
    with pytest.raises(StructuredReadError) as exc_info:
        classify_and_raise(resp, {"tenant_id": "tenant-abc", "operation": "pim_check"})

    err = exc_info.value
    assert err.tenant_id == "tenant-abc"
    assert err.operation == "pim_check"
    assert "tenant-abc" not in str(err)      # the id stays an attribute, never operator-visible text
    # 403 without matching body sig → UNCLASSIFIED (but still a non-empty string)
    assert err.error_class != ""


def test_classify_and_raise_scope_missing_classified():
    """403 with InsufficientPrivileges body → SCOPE_MISSING."""
    from shared.errors import classify_and_raise, StructuredReadError

    resp = _fake_resp(403, '{"error": {"code": "InsufficientPrivileges", "message": "Caller lacks permission"}}')
    with pytest.raises(StructuredReadError) as exc_info:
        classify_and_raise(resp, {"tenant_id": "t-xyz", "operation": "graph_pim"})

    err = exc_info.value
    assert err.error_class == "SCOPE_MISSING"
    assert "SCOPE_MISSING" in str(err)


def test_classify_and_raise_url_fallback_in_operation():
    """When 'operation' is absent, 'url' is used as the operation label."""
    from shared.errors import classify_and_raise, StructuredReadError

    resp = _fake_resp(429, "rate limited")
    with pytest.raises(StructuredReadError) as exc_info:
        classify_and_raise(resp, {"url": "https://api.loganalytics.io/v1/workspaces/ws/query"})

    err = exc_info.value
    assert "loganalytics" in err.operation


# ---------------------------------------------------------------------------
# __str__ output
# ---------------------------------------------------------------------------

def test_structured_read_error_str_includes_all_parts():
    from shared.errors import StructuredReadError

    resp = _fake_resp(401, "Unauthorized body")
    err = StructuredReadError(
        response=resp,
        error_class="TOKEN_EXPIRED",
        tenant_id="tid-1",
        workspace_id="ws-1",
        operation="query_workspace",
    )
    s = str(err)
    assert "[TOKEN_EXPIRED]" in s
    assert "tid-1" not in s and "ws-1" not in s      # ids stay attributes; never in the text
    assert (err.tenant_id, err.workspace_id) == ("tid-1", "ws-1")
    assert "HTTP 401" in s
    assert "Unauthorized body" in s


def test_structured_read_error_response_body_truncated():
    from shared.errors import StructuredReadError

    long_body = "x" * 500
    resp = _fake_resp(500, long_body)
    err = StructuredReadError(response=resp, error_class="UPSTREAM_DOWN")
    # response_body stored at max 300 chars
    assert len(err.response_body) <= 300
