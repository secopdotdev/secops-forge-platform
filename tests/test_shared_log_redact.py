"""Tests for shared.log_redact — the sink-level redaction filter."""
from __future__ import annotations

import logging

from shared.log_redact import RedactingFilter, redact_headers, redact_text


def test_redact_text_scrubs_jwt():
    # Synthetic, gitleaks-safe JWT-shaped string (matches shared.log_redact's _JWT_RE
    # pattern without being a real/copy-pasteable token) — three base64url segments.
    fake_jwt = "eyJ" + "x" * 20 + "." + "y" * 20 + "." + "z" * 20
    text = f"token={fake_jwt}"
    out = redact_text(text)
    assert "eyJ" not in out
    assert "[REDACTED]" in out


def test_redact_text_scrubs_bearer_header_value():
    out = redact_text("Authorization: Bearer abc123.def456")
    assert "abc123" not in out
    assert "Bearer [REDACTED]" in out


def test_redact_text_scrubs_secret_kv():
    out = redact_text("client_secret=SuperSecretValue123")
    assert "SuperSecretValue123" not in out
    assert "client_secret=[REDACTED]" in out


def test_redact_text_scrubs_upn():
    out = redact_text("failed for user alex.doe@contoso.com during activation")
    assert "alex.doe@contoso.com" not in out
    assert "[REDACTED]" in out


def test_redact_text_preserves_guids_and_status_codes():
    """Tenant/subscription GUIDs and HTTP status/method are NOT secrets — must survive."""
    text = "HTTP GET https://graph.microsoft.com -> 403 tenant=11111111-2222-3333-4444-555555555555"
    out = redact_text(text)
    assert "403" in out
    assert "11111111-2222-3333-4444-555555555555" in out
    assert "GET" in out


def test_redact_text_empty_string_noop():
    assert redact_text("") == ""


def test_redact_headers_masks_authorization():
    headers = {"Authorization": "Bearer abc", "Content-Type": "application/json"}
    out = redact_headers(headers)
    assert out["Authorization"] == "[REDACTED]"
    assert out["Content-Type"] == "application/json"


def test_redact_headers_masks_ms_prefixed_and_cookie():
    headers = {"X-MS-TOKEN": "sekret", "Cookie": "session=abc", "X-Custom": "keep-me"}
    out = redact_headers(headers)
    assert out["X-MS-TOKEN"] == "[REDACTED]"
    assert out["Cookie"] == "[REDACTED]"
    assert out["X-Custom"] == "keep-me"


def test_redact_headers_case_insensitive():
    headers = {"authorization": "Bearer abc"}
    out = redact_headers(headers)
    assert out["authorization"] == "[REDACTED]"


def test_redacting_filter_rewrites_record_message():
    filt = RedactingFilter()
    record = logging.LogRecord(
        name="test", level=logging.INFO, pathname=__file__, lineno=1,
        msg="Authorization: Bearer topsecret123", args=(), exc_info=None,
    )
    result = filt.filter(record)
    assert result is True
    assert "topsecret123" not in record.getMessage()


def test_redacting_filter_passes_clean_message_unchanged():
    filt = RedactingFilter()
    record = logging.LogRecord(
        name="test", level=logging.INFO, pathname=__file__, lineno=1,
        msg="PIM activation succeeded for role %s", args=("Contributor",), exc_info=None,
    )
    filt.filter(record)
    assert record.getMessage() == "PIM activation succeeded for role Contributor"


def test_redacting_filter_never_raises_on_bad_record():
    """A malformed record (bad %-format) must not crash logging — filter degrades safely."""
    filt = RedactingFilter()
    record = logging.LogRecord(
        name="test", level=logging.INFO, pathname=__file__, lineno=1,
        msg="missing %s placeholder value", args=(), exc_info=None,
    )
    assert filt.filter(record) is True


def test_redact_text_upn_still_redacted_after_the_linear_rewrite():
    out = redact_text("user jo.ann+x@example.com and a@example.com, not-an-address@ or x@y")
    assert "jo.ann" not in out and "a@example.com" not in out
    assert out.count("[REDACTED]") == 2
    assert "not-an-address@" in out and "x@y" in out


def test_redact_text_long_token_without_at_sign_is_linear():
    import time

    for text in ("a" * 200_000, "0123456789abcdef" * 20_000, "a." * 100_000):
        t0 = time.perf_counter()
        assert redact_text(text) == text
        assert time.perf_counter() - t0 < 2.0
