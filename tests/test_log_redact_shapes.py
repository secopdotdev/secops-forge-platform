"""Redaction of secret shapes newly reachable via async 4xx/5xx body logging."""
import pytest

from shared.log_redact import redact_text

CASES = [
    ('{"client_secret":"Ab~9xYz.opaque"}', "Ab~9xYz.opaque"),
    ('{"client_secret": "Ab~9xYz.opaque"}', "Ab~9xYz.opaque"),
    ('{"access_token":"0.AXYAopaqueTOKENvalue"}', "opaqueTOKENvalue"),
    ('{"refresh_token":"1.AAAArefreshOPAQUE"}', "refreshOPAQUE"),
    ('{"id_token":"opaqueIDtokenVALUE"}', "opaqueIDtokenVALUE"),
    ("grant_type=x&access_token=opaqueACCESS123&next=1", "opaqueACCESS123"),
    ("refresh_token=opaqueREFRESH123&x=1", "opaqueREFRESH123"),
    ("id_token=opaqueIDT123", "opaqueIDT123"),  # gitleaks:allow (synthetic fixture)
    ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA"),
    ("Bearer EwB4A8l6BAAU+opaque/tok==", "EwB4A8l6BAAU"),
    ("Bearer 0.AXYA|odd%3Dchars:tok", "odd%3Dchars"),
]


@pytest.mark.parametrize("text,secret", CASES)
def test_secret_shape_redacted(text, secret):
    out = redact_text(text)
    assert secret not in out and "[REDACTED]" in out


def test_plain_prose_basic_not_mangled():
    assert redact_text("basic authentication failed") == "basic authentication failed"
