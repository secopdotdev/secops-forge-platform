"""Transport failures (httpx ReadError, ConnectError, timeouts) always carry a cause and a Fix clause."""
from __future__ import annotations

import importlib.util
import logging
import pathlib
import sys as _sys
from unittest.mock import MagicMock, patch

import httpx
import pytest

import api.pim as pim
from shared import log_ring
from shared.errors import TRANSPORT_FIX, describe_exception, is_transport_error
from shared.http import _RetryingAsyncClient
from shared.pim_engine import log_pim_failure

URL = "https://graph.microsoft.com/v1.0/x"


@pytest.fixture()
def ring():
    handler = log_ring.RingBufferHandler()
    logging.getLogger().addHandler(handler)
    yield handler
    logging.getLogger().removeHandler(handler)


def test_empty_read_error_gets_a_phrase():
    assert describe_exception(httpx.ReadError("")) == "the connection dropped while reading the response (ReadError)"
    assert is_transport_error(httpx.ReadError(""))
    assert not is_transport_error(ValueError("x"))


def test_chained_cause_is_used():
    try:
        try:
            raise OSError("socket reset")
        except OSError as inner:
            raise httpx.ReadError("") from inner
    except httpx.ReadError as exc:
        assert describe_exception(exc) == "ReadError: socket reset"


def test_non_empty_message_is_unchanged():
    assert describe_exception(httpx.ConnectError("boom")) == "ConnectError: boom"


def test_never_empty_never_ends_with_colon():
    for exc in (httpx.ReadError(""), httpx.ConnectTimeout("  "), httpx.ProxyError(""), httpx.PoolTimeout(""),
                httpx.RemoteProtocolError(""), httpx.TransportError(""), ValueError(""), RuntimeError()):
        text = describe_exception(exc)
        assert text.strip() and not text.rstrip().endswith(":"), text
    loop = ValueError("")
    loop.__cause__ = loop
    assert describe_exception(loop) == "no detail was given (ValueError)"


def test_log_pim_failure_transport_ring_line_has_cause_and_fix(ring, caplog):
    with caplog.at_level(logging.WARNING):
        log_pim_failure("Per-tenant eligible enumeration", httpx.ReadError(""), detail="role=x")
    lines = [r["message"] if isinstance(r, dict) else str(r) for r in ring.since(0)]
    assert len(lines) == 1, lines
    assert "connection dropped" in lines[0]
    assert f"Fix: {TRANSPORT_FIX}" in lines[0] and "Fix: none needed if it does not repeat" in lines[0]
    assert "role=x" not in lines[0] and ": ." not in lines[0]
    assert any("role=x" in r.getMessage() for r in caplog.records)


_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor_transport_text", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_req_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor_transport_text", _req_mod)
_spec.loader.exec_module(_req_mod)


async def test_requestor_transport_warning_has_cause_and_no_attempt_counter(caplog):
    def handler(req):
        raise httpx.ReadError("", request=req)

    async with _RetryingAsyncClient(transport=httpx.MockTransport(handler)) as client:
        with patch("shared.troubleshooter.HttpTroubleshooter.from_env", return_value=None):
            act = _req_mod.PIMActivator.__new__(_req_mod.PIMActivator)
            _req_mod.PIMActivator.__init__(
                act, credential=MagicMock(), justification="test", client=client,
                dry_run=False, tenant_id="test-tenant", request_delay_seconds=0,
            )
        with caplog.at_level(logging.WARNING, logger="azure_pim_requestor_transport_text"):
            with pytest.raises(httpx.ReadError):
                await act._send_with_retry("post", URL, json={"a": 1})
    failed = [r.getMessage() for r in caplog.records if "Request failed" in r.getMessage()]
    assert len(failed) == 1
    assert "connection dropped while reading" in failed[0]
    assert "ReadError:  " not in failed[0]
    assert "attempt" not in failed[0] and "method=POST" in failed[0]
    assert "connection dropped" in _req_mod._safe_exc_str(httpx.ReadError(""))


def test_engine_safe_exc_uses_the_phrase():
    assert pim._engine_safe_exc(httpx.ReadError("")) == "the connection dropped while reading the response (ReadError)"
    assert pim._engine_safe_exc(ValueError("bad")) == "ValueError: bad"


# ── The hand-built `Type: ` sites and the visible-text scrub ─────────────────────────────────

from unittest.mock import AsyncMock  # noqa: E402

from shared.errors import visible_exception  # noqa: E402
from shared.pim_engine import WebPIMActivator  # noqa: E402

GUID = "00000000-0000-4000-8000-000000000001"


def _profile_path():
    return chr(92).join(["C:", "Users", "someone", "certs", "ca.pem"])


async def test_arm_enumeration_note_has_a_cause():
    act = WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True)
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(return_value="t")
    act._arm_all = AsyncMock(side_effect=httpx.ReadError(""))
    assert await act._eligible_arm() == []
    assert act.arm_error and "connection dropped" in act.arm_error
    assert not act.arm_error.rstrip().endswith(":")


async def test_arm_tenants_discovery_line_has_a_cause(ring):
    base = MagicMock()
    base.discover_tenants = AsyncMock(side_effect=httpx.ReadError(""))
    await pim._discover_tenants(MagicMock(), base)
    lines = [r["message"] if isinstance(r, dict) else str(r) for r in ring.since(0)]
    assert lines and all("ReadError:  " not in ln for ln in lines), lines
    assert any("connection dropped" in ln for ln in lines), lines


async def test_silent_failure_line_has_no_empty_cause_shape(ring):
    app = MagicMock()
    app.acquire_token_silent_with_error.side_effect = httpx.ReadError("")
    with pytest.raises(httpx.ReadError):
        await pim._gated_silent("k-empty-cause", app, MagicMock(), fresh=True)
    lines = [r["message"] if isinstance(r, dict) else str(r) for r in ring.since(0)]
    assert lines and all(": ." not in ln for ln in lines), lines
    assert any("connection dropped" in ln for ln in lines), lines


def test_visible_text_scrubs_guid_and_profile_path_but_disk_keeps_them(ring, caplog):
    exc = httpx.ConnectError(f"failed for {GUID} using {_profile_path()}")
    shown = visible_exception(exc)
    assert GUID not in shown and "someone" not in shown and "Users" not in shown, shown
    assert shown.startswith("ConnectError: ") and "\n" not in shown
    assert GUID in describe_exception(exc)
    with caplog.at_level(logging.WARNING):
        log_pim_failure("Per-tenant eligible enumeration", exc, detail="role=x")
    ring_lines = [r["message"] if isinstance(r, dict) else str(r) for r in ring.since(0)]
    assert len(ring_lines) == 1 and GUID not in ring_lines[0] and "someone" not in ring_lines[0]
    assert any(GUID in r.getMessage() for r in caplog.records)


def test_chain_fallback_filename_is_scrubbed_and_ring_line_is_one_clean_line(ring):
    try:
        try:
            raise FileNotFoundError(2, "No such file", _profile_path())
        except OSError as inner:
            raise httpx.ConnectError("") from inner
    except httpx.ConnectError as exc:
        assert "someone" not in visible_exception(exc)
        log_pim_failure("Per-tenant eligible enumeration", httpx.ReadError("line one.\nline two."))
    lines = [r["message"] if isinstance(r, dict) else str(r) for r in ring.since(0)]
    assert len(lines) == 1 and "\n" not in lines[0] and ".." not in lines[0], lines


# ── fix wave: URLs are never path-shortened; spaced user segments and profile-root files are scrubbed ─────

def _prof(*parts):
    return chr(92).join(["C:", "Users", *parts])


def _http_status_error(url):
    req = httpx.Request("GET", url)
    try:
        httpx.Response(403, request=req).raise_for_status()
    except httpx.HTTPStatusError as exc:
        return exc
    raise AssertionError("raise_for_status did not raise")


def test_http_status_error_keeps_its_full_url_and_drops_only_the_id():
    url = "https" + "://management.azure.com/subscriptions/" + GUID + "/providers/P/q?api-version=1"
    shown = visible_exception(_http_status_error(url))
    assert "https" + "://management.azure.com/subscriptions/<id>/providers/P/q?api-version=1" in shown, shown
    assert GUID not in shown and "403" in shown


@pytest.mark.parametrize("url", [
    "http" + "://127.0.0.1:7113/api/health",
    "https" + "://aka.ms/msal",
    "https" + "://host.example/" + "home/page",
    "https" + "://host.example/Users/list?x=1",
])
def test_plain_urls_survive_visible_exception_unchanged(url):
    shown = visible_exception(RuntimeError(f"connect to {url} failed"))
    assert f"connect to {url} failed" in shown, shown


def test_proxy_url_message_keeps_its_host():
    shown = visible_exception(httpx.ProxyError("proxy http" + "://proxy.example:8080 refused"))
    assert "http" + "://proxy.example:8080" in shown, shown


def test_profile_path_and_url_in_one_message_each_get_their_own_treatment():
    shown = visible_exception(OSError("fetch https" + "://aka.ms/msal wrote " + _prof("someone", "AppData", "x.pem")))
    assert "https" + "://aka.ms/msal" in shown and "someone" not in shown and "Users" not in shown, shown


@pytest.mark.parametrize("user", ["first last", "one two three", "someone"])
def test_profile_path_with_spaced_or_plain_user_never_shows_the_user(user):
    shown = visible_exception(OSError("cannot open " + _prof(user, "AppData", "x.pem") + " now"))
    for word in user.split():
        assert word not in shown, shown
    assert "Users" not in shown and "x.pem" in shown and shown.endswith(" now"), shown


def test_file_directly_in_the_profile_root_does_not_leak_the_user():
    shown = visible_exception(OSError("open " + _prof("someone", "x.pem")))
    assert "someone" not in shown and "x.pem" in shown, shown


def test_posix_profile_paths_are_scrubbed_too():
    for root in ("home", "Users"):
        shown = visible_exception(OSError("open /" + root + "/someone/certs/ca.pem"))
        assert "someone" not in shown and "ca.pem" in shown, shown


def test_two_paths_in_one_message_are_both_scrubbed():
    shown = visible_exception(OSError("a " + _prof("someone", "a.pem") + " b " + _prof("other one", "b.pem")))
    assert "someone" not in shown and "other" not in shown, shown


# ── review R4/R5: remaining profile-path, UNC, id and token leaks in visible_exception ─────────────────────

# Paths and ids are assembled at runtime: tests/test_findings_have_no_ids.py scans this file for literal ones.
_B = chr(92)


def _win(*parts):
    return _B.join(parts)


_U = _win("C:", "Users")
_MNT = "/mnt/" + "c/Users"
_HEX0 = "0" * 32
_HEX_UP = "3FA85F64" + "57174562B3FC2C963F66AFA6"
_TOKEN = "A1b2C3d4E5f6" + "G7h8I9j0K1l2M3n4"  # gitleaks:allow (synthetic redaction fixture)
_JWT = ".".join(["eyJhbGciOiJSUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJlc2lnbmF0dXJl"])

# (message, substrings that must NOT survive, substrings that must be shown)
_LEAK_CASES = [
    # 5+ word user segment (the old regex stopped at 4 words and showed "b c d e f")
    (f"open {_win(_U, 'a b c d e f', 'AppData', 'x.txt')} now", ["a b", "d e f", "Users"], ["AppData/x.txt", " now"]),
    (f"open {_win(_U, 'one two three four five six seven', 'AppData', 'x.txt')}", ["seven", "three"], ["AppData/x.txt"]),
    # bare profile folder with no file below it
    (f"cannot list {_win(_U, 'Alex Doe')}", ["Alex", "Doe", "Users"], ["<profile>"]),
    (_win(_U, "Alex Doe"), ["Alex", "Doe"], ["<profile>"]),
    # non-Users profile roots, on any drive
    (f"open {_win('D:', 'Profiles', 'Alex Doe', 'x.txt')}", ["Alex", "Doe", "Profiles"], ["x.txt"]),
    (f"open {_win('E:', 'data', 'Home', 'Jo Ann Smith', 'docs', 'x.txt')}", ["Jo", "Smith"], ["docs/x.txt"]),
    (f"open {_win('C:', 'Documents and Settings', 'Alex Doe', 'x.txt')}", ["Alex", "Doe", "Settings"], ["x.txt"]),
    # WSL mounts of a Windows profile
    (f"open {_MNT}/Alex Doe/AppData/x.json", ["Alex", "Doe", "mnt"], ["AppData/x.json"]),
    # UNC paths (plain and the doubled-backslash repr form), also with spaced folders
    (f"open {_B * 2}fileserver{_win('', 'home', 'adoe', 'x.txt')}", ["fileserver", "adoe"], ["<unc>/x.txt"]),
    (f"open {_B * 2}fileserver{_win('', 'home', 'Alex Doe', 'x.txt')}", ["fileserver", "Alex", "Doe"], ["<unc>/x.txt"]),
    ("denied: '" + (_B * 4) + "fileserver" + (_B * 2) + "home" + (_B * 2) + "adoe" + (_B * 2) + "x.txt'", ["fileserver", "adoe"], ["<unc>/x.txt"]),
    # undashed 32-hex ids
    (f"oid={_HEX0} denied", ["0000000000000000"], ["oid=<id>"]),
    (f"tenant {_HEX_UP}.", ["3FA85F64"], ["<id>."]),
    # bearer tokens and JWTs (any length), secret key=value
    ("failed Authorization: Bearer abc123", ["abc123"], ["Bearer [REDACTED]"]),
    (f"failed Authorization: Bearer {_TOKEN}", ["A1b2C3d4"], ["Bearer [REDACTED]"]),
    (f"token {_JWT} bad", ["eyJhbGci"], ["[REDACTED]"]),
    ("bad client_secret=s3cr3tValue here", ["s3cr3tValue"], ["client_secret=[REDACTED]"]),
]


@pytest.mark.parametrize("message,forbidden,shown_parts", _LEAK_CASES, ids=[f"leak{i}" for i in range(len(_LEAK_CASES))])
def test_visible_exception_scrubs_every_remaining_leak_shape(message, forbidden, shown_parts):
    shown = visible_exception(ValueError(message))
    for bad in forbidden:
        assert bad not in shown, (message, shown)
    for good in shown_parts:
        assert good in shown, (message, shown)
    assert "\n" not in shown


@pytest.mark.parametrize("text", [
    "connect to https" + "://host.example/" + "home/page failed",
    "connect to https" + "://host.example/Users/list?x=1 failed",
    "connect to https" + "://host.example/mnt/c/" + "Users/x failed",
    "HTTP 404 for 3fa85f64 only and a 64-char sha " + "ab" * 32,
    "plain words with no paths at all: Users and home and Profiles",
    "ratio 12/34 and a/b and C:",
])
def test_scrubbers_leave_urls_and_ordinary_text_alone(text):
    assert visible_exception(RuntimeError(text)) == "RuntimeError: " + text


def test_scrubbers_are_linear_on_adversarial_input():
    import time as _time

    nasty = [
        _U + _B + "a b c d e " * 20000,
        (_U + _B + "a b c d e" + _B) * 20000,
        _B * 2 + "h " * 50000,
        "/" + "home/" + "x " * 50000,
        "D:" + _B + ("Profiles" + _B + "a b" + _B) * 20000,
        "a" * 200000,
        "0123456789abcdef" * 20000,
    ]
    for text in nasty:
        t0 = _time.perf_counter()
        visible_exception(RuntimeError(text))
        assert _time.perf_counter() - t0 < 2.0, text[:30]
