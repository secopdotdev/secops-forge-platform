"""Delegated mail token source: silent, from the existing FORGE sign-in cache, never a prompt. Fakes only."""
from __future__ import annotations

import asyncio
import logging
import re
import threading

import msal
import pytest

import shared.log_ring as lr
from shared import auth, mail_delegated
from shared.log_ring import RingBufferHandler
from shared.mail_flow import MailFlowError
from shared.mail_delegated import MAIL_SCOPE_OWN, MAIL_SCOPE_SHARED, SilentMailSource, silent_mail_source

USER, OTHER = "alice@corp.example", "bob@corp.example"
CLIENT, TENANT = "1a2b3c4d-1111-2222-3333-444455556666", "99999999-aaaa-bbbb-cccc-000000000000"
TOKEN = "eyJ-SECRET-ACCESS-TOKEN"
_LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")  # the one-line standard (tests/test_mail_flow.py LINE)
_INTERACTIVE = ("acquire_token_interactive", "initiate_device_flow", "acquire_token_by_device_code",
                "acquire_token_by_authorization_code")


_HITS: list = []  # recorded too: a prompt swallowed by a broad except must still fail the test


def _boom(*_a, **_k):
    _HITS.append(1)
    raise AssertionError("an interactive/plain-silent MSAL method was reached")


class FakeApp:
    def __init__(self, result, accounts=None):
        self.result, self.calls, self.threads = result, [], []
        self._accounts = accounts if accounts is not None else [{"username": OTHER, "n": 0}, {"username": USER, "n": 1}]

    def get_accounts(self):
        return list(self._accounts)

    def acquire_token_silent_with_error(self, scopes, account=None, **kw):
        self.calls.append((list(scopes), account))
        self.threads.append(threading.get_ident())
        return self.result(scopes) if callable(self.result) else self.result

    acquire_token_silent = _boom
    for _n in _INTERACTIVE:
        locals()[_n] = _boom


@pytest.fixture()
def ring(monkeypatch):
    handler = RingBufferHandler()
    monkeypatch.setattr("shared.probe_gate._ring", lambda: handler)
    root = logging.getLogger()
    root.addHandler(handler)
    _HITS.clear()
    try:
        yield handler
        assert _HITS == [], "an interactive/plain-silent MSAL method or get_public_app guard was reached"
    finally:
        root.removeHandler(handler)


@pytest.fixture()
def wire(monkeypatch, ring):
    """Returns make(result) -> (source, app); every interactive MSAL method (fake and real class) raises."""
    for name in _INTERACTIVE + ("acquire_token_silent",):
        monkeypatch.setattr(msal.PublicClientApplication, name, _boom, raising=False)
    monkeypatch.setattr(auth, "cached_usernames", lambda: [OTHER, USER])

    def make(result, accounts=None):
        app = FakeApp(result, accounts)
        monkeypatch.setattr(auth, "get_public_app", lambda tenant, client, cfg: app)
        return silent_mail_source(object(), TENANT, CLIENT, USER), app
    return make


def _token(src, shared=False):
    return asyncio.run(src.access_token(shared))


def _err(src, shared=False):
    with pytest.raises(MailFlowError) as ei:
        _token(src, shared)
    return str(ei.value)


def _ring_msgs(ring):
    return [e["message"] for e in ring.since(0)]


def _fail(error, desc):
    return {"error": error, "error_description": desc}


def test_silent_uses_with_error_and_never_plain_acquire_token_silent(wire):
    src, app = wire({"access_token": TOKEN})
    assert isinstance(src, SilentMailSource) and src.identity == USER
    assert _token(src) == TOKEN
    assert app.calls == [(["Mail.Send"], {"username": USER, "n": 1})]  # chosen by username, never accounts[0]


def test_never_calls_an_interactive_method(wire):
    for result in ({"access_token": TOKEN}, _fail("invalid_grant", "AADSTS65001: x"),
                   _fail("interaction_required", "AADSTS50076 x"), _fail("invalid_grant", "AADSTS70043: x"),
                   _fail("weird", "AADSTS9: x"), None, "not-a-mapping"):
        src, _app = wire(result)
        try:
            _token(src)
        except MailFlowError:
            pass  # error paths must not prompt either; an AssertionError would propagate and fail the test
    src, _app = wire({"access_token": TOKEN}, accounts=[])
    with pytest.raises(MailFlowError):
        _token(src)


def test_aadsts65001_silent_failure_is_the_normal_not_consented_line(wire, ring):
    src, _app = wire(_fail("invalid_grant", "AADSTS65001: The user has not consented. Trace ID: 1234"))
    line = _err(src)
    assert line == ("mail send failed: Mail.Send is not consented on MAIL application. "
                    "Fix: ask an admin to consent it")
    assert "AADSTS" not in line and "Trace" not in line
    assert _ring_msgs(ring) == []


@pytest.mark.parametrize("error,desc", [("interaction_required", "AADSTS50076 MFA"),
                                        ("invalid_grant", "AADSTS50074: strong auth"),
                                        ("invalid_grant", "AADSTS50079: enrollment"),
                                        ("interaction_required", "no code at all")])
def test_interaction_required_is_the_needs_interactive_line_and_never_not_consented(wire, ring, error, desc):
    src, _app = wire(_fail(error, desc))
    line = _err(src)
    assert line == ("mail send failed: the cached sign-in needs interactive sign-in. "
                    "Fix: sign in to FORGE again")
    assert "consent" not in line.lower() and "AADSTS" not in line and len(line) <= 200
    assert _ring_msgs(ring) == [mail_delegated.MAIL_MESSAGE] and "consent" not in _ring_msgs(ring)[0].lower()


@pytest.mark.parametrize("code,reason", [(53000, "device not compliant"), (53001, "not domain joined"),
                                         (53003, "blocked by conditional access")])
def test_device_and_conditional_access_codes_say_admin_or_device_action_not_just_sign_in_again(wire, ring, code, reason):
    src, _app = wire(_fail("invalid_grant", f"AADSTS{code}: {reason}. Trace ID: 1234"))
    line = _err(src)
    assert line == (f"mail send failed: the cached sign-in needs admin or device action (AADSTS{code}). Fix: ask an admin "
                    "to review the Conditional Access / device policy, then sign in to FORGE")
    assert len(line) <= 200 and _LINE.match(line) and "consent" not in line.lower() and "Trace" not in line and "again" not in line
    msgs = _ring_msgs(ring)
    assert msgs == [mail_delegated.MAIL_ADMIN_MESSAGE] and "admin or device action" in msgs[0]
    assert "consent" not in msgs[0].lower() and "expired" not in msgs[0] and "AADSTS" not in msgs[0]


def test_the_consent_line_caps_a_120_char_app_label_to_200_chars(wire):
    auth.record_app_name(CLIENT, "A" * 120)
    assert len(auth.app_display_label(CLIENT)) == 120
    src, _app = wire(_fail("invalid_grant", "AADSTS65001: x"))
    line = _err(src)
    assert len(line) <= 200 and _LINE.match(line) and "…. Fix: ask an admin to consent it" in line and line.startswith("mail send failed: Mail.Send is not consented on A")
    auth.record_app_name(CLIENT, "Short App")
    assert "consented on Short App. Fix" in _err(src)


def test_aadsts70043_is_the_sign_in_expired_line_and_one_ring_message(wire, ring):
    src, _app = wire(_fail("invalid_grant", "AADSTS70043: The refresh token has expired. Trace ID: 1234"))
    for _ in range(3):
        line = _err(src)
    assert line == "mail send failed: the cached sign-in expired. Fix: sign in to FORGE again"
    msgs = _ring_msgs(ring)
    assert len(msgs) == 1 and "mail sending" in msgs[0] and "AADSTS" not in msgs[0] and "Trace" not in msgs[0]


def test_an_unrecognised_silent_error_is_one_line_with_the_code_only(wire, ring):
    src, _app = wire(_fail("invalid_client", "AADSTS700016: App not found in directory. Trace ID: 1234 secret"))
    line = _err(src)
    assert line == "mail send failed: silent sign-in failed (AADSTS700016). Fix: sign in to FORGE again"
    src, _app = wire(_fail("invalid_client", "something without a code"))
    assert _err(src) == "mail send failed: silent sign-in failed (no AADSTS code). Fix: sign in to FORGE again"
    assert _ring_msgs(ring) == []


def test_silent_call_runs_in_an_executor_not_on_the_event_loop(wire):
    src, app = wire({"access_token": TOKEN})
    main = threading.get_ident()

    async def go():
        loop_thread = threading.get_ident()
        await src.access_token()
        return loop_thread
    loop_thread = asyncio.run(go())
    assert loop_thread == main and app.threads and app.threads[0] != loop_thread


def test_silent_mail_source_builds_no_msal_app_and_makes_no_network_call(monkeypatch):
    monkeypatch.setattr(auth, "get_public_app", _boom)
    monkeypatch.setattr(msal, "PublicClientApplication", _boom)
    monkeypatch.setattr(auth, "cached_usernames", lambda: [])
    assert silent_mail_source(object(), TENANT, CLIENT, USER) is None
    monkeypatch.setattr(auth, "cached_usernames", lambda: [USER])
    assert silent_mail_source(object(), TENANT, CLIENT, USER.upper()).identity == USER
    assert silent_mail_source(object(), TENANT, CLIENT, OTHER) is None
    assert silent_mail_source(object(), TENANT, CLIENT, "") is None
    monkeypatch.setattr(auth, "cached_usernames", lambda: [USER, OTHER])
    assert silent_mail_source(object(), TENANT, CLIENT, USER) is not None  # two accounts: still no app built


def test_a_user_with_no_cached_account_gets_the_no_signed_in_user_line(wire):
    for result, accounts in (({"access_token": TOKEN}, []), ({"access_token": TOKEN}, [{"username": OTHER}])):
        src, app = wire(result, accounts)
        assert _err(src) == "mail send failed: no signed-in FORGE user is cached for this run. Fix: sign in to FORGE"
        assert app.calls == []


def test_own_mailbox_requests_only_mail_send_and_shared_requests_only_mail_send_shared(wire):
    assert MAIL_SCOPE_OWN == ("Mail.Send",) and MAIL_SCOPE_SHARED == ("Mail.Send.Shared",)
    src, app = wire({"access_token": TOKEN})
    _token(src)
    _token(src, shared=True)
    assert [c[0] for c in app.calls] == [["Mail.Send"], ["Mail.Send.Shared"]]


def test_first_successful_silent_acquisition_clears_the_mail_issue(wire, ring, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(lr.time, "monotonic", lambda: clock[0])
    src, _app = wire(_fail("invalid_grant", "AADSTS70043: x"))
    _err(src)
    _err(src)
    clock[0] += 901
    _err(src)
    assert len(_ring_msgs(ring)) == 2
    ok, _app2 = wire({"access_token": TOKEN})
    assert _token(ok) == TOKEN
    bad, _app3 = wire(_fail("invalid_grant", "AADSTS70043: x"))
    _err(bad)
    assert len(_ring_msgs(ring)) == 3


def test_token_and_secret_never_in_log_or_error(wire, ring, caplog):
    caplog.set_level(logging.DEBUG)
    raw = f"AADSTS70043: bad {TOKEN} tenant {TENANT} client {CLIENT} user {USER} Trace ID: abc"
    lines = []
    for result in (_fail("invalid_grant", raw), _fail("interaction_required", raw),
                   _fail("invalid_grant", raw.replace("70043", "65001")), _fail("x", raw.replace("70043", "7"))):
        src, _app = wire(result)
        lines.append(_err(src))
    ok, _app = wire({"access_token": TOKEN})
    _token(ok)
    blob = "\n".join(lines + _ring_msgs(ring) + [r.getMessage() + str(r.args) for r in caplog.records]
                     + [str(r.exc_info) for r in caplog.records])
    for secret in (TOKEN, TENANT, CLIENT, USER, "Trace ID", "bad "):
        assert secret not in blob


def test_repeated_own_successes_do_not_re_arm_the_ring_while_the_shared_scope_keeps_failing(wire, ring, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(lr.time, "monotonic", lambda: clock[0])
    both, _a = wire(lambda scopes: {"access_token": TOKEN} if scopes == ["Mail.Send"]
                    else _fail("interaction_required", "AADSTS50076 MFA"))
    bad = good = both
    for _ in range(4):
        _err(bad, shared=True)
        assert _token(good) == TOKEN  # own-mailbox scope never failed: it must not clear the shared scope's issue
    assert len(_ring_msgs(ring)) == 1
    clock[0] += 901
    for _ in range(4):
        _err(bad, shared=True)
        _token(good)
    assert len(_ring_msgs(ring)) == 2  # one reminder only


def test_log_pim_failure_message_without_issue_writes_no_ring_line_and_never_the_arm_id(ring):
    from shared.pim_engine import log_pim_failure
    log_pim_failure("Mail delegated token", "AADSTS70043: x", message="A caller sentence. Fix: do x")
    assert _ring_msgs(ring) == []
    assert "message" in (log_pim_failure.__doc__ or "") and "NO ring line" in log_pim_failure.__doc__


def test_b3_a_success_on_one_mail_scope_does_not_clear_the_issue_while_the_other_scope_still_fails(wire, ring, monkeypatch):
    """The issue is shared by both scopes; only the last failing scope's success clears it."""
    clock = [1000.0]
    monkeypatch.setattr(lr.time, "monotonic", lambda: clock[0])
    state = {"own": False}
    both, _a = wire(lambda scopes: {"access_token": TOKEN} if scopes == ["Mail.Send"] and state["own"]
                    else _fail("interaction_required", "AADSTS50076 MFA"))
    _err(both)                    # own scope fails and files the issue
    _err(both, shared=True)       # shared scope fails too
    assert len(_ring_msgs(ring)) == 1
    state["own"] = True
    assert _token(both) == TOKEN  # own recovered; shared still fails -> the issue must stay
    _err(both, shared=True)
    assert len(_ring_msgs(ring)) == 1, _ring_msgs(ring)
    both2, _b = wire({"access_token": TOKEN})  # now every scope succeeds
    assert _token(both2, shared=True) == TOKEN
    bad, _c = wire(_fail("interaction_required", "AADSTS50076 MFA"))
    _err(bad)
    assert len(_ring_msgs(ring)) == 2  # cleared by the last failing scope's success: a fresh line
