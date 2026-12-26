"""Mail delegated-token Activity Log issue: mail wording, one message, defined clear points."""
from __future__ import annotations

import logging

import pytest

import shared.log_ring as lr
from shared import auth, mail_delegated
from shared.log_ring import RingBufferHandler
from shared.pim_engine import log_pim_failure

_RAW = ("AADSTS70043: The refresh token has expired. Trace ID: 11111111-aaaa-bbbb-cccc-222222222222 "
        "Correlation ID: 33333333-aaaa-bbbb-cccc-444444444444 Timestamp: 2026-10-22 10:00:00Z")
_ARM = "Azure resource roles"


@pytest.fixture()
def ring(monkeypatch):
    handler = RingBufferHandler()
    monkeypatch.setattr("shared.probe_gate._ring", lambda: handler)
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        yield handler
    finally:
        root.removeHandler(handler)


def _msgs(ring):
    return [e["message"] for e in ring.since(0)]


def test_mail_issue_message_uses_mail_wording_and_never_the_arm_sentence(ring):
    mail_delegated.report_mail_signin_expired(auth.AuthError(_RAW))
    msgs = _msgs(ring)
    assert len(msgs) == 1 and "mail sending" in msgs[0]
    assert _ARM not in msgs[0] and "AADSTS" not in msgs[0] and "Trace ID" not in msgs[0]
    assert "refresh token" not in msgs[0]


def test_five_expired_reports_yield_one_ring_line_and_one_reminder_after_900s(ring, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(lr.time, "monotonic", lambda: clock[0])
    for _ in range(5):
        mail_delegated.report_mail_signin_expired(auth.AuthError(_RAW))
    assert len(_msgs(ring)) == 1
    clock[0] += 901
    for _ in range(5):
        mail_delegated.report_mail_signin_expired(auth.AuthError(_RAW))
    assert len(_msgs(ring)) == 2
    clock[0] += 5000
    mail_delegated.report_mail_signin_expired(auth.AuthError(_RAW))
    assert len(_msgs(ring)) == 2


def test_clear_mail_issue_re_arms_a_new_message(ring):
    mail_delegated.report_mail_signin_expired("x")
    mail_delegated.report_mail_signin_expired("x")
    assert len(_msgs(ring)) == 1
    mail_delegated.clear_mail_issue()
    mail_delegated.report_mail_signin_expired("x")
    assert len(_msgs(ring)) == 2


def test_record_forge_user_clears_the_mail_issue(ring):
    mail_delegated.report_mail_signin_expired("x")
    auth.record_forge_user("a@b.example")
    mail_delegated.report_mail_signin_expired("x")
    assert len(_msgs(ring)) == 2


def test_clearing_mail_does_not_clear_the_arm_issue_and_ids_differ(ring):
    log_pim_failure("PIM", _RAW)  # stale -> ARM issue line
    mail_delegated.report_mail_signin_expired(_RAW)
    assert len(_msgs(ring)) == 2
    mail_delegated.clear_mail_issue()
    log_pim_failure("PIM", _RAW)
    assert len(_msgs(ring)) == 2  # ARM still deduped
    assert mail_delegated.MAIL_ISSUE != "pim-arm-signin-unavailable"


def test_log_pim_failure_defaults_still_produce_the_arm_line_for_existing_callers(ring):
    assert log_pim_failure("PIM roles", _RAW) is True
    msgs = _msgs(ring)
    assert len(msgs) == 1 and _ARM in msgs[0] and "mail sending" not in msgs[0]


def test_conftest_resets_the_mail_issue_between_tests(request):
    """One self-contained test: raise the issue on the global ring, then run the autouse reset the next test starts with."""
    from shared.log_ring import get_ring_handler
    from tests.conftest import reset_quiet_probes_state
    assert "_reset_quiet_probes_state" in request.fixturenames      # the reset is autouse, not opt-in
    handler = get_ring_handler()
    logging.getLogger().addHandler(handler)
    try:
        mail_delegated.report_mail_signin_expired("x")
    finally:
        logging.getLogger().removeHandler(handler)
    assert "mail-signin-expired" in handler._issues
    reset_quiet_probes_state()
    assert "mail-signin-expired" not in handler._issues
