"""Tests for shared.log_ring — the bounded ring buffer feeding the Web UI activity log."""
from __future__ import annotations

import logging

from shared.log_ring import RingBufferHandler, get_ring_handler


def _record(
    level=logging.INFO, msg="hello", http_status=None, job_id=None, ui_status=None,
    aadsts_code=None, error_class=None, error_label=None,
):
    record = logging.LogRecord(
        name="test", level=level, pathname=__file__, lineno=1, msg=msg, args=(), exc_info=None,
    )
    if http_status is not None:
        record.http_status = http_status
    if job_id is not None:
        record.job_id = job_id
    if ui_status is not None:
        record.ui_status = ui_status
    if aadsts_code is not None:
        record.aadsts_code = aadsts_code
    if error_class is not None:
        record.error_class = error_class
    if error_label is not None:
        record.error_label = error_label
    return record


def test_emit_appends_structured_entry():
    handler = RingBufferHandler()
    handler.emit(_record(msg="PIM activation started", http_status=200, job_id="job-1", ui_status="pass"))
    entries = handler.since(0)
    assert len(entries) == 1
    entry = entries[0]
    assert entry["message"] == "PIM activation started"
    assert entry["http_status"] == 200
    assert entry["job_id"] == "job-1"
    assert entry["level"] == "INFO"
    assert entry["ui_status"] == "pass"
    assert entry["seq"] == 1


def test_emit_appends_msal_taxonomy_fields():
    handler = RingBufferHandler()
    handler.emit(_record(
        msg="Tenant sign-in is stale.", ui_status="warn",
        aadsts_code="AADSTS70043", error_class="msal_tenant_stale",
        error_label="Tenant sign-in stale",
    ))
    entry = handler.since(0)[0]
    assert entry["aadsts_code"] == "AADSTS70043"
    assert entry["error_class"] == "msal_tenant_stale"
    assert entry["error_label"] == "Tenant sign-in stale"


def test_emit_defaults_msal_taxonomy_fields_to_none():
    handler = RingBufferHandler()
    handler.emit(_record(msg="plain", ui_status="pass"))
    entry = handler.since(0)[0]
    assert entry["aadsts_code"] is None
    assert entry["error_class"] is None
    assert entry["error_label"] is None


def test_since_filters_by_seq():
    handler = RingBufferHandler()
    handler.emit(_record(msg="first", ui_status="pass"))
    handler.emit(_record(msg="second", ui_status="pass"))
    handler.emit(_record(msg="third", ui_status="pass"))
    entries = handler.since(1)
    assert [e["message"] for e in entries] == ["second", "third"]


def test_since_filters_by_min_level():
    handler = RingBufferHandler()
    handler.emit(_record(level=logging.INFO, msg="info-one", ui_status="pass"))
    handler.emit(_record(level=logging.WARNING, msg="warn-one"))
    handler.emit(_record(level=logging.ERROR, msg="err-one"))
    entries = handler.since(0, min_level="WARNING")
    assert [e["message"] for e in entries] == ["warn-one", "err-one"]


def test_bounded_size_evicts_oldest():
    handler = RingBufferHandler(maxlen=3)
    for i in range(5):
        handler.emit(_record(msg=f"m{i}", ui_status="pass"))
    entries = handler.since(0)
    assert [e["message"] for e in entries] == ["m2", "m3", "m4"]


def test_latest_seq_tracks_last_entry():
    handler = RingBufferHandler()
    assert handler.latest_seq() == 0
    handler.emit(_record(msg="one", ui_status="pass"))
    handler.emit(_record(msg="two", ui_status="pass"))
    assert handler.latest_seq() == 2


def test_emit_redacts_message():
    handler = RingBufferHandler()
    handler.emit(_record(msg="Authorization: Bearer topsecretvalue", ui_status="fail"))
    entries = handler.since(0)
    assert "topsecretvalue" not in entries[0]["message"]


def test_emit_never_raises_on_bad_record():
    handler = RingBufferHandler()
    bad_record = logging.LogRecord(
        name="test", level=logging.WARNING, pathname=__file__, lineno=1,
        msg="%s needs an arg", args=(), exc_info=None,
    )
    handler.emit(bad_record)  # must not raise despite the bad %-format
    assert len(handler.since(0)) == 1


def test_get_ring_handler_is_singleton():
    a = get_ring_handler()
    b = get_ring_handler()
    assert a is b


def test_plain_info_without_ui_status_is_dropped():
    """Unmarked INFO chatter (polls, re-auth, background refresh) never reaches the
    UI ring — it stays on-disk-only via the file handler. Only WARNING+ or an
    explicit ui_status marker earns a slot in the curated feed."""
    handler = RingBufferHandler()
    logger = logging.getLogger("test.log_ring.plain_info")
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    try:
        logger.debug("should not appear")
        logger.info("should not appear either — unmarked INFO is disk-only")
        logger.warning("should appear — WARNING+ safety net")
    finally:
        logger.removeHandler(handler)
    messages = [e["message"] for e in handler.since(0)]
    assert not any("should not appear" in m for m in messages)
    assert any("safety net" in m for m in messages)


def test_marked_ui_status_info_record_reaches_ring():
    """A PASS-marked per-role result is INFO severity but must still surface —
    ui_status is the admission signal for below-WARNING records, not level."""
    handler = RingBufferHandler()
    logger = logging.getLogger("test.log_ring.marked_info")
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    try:
        logger.info("CTS Log Analytics Contributor: activated", extra={"ui_status": "pass"})
    finally:
        logger.removeHandler(handler)
    entries = handler.since(0)
    assert len(entries) == 1
    assert entries[0]["ui_status"] == "pass"


# --- ui_issue: one message plus one reminder; window-safe concept dedup -------------------------
import threading

import shared.log_ring as lr


def _issue_rec(issue="arm-expired", dedup_s=None, concept=None, msg="ARM grant expired"):
    rec = _record(level=logging.WARNING, msg=msg)
    if issue is not None:
        rec.ui_issue = issue
    if dedup_s is not None:
        rec.ui_dedup_s = dedup_s
    if concept is not None:
        rec.ui_concept = concept
    return rec


def _clock(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(lr.time, "monotonic", lambda: now[0])
    return now


def test_issue_second_record_inside_window_dropped(monkeypatch):
    now = _clock(monkeypatch)
    h = RingBufferHandler()
    h.emit(_issue_rec())
    now[0] = 100.0
    h.emit(_issue_rec())
    assert len(h.since(0)) == 1


def test_issue_reminder_admitted_exactly_once(monkeypatch):
    now = _clock(monkeypatch)
    h = RingBufferHandler()
    admitted = []
    for t in (0, 100, 901, 1802, 3600, 10800):
        now[0] = float(t)
        before = len(h.since(0))
        h.emit(_issue_rec())
        if len(h.since(0)) > before:
            admitted.append(t)
    assert admitted == [0, 901]
    assert len(h.since(0)) == 2


def test_three_hour_poll_every_60s_yields_two_lines(monkeypatch):
    now = _clock(monkeypatch)
    h = RingBufferHandler()
    for t in range(0, 3 * 3600, 60):
        now[0] = float(t)
        h.emit(_issue_rec())
    assert len(h.since(0)) == 2


def test_clear_issue_readmits_and_restarts_reminder_cycle(monkeypatch):
    now = _clock(monkeypatch)
    h = RingBufferHandler()
    h.emit(_issue_rec())
    now[0] = 901.0
    h.emit(_issue_rec())
    now[0] = 1000.0
    h.emit(_issue_rec())
    assert len(h.since(0)) == 2
    assert h.clear_issue("arm-expired") is True
    h.emit(_issue_rec())
    assert len(h.since(0)) == 3
    now[0] = 1100.0
    h.emit(_issue_rec())
    assert len(h.since(0)) == 3
    now[0] = 1000.0 + 901.0
    h.emit(_issue_rec())
    assert len(h.since(0)) == 4
    now[0] = 9000.0
    h.emit(_issue_rec())
    assert len(h.since(0)) == 4


def test_two_issues_are_independent(monkeypatch):
    now = _clock(monkeypatch)
    h = RingBufferHandler()
    h.emit(_issue_rec("a"))
    now[0] = 10.0
    h.emit(_issue_rec("b"))
    now[0] = 20.0
    h.emit(_issue_rec("a"))
    h.emit(_issue_rec("b"))
    assert len(h.since(0)) == 2
    h.clear_issue("a")
    h.emit(_issue_rec("a"))
    h.emit(_issue_rec("b"))
    assert len(h.since(0)) == 3


def test_short_window_record_cannot_reset_long_window_concept(monkeypatch):
    now = _clock(monkeypatch)
    h = RingBufferHandler()
    for t in range(0, 3000, 50):
        now[0] = float(t)
        h.emit(_issue_rec(issue=None, dedup_s=900.0, concept="c", msg="long"))
        h.emit(_issue_rec(issue=None, dedup_s=90.0, concept="c", msg="short"))
    assert len(h.since(0)) <= 4


def test_cleanup_over_500_concept_keys_keeps_the_long_window_key(monkeypatch):
    now = _clock(monkeypatch)
    h = RingBufferHandler()
    h.emit(_issue_rec(issue=None, dedup_s=900.0, concept="long"))
    now[0] = 200.0  # beyond the 90 s default window, inside the key's own 900 s
    for i in range(600):
        h.emit(_issue_rec(issue=None, concept=f"k{i}"))
    n = len(h.since(0))
    h.emit(_issue_rec(issue=None, dedup_s=900.0, concept="long"))
    assert len(h.since(0)) == n  # still deduplicated: pruning did not drop it
    assert len(h._recent_concepts) <= lr._DEDUP_MAX_TRACKED


def test_issue_state_is_bounded():
    h = RingBufferHandler()
    for i in range(600):
        h.emit(_issue_rec(f"issue-{i}"))
    assert len(h._issues) <= lr._ISSUE_MAX


def test_record_without_ui_issue_unaffected(monkeypatch):
    _clock(monkeypatch)
    h = RingBufferHandler()
    h.emit(_issue_rec(issue=None, msg="x"))
    assert len(h._issues) == 0
    assert len(h.since(0)) == 1


def test_zero_and_negative_dedup_s_fall_back_to_default(monkeypatch):
    now = _clock(monkeypatch)
    h = RingBufferHandler()
    for bad in (0, -5.0):
        h.emit(_issue_rec(f"i{bad}", dedup_s=bad))
        now[0] += 10.0
        h.emit(_issue_rec(f"i{bad}", dedup_s=bad))
    assert len(h.since(0)) == 2


def test_clear_unknown_issue_returns_false():
    assert RingBufferHandler().clear_issue("nope") is False


def test_same_issue_from_many_threads_admits_one(monkeypatch):
    _clock(monkeypatch)
    h = RingBufferHandler()
    ts = [threading.Thread(target=lambda: h.emit(_issue_rec())) for _ in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(h.since(0)) == 1


def test_clear_issues_with_prefix_removes_only_that_prefix():
    h = RingBufferHandler()
    h._issues.update({"pim-arm-error-a": [0.0, False], "pim-arm-error-b": [0.0, True], "pim-arm-signin-unavailable": [0.0, False]})
    assert h.clear_issues_with_prefix("pim-arm-error-") == 2
    assert list(h._issues) == ["pim-arm-signin-unavailable"]
    assert h.clear_issues_with_prefix("pim-arm-error-") == 0
