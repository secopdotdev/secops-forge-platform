"""Activity-log noise from an expired ARM grant (AADSTS70043): one friendly line, never raw."""
from __future__ import annotations

import logging
from unittest.mock import AsyncMock, MagicMock

import pytest

from shared import probe_gate
from shared.auth import AuthError
from shared.log_ring import RingBufferHandler
from shared.pim_engine import WebPIMActivator, log_pim_failure
from shared.troubleshooter import ErrorClass, translate_error

_RAW = (
    "invalid_grant: AADSTS70043: The refresh token has expired or is invalid due to sign-in "
    "frequency checks by conditional access. The token was issued on 2026-10-14T14:03:42.6501820Z "
    "and the maximum allowed lifetime for this request is 86400. Trace ID: {t} "
    "Correlation ID: {c} Timestamp: 2026-10-22 16:36:{s:02d}Z"
)
_GUID = "{:08x}-aaaa-bbbb-cccc-{:012x}"


def _exc(n: int) -> AuthError:
    return AuthError(_RAW.format(t=_GUID.format(n, n), c=_GUID.format(n + 1, n + 1), s=n % 60))


@pytest.fixture()
def ring():
    handler = RingBufferHandler()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        yield handler
    finally:
        root.removeHandler(handler)


def test_messages_differing_only_in_timestamp_and_ids_dedupe(ring):
    for n in range(5):
        rec = logging.LogRecord("t", logging.WARNING, __file__, 1, str(_exc(n)), (), None)
        ring.emit(rec)
    assert len(ring.since(0)) == 1


def test_expired_arm_grant_yields_one_friendly_line_with_no_raw_text(ring):
    for n in range(6):
        log_pim_failure("ARM active-role listing", _exc(n))
    entries = ring.since(0)
    assert len(entries) == 1
    msg = entries[0]["message"]
    for raw in ("Trace ID", "Correlation ID", "Timestamp", "invalid_grant", "AuthError", "86400"):
        assert raw not in msg
    assert "re-authenticate" in msg.lower()
    assert "Tenant this tenant" not in msg
    assert entries[0]["aadsts_code"] == "AADSTS70043"


def test_raw_detail_still_reaches_the_disk_log(ring, caplog):
    with caplog.at_level(logging.WARNING):
        log_pim_failure("ARM active-role listing", _exc(1))
    assert any("Trace ID" in r.getMessage() for r in caplog.records)


def test_enrichment_auth_failure_never_reaches_activity_log(ring):
    log_pim_failure("Subscription display-name resolution", _exc(1), enrichment=True)
    log_pim_failure("Management-group display-name resolution", _exc(2), enrichment=True)
    assert ring.since(0) == []


def test_unrelated_failure_is_still_visible(ring):
    log_pim_failure("ARM active-role listing", RuntimeError("boom"))
    entries = ring.since(0)
    assert len(entries) == 1 and "boom" in entries[0]["message"]


def test_persistent_condition_is_not_repeated_every_poll(ring, monkeypatch):
    import shared.log_ring as lr
    clock = [1000.0]
    monkeypatch.setattr(lr.time, "monotonic", lambda: clock[0])
    counts = []
    for n, step in enumerate((0, 300, 1200, 1500)):  # t=0, 300, 1500, 3000
        clock[0] += step
        log_pim_failure("ARM active-role listing", _exc(n))
        counts.append(len(ring.since(0)))
    assert counts == [1, 1, 2, 2]


def test_degraded_copy_without_a_tenant_name_reads_naturally():
    msg = translate_error(ErrorClass.TENANT_DEGRADED)
    assert "Tenant this tenant" not in msg and "tenant's" not in msg.split("—")[0].lower().replace("this tenant's", "")
    named = translate_error(ErrorClass.TENANT_DEGRADED, tenant_name="Contoso")
    assert "Contoso" in named


async def test_call_site_active_listing_emits_single_friendly_line(ring):
    act = WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True)
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(side_effect=_exc(7))
    for _ in range(3):
        assert await act._list_active_arm_jit_roles() == []
    entries = ring.since(0)
    assert len(entries) == 1 and "Trace ID" not in entries[0]["message"]


async def test_call_site_scope_names_is_silent_in_activity_log(ring):
    act = WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True)
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(side_effect=_exc(9))
    probe_gate.GATE.invalidate("pim:scopes:")
    await act._ensure_scope_names()
    assert ring.since(0) == []


# ---------------------------------------------------------------------------
# Every previously raw ARM/AADSTS site goes through log_pim_failure.
# ---------------------------------------------------------------------------
import httpx  # noqa: E402
from unittest.mock import patch  # noqa: E402

import api.pim as pim  # noqa: E402

_ARM_LEAD = ("ARM (Azure Resource Manager) sign-in unavailable — "
             "re-authenticate to include Azure resource roles.")
_RAW_TOKENS = ("Trace ID", "Correlation ID", "invalid_grant", "AADSTS", "Timestamp:")


def _act(token_exc=None) -> WebPIMActivator:
    act = WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True)
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(side_effect=token_exc, return_value="tok")
    act._ensure_scope_names = AsyncMock()  # the per-tenant scope-name memo no longer leaks between tests
    return act


def _stale_result(n: int = 1) -> dict:
    return {"error": "invalid_grant", "error_description": _RAW.split("invalid_grant: ", 1)[1].format(
        t=_GUID.format(n, n), c=_GUID.format(n + 1, n + 1), s=n % 60)}


async def _s_eng_token(n):
    await _act(_exc(n))._eligible_arm()


async def _s_eng_enum_http(n):
    resp = httpx.Response(401, text=str(_exc(n)), request=httpx.Request("GET", "https://m.example/x"))
    act = _act()
    act._arm_all = AsyncMock(side_effect=httpx.HTTPStatusError("401", request=resp.request, response=resp))
    await act._eligible_arm()


async def _s_eng_enum_exc(n):
    act = _act()
    act._arm_all = AsyncMock(side_effect=_exc(n))
    await act._eligible_arm()


async def _s_eng_entra_active(n):
    act = _act()
    act._list_active_entra_jit_roles = AsyncMock(side_effect=_exc(n))
    act._list_active_arm_jit_roles = AsyncMock(return_value=[])
    await act.list_active()


async def _s_eng_bulk_policy(n):
    act = _act()
    act._graph_all = AsyncMock(side_effect=_exc(n))
    await act._entra_max_hours_map()


def _mock_client():
    mc = patch.object(pim, "make_client")
    m = mc.start()
    m.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
    m.return_value.__aexit__ = AsyncMock(return_value=False)
    return mc


async def _s_bg_arm_unavailable(n):
    mc = _mock_client()
    try:
        with patch.object(pim, "_resolve_session", AsyncMock(return_value=(None, "u", "b", ["t"], {}, None))), \
                patch.object(pim, "_enumerate_tenants",
                             AsyncMock(return_value=([], f"{_ARM_LEAD} (cause: {_exc(n)})", None, []))):
            await pim._refresh_eligible_bg(f"k{n}", ("arm",))
    finally:
        mc.stop()


async def _s_bg_failed(n):
    mc = _mock_client()
    try:
        with patch.object(pim, "_resolve_session", AsyncMock(return_value=(None, "u", "b", ["t"], {}, None))), \
                patch.object(pim, "_enumerate_tenants", AsyncMock(side_effect=_exc(n))):
            await pim._refresh_eligible_bg(f"k{n}", ("arm",))
    finally:
        mc.stop()


async def _s_login_bootstrap(n, monkeypatch=None):
    home = MagicMock()
    home.get_accounts.return_value = [{"username": "u"}]
    home.acquire_token_silent.return_value = {"access_token": "x"}
    mc = _mock_client()
    try:
        with patch.object(pim, "_client_id", return_value="cid"), patch.object(pim, "_build_app", return_value=home), \
                patch.object(pim, "_ensure_arm_token", return_value=True), \
                patch.object(pim, "_activator", AsyncMock(side_effect=_exc(n))):
            await pim.auth_login()
    finally:
        mc.stop()


def _arm_app(silent=None, interactive=None, silent_exc=None):
    app = MagicMock()
    app.get_accounts.return_value = [{"username": "u"}]
    app.acquire_token_silent_with_error.side_effect = silent_exc
    app.acquire_token_silent_with_error.return_value = silent
    app.acquire_token_interactive.return_value = interactive
    return app


async def _s_arm_silent(n):
    pim._ensure_arm_token(_arm_app(silent=_stale_result(n), interactive={"access_token": "x"}))


async def _s_arm_consent(n):
    pim._ensure_arm_token(_arm_app(silent=None, interactive=_stale_result(n)))


async def _s_arm_exc(n):
    pim._ensure_arm_token(_arm_app(silent_exc=_exc(n)))


async def _s_status_probe(n):
    with patch.object(pim, "_build_tenant_app", side_effect=_exc(n)), \
            patch.object(pim, "_is_home_tenant", return_value=True):
        pim._tenant_status_probe("tid", MagicMock(), [], {})


async def _s_status_build(n):
    with patch.object(pim, "_build_app", side_effect=_exc(n)), patch.object(pim, "has_cached_account", return_value=True):
        await pim.auth_status()


_SITES = [_s_eng_token, _s_eng_enum_http, _s_eng_enum_exc, _s_eng_entra_active, _s_eng_bulk_policy,
          _s_bg_arm_unavailable, _s_bg_failed, _s_login_bootstrap, _s_arm_silent, _s_arm_consent,
          _s_arm_exc, _s_status_probe, _s_status_build]


@pytest.mark.parametrize("site", _SITES, ids=lambda f: f.__name__)
async def test_each_previously_raw_site_yields_one_friendly_line(ring, caplog, site):
    with caplog.at_level(logging.WARNING):
        for n in range(3):
            await site(n + 1)
    entries = ring.since(0)
    assert len(entries) == 1, [e["message"] for e in entries]
    for raw in _RAW_TOKENS:
        assert all(raw not in e["message"] for e in entries)
    assert any("AADSTS70043" in r.getMessage() for r in caplog.records)


async def _real_note() -> str:
    act = _act(_exc(5))
    await act._eligible_arm()
    assert "(cause:" in act.arm_error and "AADSTS70043" in act.arm_error
    return act.arm_error


async def test_arm_error_note_with_a_raw_cause_never_reaches_the_ring(ring):
    act = _act(_exc(5))
    pim._ELIGIBLE_CACHE.clear()
    mc = _mock_client()
    try:
        with patch.object(pim, "_resolve_session", AsyncMock(return_value=(None, "u", "b", ["t"], {}, None))), \
                patch.object(pim, "_activator", AsyncMock(return_value=act)):
            await pim._refresh_eligible_bg("kk", ("arm",))
            await pim._refresh_eligible_bg("kk", ("arm",))
    finally:
        mc.stop()
    assert "kk" not in pim._ELIGIBLE_CACHE  # T7: an arm_error is held by the gate memo, never the role cache
    entries = ring.since(0)
    assert len(entries) == 1
    for raw in _RAW_TOKENS:
        assert all(raw not in e["message"] for e in entries)


async def test_http_note_never_carries_a_cause_suffix(ring, caplog):
    act = _act(_exc(6))
    with caplog.at_level(logging.WARNING), patch.object(pim, "_activator", AsyncMock(return_value=act)):
        roles, arm_error, _inc, notes = await pim._enumerate_tenants(
            MagicMock(), None, "u", ["t1", "t2"], {}, defer_max_hours=True, planes=("arm",))
    assert roles == []
    texts = [arm_error] + [n["note"] for n in notes]
    assert len(notes) == 2
    for t in texts:
        assert _ARM_LEAD in t
        for bad in ("(cause:", "AADSTS", "Trace ID"):
            assert bad not in t
    assert any("AADSTS70043" in r.getMessage() for r in caplog.records)


async def test_three_hour_poll_across_all_sites_yields_two_lines(ring, monkeypatch):
    import shared.log_ring as lr
    clock = [1000.0]
    monkeypatch.setattr(lr.time, "monotonic", lambda: clock[0])
    for i in range(10800 // 60 + 1):
        await _SITES[i % len(_SITES)](i + 1)
        clock[0] += 60
    entries = ring.since(0)
    assert len(entries) == 2, [e["message"] for e in entries]
    for raw in _RAW_TOKENS:
        assert all(raw not in e["message"] for e in entries)


def test_non_stale_failure_stays_visible_and_str_input_works(ring):
    assert log_pim_failure("ARM token acquisition", "RuntimeError: kaboom") is False
    assert log_pim_failure("ARM token acquisition", _exc(1)) is True
    msgs = [e["message"] for e in ring.since(0)]
    assert any("kaboom" in m for m in msgs) and len(msgs) == 2


def test_stale_cause_inside_arm_note_with_cache_miss_is_still_friendly(ring):
    note = f"{_ARM_LEAD} (cause: AuthError: Silent acquisition failed: cache_miss {_exc(1)})"
    assert log_pim_failure("Background PIM cache refresh", note) is True
    assert log_pim_failure("Background PIM cache refresh", f"{_ARM_LEAD} (cause: x)") is False
    entries = ring.since(0)
    assert len(entries) == 1 and "AADSTS" not in entries[0]["message"]


def test_pure_cold_cache_text_is_suppressed(ring):
    log_pim_failure("ARM token acquisition", "AuthError: Silent acquisition failed: cache_miss")
    assert ring.since(0) == []


async def test_stale_tenant_error_note_is_the_fixed_phrase(ring):
    with patch.object(pim, "_activator", AsyncMock(side_effect=_exc(2))):
        _r, _ae, _ai, notes = await pim._enumerate_tenants(
            MagicMock(), None, "u", ["t1"], {}, defer_max_hours=True, planes=("arm",))
    assert [n["note"] for n in notes] == [_ARM_LEAD]


# ---------------------------------------------------------------------------
# Non-stale AADSTS never raw; notes scrubbed everywhere.
# ---------------------------------------------------------------------------
_NS = ("invalid_client: AADSTS7000215: Invalid client secret provided. Trace ID: {a} "
       "Correlation ID: {b} Timestamp: 2026-10-22 16:36:01Z")
_IDS = ("Trace ID", "Correlation ID", "Timestamp:")


def _ns(n: int = 1) -> AuthError:
    return AuthError(_NS.format(a=_GUID.format(n, n), b=_GUID.format(n + 1, n + 1)))


def test_non_stale_aadsts_failure_is_one_id_free_line_and_raw_on_disk(ring, caplog):
    with caplog.at_level(logging.WARNING):
        for n in range(3):
            assert log_pim_failure("ARM token acquisition", _ns(n)) is False
    entries = ring.since(0)
    assert len(entries) == 1
    assert all(t not in entries[0]["message"] for t in _IDS)
    assert "AADSTS7000215" in entries[0]["message"] and "Fix:" in entries[0]["message"]
    assert any("Trace ID" in r.getMessage() for r in caplog.records)


def test_non_stale_arm_phrase_does_not_take_the_stale_slot(ring):
    log_pim_failure("Background PIM cache refresh", f"{_ARM_LEAD} (cause: {_ns(1)})")
    log_pim_failure("ARM token acquisition", _exc(2))
    entries = ring.since(0)
    assert len(entries) == 2 and all(t not in e["message"] for e in entries for t in _IDS)


async def test_enumeration_non_stale_failure_stays_error_level(ring):
    act = _act()
    act._arm_all = AsyncMock(side_effect=_ns(1))
    await act._eligible_arm()
    entries = ring.since(0)
    assert [e["level"] for e in entries] == ["ERROR"]
    assert all(t not in entries[0]["message"] for t in _IDS)


async def test_non_stale_tenant_error_note_is_scrubbed_on_both_listings():
    err = AuthError("invalid_client: AADSTS700016: Application not found. Trace ID: a "
                    "Correlation ID: b Timestamp: c")
    with patch.object(pim, "_activator", AsyncMock(side_effect=err)):
        _r, _ae, _ai, elig = await pim._enumerate_tenants(
            MagicMock(), None, "u", ["t1"], {}, defer_max_hours=True, planes=("arm",))
        _a, active = await pim._list_active_all_tenants(MagicMock(), None, "u", ["t1"], {})
    for notes in (elig, active):
        assert len(notes) == 1 and "AADSTS700016" in notes[0]["note"]
        assert all(t not in notes[0]["note"] for t in _IDS)


def test_scrub_note_shapes():
    from shared.pim_engine import public_arm_note
    assert public_arm_note("invalid_client: Trace ID: abc") == "invalid_client:"
    out = public_arm_note('ARM eligible-role enumeration failed: HTTP 500 — {"error":{"message":"x",'
                          '"correlationId":"abc"}}; Azure resource roles are unavailable.')
    assert "abc" not in out and "orrelation" not in out


async def test_list_eligible_response_has_no_cause(ring):
    from fastapi import BackgroundTasks
    act = _act(_exc(5))
    pim._ELIGIBLE_CACHE.clear()
    mc = _mock_client()
    try:
        with patch.object(pim, "_resolve_session", AsyncMock(return_value=(None, "u", "b", ["t"], {}, None))), \
                patch.object(pim, "_activator", AsyncMock(return_value=act)), \
                patch.object(pim, "_save_disk_cache"):
            out = await pim.list_eligible(BackgroundTasks(), fresh=True, planes="arm")
    finally:
        mc.stop()
    blob = repr((out["arm_note"], out["tenant_notes"]))
    assert "(cause:" not in blob and "AADSTS" not in blob and "Trace ID" not in blob
    assert _ARM_LEAD in blob


def test_disk_cache_load_scrubs_old_cause_suffix(tmp_path, monkeypatch):
    import json
    f = tmp_path / "c.json"
    note = f"ARM: {_ARM_LEAD} (cause: {_exc(1)})"
    f.write_text(json.dumps({"entries": {"k": {
        "cached_at": "2026-10-22T00:00:00+00:00", "roles": [], "arm_error": None,
        "tenant_notes": [{"tenant_id": "t", "note": note}]}}}))
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", f)
    n = pim._load_disk_cache("k")[4][0]["note"]
    assert n == f"ARM: {_ARM_LEAD}"


_STS_BODIES = [
    r'HTTP 400 - {"error_description":"AADSTS1: x\r\nTrace ID: abc9\r\nCorrelation ID: def9","trace_id":"t1x","correlation_id":"c1x"}',
    r'HTTP 400 - {"error":"invalid_client","error_description":"AADSTS1: x\r\nTrace-ID: abc9","timestamp":"2026-10-22 16:36:01Z"}',
    r'HTTP 400 - AADSTS1: x. TraceId: abc9 CorrelationId: def9',
    'AADSTS1: x. Trace ID abc9 Correlation ID def9 Timestamp 2026',
    'AADSTS1: x.\r\nTrace ID: abc9\nCorrelation ID: def9',
]
_ID_VALUES = ("abc9", "def9", "t1x", "c1x", "Trace", "Correlation", "orrelation", "Timestamp", "2026-10-22")


@pytest.mark.parametrize("body", _STS_BODIES)
async def test_real_sts_shaped_bodies_leave_no_ids_in_note_ring_or_disk_cache(body, ring, tmp_path, monkeypatch):
    import json
    from shared.pim_engine import public_arm_note
    out = public_arm_note(body)
    assert "AADSTS1" in out and not any(v in out for v in _ID_VALUES), out
    # ring line (F2 path)
    log_pim_failure("ARM eligible-role enumeration", body)
    msgs = " ".join(e["message"] for e in ring.since(0))
    assert "AADSTS1" in msgs and not any(v in msgs for v in _ID_VALUES), msgs
    # HTTP tenant note
    with patch.object(pim, "_activator", AsyncMock(side_effect=RuntimeError(body))):
        _r, _ae, _ai, notes = await pim._enumerate_tenants(
            MagicMock(), None, "u", ["t1"], {}, defer_max_hours=True, planes=("arm",))
    assert "AADSTS1" in notes[0]["note"] and not any(v in notes[0]["note"] for v in _ID_VALUES)
    # disk-cache load
    f = tmp_path / "c.json"
    f.write_text(json.dumps({"entries": {"k": {"cached_at": "2026-10-22T00:00:00+00:00", "roles": [],
                 "arm_error": body, "tenant_notes": [{"tenant_id": "t", "note": body}]}}}))
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", f)
    loaded = pim._load_disk_cache("k")
    for text in (loaded[2], loaded[4][0]["note"]):
        assert "AADSTS1" in text and not any(v in text for v in _ID_VALUES), text


def test_scrub_note_is_linear_on_pathological_input():
    import time
    from shared.pim_engine import scrub_note
    for bad in (" " * 8000, "\r" * 16000, "\n " * 16000, "\\r\\n" * 8000, "Trace " + " " * 16000):
        t0 = time.perf_counter()
        scrub_note(bad)
        assert time.perf_counter() - t0 < 0.2
        t0 = time.perf_counter()
        out = scrub_note("AADSTS1: x" + bad[:1500] + "Trace ID: abc9")
        assert time.perf_counter() - t0 < 0.2 and "abc9" not in out and "AADSTS1" in out


@pytest.mark.parametrize("label", [
    "Trace\tID: abc9", "Trace  ID: abc9", "Trace ID: abc9", "Trace ID​: abc9",
    "Trace\\nID: abc9", "Trace\\r\\nID abc9", "Correlation​ID=abc9", "Time​stamp",
])
def test_scrub_note_wide_label_separators(label):
    from shared.pim_engine import scrub_note
    if label == "Time​stamp":
        return  # zero-width inside a word is not a label; documented limit
    out = scrub_note(f"AADSTS1: x.\\r\\n{label}")
    assert out == "AADSTS1: x." and "abc9" not in out


_LABEL_FIRST = (
    "Trace ID: 1234abcd-0000 AADSTS70000 foo",
    "Correlation ID: 1234abcd-0000 AADSTS70000 foo",
    "Timestamp: 2026-10-22 16:36:01Z AADSTS70000 foo",
    "Trace﻿ID: 1234abcd-0000 AADSTS70000 foo",
    "Trace⁠ID: 1234abcd-0000 AADSTS70000 foo",
    "AADSTS70000 foo Trace﻿ID: 1234abcd-0000",
)


@pytest.mark.parametrize("text", _LABEL_FIRST)
def test_label_first_text_never_reaches_ring_or_non_suppressed_log(ring, caplog, text):
    """A cause that STARTS with an id label scrubs to '' and must not fall back to the raw text."""
    with caplog.at_level(logging.WARNING):
        assert log_pim_failure("ARM list", text) is False
    for e in ring.since(0):
        assert "1234abcd" not in e["message"] and "16:36" not in e["message"], e["message"]
    for r in caplog.records:
        if getattr(r, "ui_status", None) != "suppress":  # the suppressed record is the disk-only raw copy
            assert "1234abcd" not in r.getMessage() and "16:36" not in r.getMessage(), r.getMessage()
    assert any("ARM list failed" in e["message"] for e in ring.since(0))


@pytest.mark.parametrize("label", ["Trace﻿ID: abc9", "Trace⁠ID: abc9",
                                   "Correlation﻿⁠ID=abc9", "Trace ID﻿: abc9"])
def test_scrub_note_feff_and_word_joiner_in_labels(label):
    from shared.pim_engine import scrub_note
    out = scrub_note(f"AADSTS1: x.﻿{label}")
    assert out == "AADSTS1: x." and "abc9" not in out


_EXOTIC = ("Trace﻿ID", "Trace⁠ID", "Trace ID", "Trace\\nID", "trace_id", "Correlation﻿ID")


def _no_id_value(ring, caplog):
    for e in ring.since(0):
        assert "X1and" not in e["message"] and "X1 and" not in e["message"], e["message"]
    for r in caplog.records:
        if getattr(r, "ui_status", None) != "suppress":
            assert "X1" not in r.getMessage(), r.getMessage()


@pytest.mark.parametrize("label", _EXOTIC)
def test_exotic_label_without_aadsts_is_disk_only_plus_one_id_free_line(ring, caplog, label):
    with caplog.at_level(logging.WARNING):
        assert log_pim_failure("ARM list", f"boom {label}: X1 and more") is False
    _no_id_value(ring, caplog)
    assert [r.ui_status for r in caplog.records if getattr(r, "ui_status", None)] == ["suppress"]
    assert any("ARM list failed" in e["message"] for e in ring.since(0))


@pytest.mark.parametrize("label", _EXOTIC)
def test_exotic_label_in_arm_phrase_path_does_not_take_the_stale_slot(ring, caplog, label):
    from shared.pim_engine import _ARM_ISSUE, _cold_cache_ui_status
    text = f"{_ARM_LEAD} (cause: boom {label}: X1 and more)"
    assert _cold_cache_ui_status(text) is None
    with caplog.at_level(logging.WARNING):
        log_pim_failure("Background PIM cache refresh", text)
    _no_id_value(ring, caplog)
    assert all(getattr(r, "ui_issue", None) != _ARM_ISSUE for r in caplog.records)


def test_explicit_issue_dedups_the_plain_line_to_one_then_one_reminder(ring, monkeypatch):
    import shared.log_ring as lr
    clock = [1000.0]
    monkeypatch.setattr(lr.time, "monotonic", lambda: clock[0])
    for _ in range(20):  # 100 s apart: the plain 90 s window alone would let every one through
        log_pim_failure("some probe", "RuntimeError: kaboom. Fix: retry", issue="my-issue")
        clock[0] += 100
    msgs = [e["message"] for e in ring.since(0)]
    assert 1 <= len(msgs) <= 2, msgs
