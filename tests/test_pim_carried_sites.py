"""The remaining raw PIM log sites route through log_pim_failure / ui_issue."""
from __future__ import annotations

import logging
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import api.pim as pim
from shared.auth import AuthError
from shared.log_ring import RingBufferHandler
from shared.pim_engine import WebPIMActivator, _MsalPublicTokenProvider
from shared.troubleshooter import ErrorClass

_T, _C = "11111111-aaaa-bbbb-cccc-000000000001", "22222222-aaaa-bbbb-cccc-000000000002"
_RAW = (f"invalid_grant: AADSTS70043: token expired. Trace ID: {_T} Correlation ID: {_C} "
        "Timestamp: 2026-10-22 16:36:01Z")
_NS = f"AADSTS50000: boom. Trace ID: {_T} Correlation ID: {_C} Timestamp: 2026-10-22 16:36:01Z"
# a non-stale cause may keep its one-line AADSTS brief; no id value/label ever
_BAD = (_T, _C, "Trace ID", "Correlation ID", "Timestamp")


@pytest.fixture()
def ring():
    handler = RingBufferHandler()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        yield handler
    finally:
        root.removeHandler(handler)


def _clean(ring, stale=False):
    for e in ring.since(0):
        assert not any(b in e["message"] for b in _BAD), e["message"]
        assert not (stale and "AADSTS" in e["message"]), e["message"]


def _act() -> WebPIMActivator:
    return WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True)


@pytest.mark.parametrize("raw", [_RAW, _NS])
async def test_arm_max_hours_failure_is_id_free(ring, raw):
    act = _act()
    act._arm_all = AsyncMock(side_effect=AuthError(raw))
    assert await act._arm_max_hours("/subscriptions/s", "r") == 8.0
    assert ring.since(0)
    _clean(ring, stale="AADSTS70043" in raw)


@pytest.mark.parametrize("raw", [_RAW, _NS])
async def test_entra_max_hours_failure_is_id_free(ring, raw):
    act = _act()
    act._graph_all = AsyncMock(side_effect=AuthError(raw))
    assert await act._entra_max_hours("r") == 8.0
    assert ring.since(0)
    _clean(ring, stale="AADSTS70043" in raw)


async def test_scope_probe_unexpected_error_is_id_free(ring):
    act = _act()
    act._token_provider = MagicMock(spec=_MsalPublicTokenProvider)
    act._token_provider.get_token = AsyncMock(side_effect=RuntimeError(_NS))
    await act._probe_entra_scope_fallback()
    assert ring.since(0)
    _clean(ring, )


@pytest.mark.parametrize("raw", [_RAW, _NS])
async def test_api_discovery_fallback_is_id_free(ring, raw):
    base = MagicMock()
    base.discover_tenants = AsyncMock(side_effect=AuthError(raw))
    await pim._discover_tenants(MagicMock(), base)
    assert ring.since(0)
    _clean(ring, stale="AADSTS70043" in raw)


@pytest.mark.parametrize("raw", [_RAW, _NS])
async def test_api_deferred_arm_max_failure_is_id_free(ring, raw):
    act = MagicMock()
    act._arm_max_hours = AsyncMock(side_effect=AuthError(raw))
    role = {"plane": "arm", "scope": "/s", "role_definition_id": "r", "display_name": "R"}
    assert await pim._resolve_max_hours(act, role) == 8.0
    assert ring.since(0)
    _clean(ring, stale="AADSTS70043" in raw)
    if "AADSTS70043" in raw:  # stale sign-in: the one friendly translated line, not a bare warning
        assert [e["message"] for e in ring.since(0)] == [pim.translate_error(ErrorClass.TENANT_DEGRADED)]


def test_stale_non_home_tenant_status_is_one_line_plus_one_reminder(ring):
    clock = [1000.0]
    with patch("shared.log_ring.time.monotonic", side_effect=lambda: clock[0]), \
            patch.object(pim, "_build_tenant_app", return_value=MagicMock(get_accounts=lambda: [])), \
            patch.object(pim, "_is_home_tenant", return_value=False):
        for _ in range(5):
            clock[0] += 120.0   # 5 calls over 10 minutes
            pim._tenant_status_probe("tid-x", MagicMock(), [], {})
        assert len(ring.since(0)) == 1
        clock[0] += 900.0
        pim._tenant_status_probe("tid-x", MagicMock(), [], {})
        pim._tenant_status_probe("tid-x", MagicMock(), [], {})
    assert len(ring.since(0)) == 2


async def test_interactive_signin_failure_ring_line_has_no_bare_aadsts_code(ring):
    app = MagicMock()
    app.get_accounts.return_value = []
    app.acquire_token_interactive.return_value = {"error": "invalid_grant", "error_description": _RAW}
    with patch.object(pim, "_client_id", return_value="cid"), patch.object(pim, "_build_app", return_value=app):
        with pytest.raises(Exception):
            await pim.auth_login()
    entries = ring.since(0)
    assert entries
    _clean(ring, stale=True)
    assert any(e["aadsts_code"] == "AADSTS70043" for e in entries)  # structured field keeps the code


async def test_many_roles_same_cause_is_one_ring_line_via_engine(ring):
    act = _act()
    act._arm_all = AsyncMock(side_effect=AuthError(_NS))
    for i in range(6):
        await act._arm_max_hours(f"/subscriptions/s{i}", f"role-{i}")
    assert len(ring.since(0)) == 1
    _clean(ring)
    act._graph_all = AsyncMock(side_effect=AuthError(_NS))
    await act._entra_max_hours("role-x")   # a different failure kind -> its own line
    assert len(ring.since(0)) == 2


async def test_many_roles_same_cause_is_one_ring_line_via_api(ring):
    act = MagicMock()
    act._arm_max_hours = AsyncMock(side_effect=AuthError(_NS))
    for i in range(6):
        await pim._resolve_max_hours(act, {"plane": "arm", "scope": f"/s{i}",
                                           "role_definition_id": f"r{i}", "display_name": f"Role {i}"})
    assert len(ring.since(0)) == 1
    _clean(ring)


@pytest.mark.parametrize("raw", [_RAW, _NS])
@pytest.mark.parametrize("kind", ["entra", "arm"])
async def test_cancel_all_roles_failure_is_id_free_and_keeps_table_row(ring, raw, kind):
    act = _act()
    act.cancel_entra_roles = AsyncMock(side_effect=AuthError(raw))
    act.cancel_arm_roles = AsyncMock(side_effect=AuthError(raw))
    results = await act.cancel_all_roles(cancel_entra=kind == "entra", cancel_arm=kind == "arm")
    assert results and results[0]["status"].startswith("error:")   # CLI table row preserved
    assert ring.since(0)
    _clean(ring, stale="AADSTS70043" in raw)
