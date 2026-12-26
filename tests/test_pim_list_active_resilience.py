"""``WebPIMActivator.list_active()`` must never silently swallow a total failure.

Root cause: a per-tenant active-role poll
failure (MSAL ``cache_miss`` / upstream 5xx) on BOTH the Entra and ARM planes
previously returned ``[]`` with only a log line -- no exception, no signal.
``api/pim.py``'s ``_list_active_all_tenants._per_tenant()`` wraps
``act.list_active()`` in its own ``try/except`` specifically to convert a
failure into a ``tenant_notes`` entry the UI renders as a warning -- but that
``except`` never fired because ``list_active()`` caught everything internally
first, so a tenant's active-role state could go blank in the UI with zero
warning shown to the operator.

Contract now:
* ONE plane failing while the other succeeds -- still a partial success,
  log-and-continue (unchanged; preserves entra-ok/arm-down and vice versa).
* BOTH planes failing -- re-raise (the held Entra exception) so the caller's
  existing skip-with-note mechanism actually gets a chance to run.
"""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from shared.pim_engine import WebPIMActivator


def _activator() -> WebPIMActivator:
    act = WebPIMActivator(credential=MagicMock(), justification="t",
                          client=MagicMock(), dry_run=True)
    return act


async def test_list_active_both_planes_fail_raises():
    """Both Entra and ARM active-role listing failing must raise, not silently
    return []. This is what lets api/pim.py's per-tenant try/except turn the
    failure into a visible tenant_notes warning instead of a blank result."""
    act = _activator()
    act._list_active_entra_jit_roles = AsyncMock(
        side_effect=RuntimeError("Silent acquisition failed: cache_miss"))
    act._list_active_arm_jit_roles = AsyncMock(
        side_effect=RuntimeError("Silent acquisition failed: cache_miss"))

    with pytest.raises(RuntimeError, match="cache_miss"):
        await act.list_active()


async def test_list_active_entra_fails_arm_succeeds_returns_arm_only():
    """A single-plane failure is still a partial success -- log-and-continue,
    not a raise. The other plane's roles must still come through."""
    act = _activator()
    act._list_active_entra_jit_roles = AsyncMock(side_effect=RuntimeError("entra down"))
    act._list_active_arm_jit_roles = AsyncMock(return_value=[
        ("sub-1", {"properties": {
            "roleDefinitionId": "rdef-1", "scope": "/subscriptions/sub-1",
            "expandedProperties": {"roleDefinition": {"displayName": "Reader"}},
            "endDateTime": None, "linkedRoleEligibilityScheduleId": "",
        }}),
    ])

    out = await act.list_active()
    assert len(out) == 1
    assert out[0]["plane"] == "arm"


async def test_list_active_arm_fails_entra_succeeds_returns_entra_only():
    """Mirror of the above: ARM down, Entra still returns its roles."""
    act = _activator()
    act._list_active_entra_jit_roles = AsyncMock(return_value=[
        {"roleDefinitionId": "rdef-2", "directoryScopeId": "/",
         "roleDefinition": {"displayName": "Global Reader"}, "endDateTime": None},
    ])
    act._list_active_arm_jit_roles = AsyncMock(side_effect=RuntimeError("arm down"))

    out = await act.list_active()
    assert len(out) == 1
    assert out[0]["plane"] == "entra"


async def test_list_active_both_planes_succeed_returns_both():
    """Baseline: no regression to the normal both-succeed case."""
    act = _activator()
    act._list_active_entra_jit_roles = AsyncMock(return_value=[
        {"roleDefinitionId": "rdef-2", "directoryScopeId": "/",
         "roleDefinition": {"displayName": "Global Reader"}, "endDateTime": None},
    ])
    act._list_active_arm_jit_roles = AsyncMock(return_value=[
        ("sub-1", {"properties": {
            "roleDefinitionId": "rdef-1", "scope": "/subscriptions/sub-1",
            "expandedProperties": {"roleDefinition": {"displayName": "Reader"}},
            "endDateTime": None, "linkedRoleEligibilityScheduleId": "",
        }}),
    ])

    out = await act.list_active()
    assert len(out) == 2
    planes = {r["plane"] for r in out}
    assert planes == {"entra", "arm"}


# ---------------------------------------------------------------------------
# gap-070: `active_arm_error` attribute contract (new tests
# only -- the four tests above are unmodified per this plan's own gate).
# ---------------------------------------------------------------------------

async def test_active_arm_error_set_when_arm_fails_entra_succeeds():
    """ARM active-role listing fails while Entra succeeds -- a real partial
    result -- must set `active_arm_error` to a non-empty operator-facing
    string, in addition to still returning the Entra roles."""
    act = _activator()
    act._list_active_entra_jit_roles = AsyncMock(return_value=[
        {"roleDefinitionId": "rdef-2", "directoryScopeId": "/",
         "roleDefinition": {"displayName": "Global Reader"}, "endDateTime": None},
    ])
    act._list_active_arm_jit_roles = AsyncMock(side_effect=RuntimeError("arm down"))

    out = await act.list_active()

    assert len(out) == 1
    assert out[0]["plane"] == "entra"
    assert act.active_arm_error, "active_arm_error must be a non-empty string"
    assert "ARM" in act.active_arm_error
    assert "RuntimeError" in act.active_arm_error


async def test_active_arm_error_none_when_entra_fails_arm_succeeds():
    """Mirror case: Entra down, ARM succeeds -- active_arm_error must stay
    None (the ARM plane itself did not fail)."""
    act = _activator()
    act._list_active_entra_jit_roles = AsyncMock(side_effect=RuntimeError("entra down"))
    act._list_active_arm_jit_roles = AsyncMock(return_value=[
        ("sub-1", {"properties": {
            "roleDefinitionId": "rdef-1", "scope": "/subscriptions/sub-1",
            "expandedProperties": {"roleDefinition": {"displayName": "Reader"}},
            "endDateTime": None, "linkedRoleEligibilityScheduleId": "",
        }}),
    ])

    out = await act.list_active()

    assert len(out) == 1
    assert out[0]["plane"] == "arm"
    assert act.active_arm_error is None


async def test_active_arm_error_none_when_both_planes_succeed():
    """Baseline: active_arm_error stays None on the healthy path."""
    act = _activator()
    act._list_active_entra_jit_roles = AsyncMock(return_value=[
        {"roleDefinitionId": "rdef-2", "directoryScopeId": "/",
         "roleDefinition": {"displayName": "Global Reader"}, "endDateTime": None},
    ])
    act._list_active_arm_jit_roles = AsyncMock(return_value=[])

    await act.list_active()

    assert act.active_arm_error is None


async def test_active_arm_error_resets_across_calls():
    """A prior call that set active_arm_error must not leak into a later,
    healthy call on the SAME (reused) instance -- proves the method-entry
    reset works, not just the __init__ class-level default."""
    act = _activator()
    act._list_active_entra_jit_roles = AsyncMock(return_value=[])
    act._list_active_arm_jit_roles = AsyncMock(side_effect=RuntimeError("arm down"))
    await act.list_active()
    assert act.active_arm_error is not None  # sanity: first call did set it

    # Second call on the SAME instance: ARM now succeeds.
    act._list_active_arm_jit_roles = AsyncMock(return_value=[])
    await act.list_active()
    assert act.active_arm_error is None, (
        "active_arm_error from the prior failing call must not survive into "
        "a later successful call on the same instance"
    )
