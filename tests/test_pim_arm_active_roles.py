"""Behavioral guards for the hardened _list_active_arm_jit_roles and
_list_subscriptions in utilities/azure-pim-requestor.py.

Changes guarded:
- _list_subscriptions: cross-tenant subs (tenantId != self._tenant_id) are
  filtered BEFORE the per-sub roleAssignmentScheduleInstances loop to prevent
  the ARM 500 that occurs when a mis-matched token is used for a different
  tenant's subscription.
- _list_active_arm_jit_roles: HTTP 500 from ARM is retried once (2 s backoff).
  If the retry also returns 500, it logs at ERROR with the canonical format
  "ARM HTTP <status> on sub {sub_id} (tenant {tenant_id}): {detail}" and continues to
  the next sub — it does NOT treat a persistent 500 as an empty success.
  Non-500 HTTPStatusErrors continue to log at WARNING and skip.
"""
from __future__ import annotations

import asyncio
import importlib.util
import logging
import pathlib
import sys as _sys
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

# ---------------------------------------------------------------------------
# Module bootstrap
# ---------------------------------------------------------------------------
_SCRIPT = pathlib.Path(__file__).parent.parent / "utilities" / "azure-pim-requestor.py"
_spec = importlib.util.spec_from_file_location("azure_pim_requestor", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
_sys.modules.setdefault("azure_pim_requestor", _mod)
_spec.loader.exec_module(_mod)

PIMActivator = _mod.PIMActivator
ARM_BASE = _mod.ARM_BASE
ARM_VER = _mod.ARM_VER

_TENANT_A = "aaaaaaaa-0000-0000-0000-000000000001"
_TENANT_B = "bbbbbbbb-0000-0000-0000-000000000002"
_SUB_A1 = "sub-a1-same-tenant"
_SUB_B1 = "sub-b1-cross-tenant"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _activator(tenant_id: str | None = _TENANT_A) -> PIMActivator:
    """Return a minimal PIMActivator wired to no real network."""
    credential = MagicMock()
    credential.get_token = AsyncMock(return_value="tok")
    client = MagicMock()
    act = PIMActivator(
        credential=credential,
        justification="test",
        client=client,
        dry_run=True,
        tenant_id=tenant_id,
    )
    act._troubleshooter = None
    return act


def _sub_item(sub_id: str, tenant_id: str) -> dict:
    return {"subscriptionId": sub_id, "tenantId": tenant_id}


def _assignment_instance(sub_id: str) -> dict:
    return {"properties": {
        "roleDefinitionId": f"/subscriptions/{sub_id}/providers/Microsoft.Authorization/roleDefinitions/acdd72a7",
        "scope": f"/subscriptions/{sub_id}",
        "assignmentType": "Activated",
        "expandedProperties": {"roleDefinition": {"displayName": "Reader"}},
    }}


def _http500(url: str) -> httpx.HTTPStatusError:
    req = httpx.Request("GET", url)
    resp = httpx.Response(500, request=req, text='{"error":{"code":"InternalServerError"}}')
    return httpx.HTTPStatusError("500", request=req, response=resp)


def _http403(url: str) -> httpx.HTTPStatusError:
    req = httpx.Request("GET", url)
    resp = httpx.Response(403, request=req)
    return httpx.HTTPStatusError("403", request=req, response=resp)


# ---------------------------------------------------------------------------
# _list_subscriptions: tenant filtering
# ---------------------------------------------------------------------------

async def test_list_subscriptions_filters_cross_tenant():
    """Cross-tenant subs (tenantId != self._tenant_id) are excluded."""
    act = _activator(tenant_id=_TENANT_A)
    items = [
        _sub_item(_SUB_A1, _TENANT_A),   # same tenant — keep
        _sub_item(_SUB_B1, _TENANT_B),   # different tenant — drop
    ]
    act._arm_all = AsyncMock(return_value=items)
    subs = await act._list_subscriptions()
    assert subs == [_SUB_A1]
    assert _SUB_B1 not in subs


async def test_list_subscriptions_no_filter_when_tenant_id_none():
    """When tenant_id is None, all subs are accepted (legacy/untargeted run)."""
    act = _activator(tenant_id=None)
    items = [
        _sub_item(_SUB_A1, _TENANT_A),
        _sub_item(_SUB_B1, _TENANT_B),
    ]
    act._arm_all = AsyncMock(return_value=items)
    subs = await act._list_subscriptions()
    assert set(subs) == {_SUB_A1, _SUB_B1}


async def test_list_subscriptions_missing_tenant_id_field_accepted():
    """A subscription without a tenantId key (rare but possible) is kept —
    the .get() fallback returns self._tenant_id which compares equal."""
    act = _activator(tenant_id=_TENANT_A)
    items = [{"subscriptionId": "sub-no-tid"}]  # no tenantId key
    act._arm_all = AsyncMock(return_value=items)
    subs = await act._list_subscriptions()
    assert subs == ["sub-no-tid"]


# ---------------------------------------------------------------------------
# _list_active_arm_jit_roles: 500 retry + error surfacing
# ---------------------------------------------------------------------------

async def test_active_arm_500_retries_and_succeeds(caplog):
    """First call returns 500; retry succeeds → role is collected, no error log."""
    act = _activator()
    act._list_subscriptions = AsyncMock(return_value=[_SUB_A1])

    call_count = 0

    async def _arm_all(url: str, params=None):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise _http500(url)
        return [_assignment_instance(_SUB_A1)]

    act._arm_all = _arm_all

    with caplog.at_level(logging.ERROR):
        result = await act._list_active_arm_jit_roles()

    assert call_count == 2, "expected exactly one retry"
    assert len(result) == 1
    assert not any(r.levelno >= logging.ERROR for r in caplog.records)


async def test_active_arm_500_persistent_logs_error_and_continues(caplog):
    """Both the first call and the retry return 500 → LOG.error with the canonical
    message, no crash, and the subscription is skipped (empty result)."""
    act = _activator()
    act._list_subscriptions = AsyncMock(return_value=[_SUB_A1])

    async def _arm_all(url: str, params=None):
        raise _http500(url)

    act._arm_all = _arm_all

    with caplog.at_level(logging.ERROR):
        result = await act._list_active_arm_jit_roles()

    assert result == [], "persistent 500 should skip the sub, not crash"
    error_msgs = [r.message for r in caplog.records if r.levelno >= logging.ERROR]
    assert any("ARM HTTP" in m and "500" in m and _SUB_A1 in m for m in error_msgs), (
        f"Expected 'ARM HTTP 500 on sub {_SUB_A1}' in error log; got: {error_msgs}"
    )
    # The tenant_id must appear in the log so the operator sees which token was used.
    assert any(_TENANT_A in m for m in error_msgs)


async def test_active_arm_500_error_contains_tenant_id(caplog):
    """The LOG.error line includes (tenant {tenant_id}) as required by item 4."""
    act = _activator(tenant_id=_TENANT_A)
    act._list_subscriptions = AsyncMock(return_value=[_SUB_A1])

    async def _arm_all(url: str, params=None):
        raise _http500(url)

    act._arm_all = _arm_all

    with caplog.at_level(logging.ERROR):
        await act._list_active_arm_jit_roles()

    assert any(_TENANT_A in r.message for r in caplog.records if r.levelno >= logging.ERROR)


async def test_active_arm_non_500_http_error_warns_not_errors(caplog):
    """A 403 (no ARM app for this tenant) stays WARNING — it is a graceful skip,
    not a real error. This guards against accidentally promoting 403 to ERROR."""
    act = _activator()
    act._list_subscriptions = AsyncMock(return_value=[_SUB_A1])

    async def _arm_all(url: str, params=None):
        raise _http403(url)

    act._arm_all = _arm_all

    with caplog.at_level(logging.DEBUG):
        result = await act._list_active_arm_jit_roles()

    assert result == []
    assert not any(r.levelno >= logging.ERROR for r in caplog.records), (
        "403 should not produce an ERROR log"
    )
    assert any(r.levelno == logging.WARNING for r in caplog.records)


async def test_active_arm_500_only_on_one_sub_other_subs_still_collected(caplog):
    """A persistent 500 on sub-b does not block collection from sub-a."""
    act = _activator()
    act._list_subscriptions = AsyncMock(return_value=[_SUB_A1, _SUB_B1])

    async def _arm_all(url: str, params=None):
        if _SUB_B1 in url:
            raise _http500(url)
        return [_assignment_instance(_SUB_A1)]

    act._arm_all = _arm_all

    with caplog.at_level(logging.ERROR):
        result = await act._list_active_arm_jit_roles()

    # sub-a's role collected; sub-b errored and skipped
    assert len(result) == 1
    props = result[0][1]["properties"]
    assert _SUB_A1 in props.get("scope", "")
