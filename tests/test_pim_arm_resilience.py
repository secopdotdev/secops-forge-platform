"""Resilience + non-vacuity for ARM eligible-role enumeration via the SINGLE
tenant-root ``asTarget()`` query.

``_eligible_arm`` was switched from a per-subscription fan-out (``GET /subscriptions``
→ per-sub ``roleEligibilityScheduleInstances?asTarget()``) to ONE query at the
tenant root scope ``"/"``:

    GET {ARM_BASE}//providers/Microsoft.Authorization/
        roleEligibilityScheduleInstances?api-version=...&$filter=asTarget()

Root scope ``"/"`` → empty scope segment → the path is ``<ARM_BASE>//providers/...``
(the double slash is load-bearing — it is what makes the query tenant-root rather
than subscription-scoped). The root query returns ALL eligible role instances across
every subscription / management group / resource group for the caller, including
PIM-eligible-but-not-ACTIVE subscriptions that ``GET /subscriptions`` never lists —
which the old per-sub fan-out missed entirely (a per-subscription fan-out can return only
a fraction of the eligible ARM roles).

Contract under the single-call model:
* Success → roles enumerate; ``arm_error`` is ``None``.
* ANY failure of the single call (HTTPStatusError or timeout/network) → ``arm_error``
  is set, the method returns ``[]``, and it NEVER crashes. There is no per-sub
  "partial failure" any more, so ``arm_incomplete`` stays ``None``.

The first test below is the NON-VACUOUS guard for the behavioral change itself: it
captures the URL handed to ``_arm_all`` and asserts it is the root double-slash form
with ``$filter=asTarget()``. Without it, a regression back to the per-sub URL would
go undetected (every other stub returns its list regardless of URL).
"""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx

from shared.pim_engine import ARM_BASE, ARM_VER, WebPIMActivator

_READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
_OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"


def _eligible_instance(scope: str, guid: str, name: str) -> dict:
    """Minimal ARM roleEligibilityScheduleInstances item carrying its own scope."""
    return {"properties": {
        "roleDefinitionId": (
            f"{scope}/providers/Microsoft.Authorization/roleDefinitions/{guid}"
        ),
        "scope": scope,
        "expandedProperties": {"roleDefinition": {"displayName": name}},
    }}


def _activator() -> WebPIMActivator:
    act = WebPIMActivator(credential=MagicMock(), justification="t",
                          client=MagicMock(), dry_run=True)
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(return_value="arm-token")
    act._arm_max_hours = AsyncMock(return_value=8.0)
    return act


_EXPECTED_ROOT_URL = (
    f"{ARM_BASE}//providers/Microsoft.Authorization/roleEligibilityScheduleInstances"
)


async def test_eligible_arm_queries_tenant_root_scope():
    """NON-VACUOUS behavioral guard: ``_eligible_arm`` issues exactly the single
    tenant-root double-slash query with ``$filter=asTarget()`` — NOT a per-sub URL.

    If the code regressed to the old per-subscription URL
    (``.../subscriptions/<id>/providers/...``) this assertion fails (RED): the
    captured URL would no longer equal the root double-slash form.
    """
    act = _activator()
    captured: list[tuple[str, dict | None]] = []

    async def _arm_all(url: str, params=None):
        captured.append((url, params))
        return [_eligible_instance("/subscriptions/sub-ok", _READER, "Reader")]

    act._arm_all = _arm_all
    roles = await act._eligible_arm()

    # Exactly one ARM call — no per-subscription fan-out.
    assert len(captured) == 1, f"expected a single root query, got {len(captured)} calls"
    url, params = captured[0]
    assert url == _EXPECTED_ROOT_URL, (
        f"_eligible_arm must query the tenant-root double-slash scope, got: {url}"
    )
    # The double slash (root scope) must be present and there must be no per-sub seg.
    assert "//providers/" in url
    assert "/subscriptions/" not in url
    assert params == {"api-version": ARM_VER, "$filter": "asTarget()"}
    # The role still enumerates off the returned instance.
    assert [r["display_name"] for r in roles] == ["Reader"]
    assert act.arm_error is None
    assert act.arm_incomplete is None


async def test_eligible_arm_success_returns_roles_no_error():
    """Happy path: the single root query returns instances across subs → all
    enumerate, ``arm_error``/``arm_incomplete`` stay None."""
    act = _activator()

    async def _arm_all(url: str, params=None):
        # One sub-scoped Reader + one MG-scoped Owner, all from the single call.
        return [
            _eligible_instance("/subscriptions/sub-a", _READER, "Reader"),
            _eligible_instance(
                "/providers/Microsoft.Management/managementGroups/mg", _OWNER, "Owner"
            ),
        ]

    act._arm_all = _arm_all
    roles = await act._eligible_arm()
    assert sorted(r["display_name"] for r in roles) == ["Owner", "Reader"]
    assert act.arm_error is None
    assert act.arm_incomplete is None


async def test_eligible_arm_http_status_error_sets_arm_error_no_crash():
    """Under a single call there is no 'other subscription' to fall back to: an
    HTTPStatusError on the root query means ARM roles are unavailable → ``arm_error``
    is set, ``[]`` is returned, and the method does NOT crash."""
    act = _activator()

    async def _arm_all(url: str, params=None):
        req = httpx.Request("GET", url)
        resp = httpx.Response(403, request=req)
        raise httpx.HTTPStatusError("forbidden", request=req, response=resp)

    act._arm_all = _arm_all
    roles = await act._eligible_arm()
    assert roles == []
    assert act.arm_error is not None
    assert "403" in act.arm_error
    # No per-sub partial-failure concept under the single call.
    assert act.arm_incomplete is None


async def test_eligible_arm_timeout_sets_arm_error_no_crash():
    """A read timeout on the single root query degrades to ``arm_error`` (not a
    crash, not a silent empty success)."""
    act = _activator()

    async def _arm_all(url: str, params=None):
        raise httpx.ReadTimeout("simulated slow ARM")

    act._arm_all = _arm_all
    roles = await act._eligible_arm()
    assert roles == []
    assert act.arm_error is not None
    assert act.arm_incomplete is None
