"""Tests for deferred ARM max-hours + TTL-cache eligible enumeration.

AC#1 — ``_eligible_arm(defer_max_hours=True)``:
  - Returns every ARM role WITHOUT calling ``_arm_max_hours`` per-role.
  - Each role dict carries ``max_duration_hours=None`` and ``max_deferred=True``.
  - Default ``defer_max_hours=False`` preserves current behaviour (per-role lookups run).

AC#2 — Activation cap with deferred max:
  - When a role has ``max_deferred=True``, ``_activate_set`` fetches the true max
    from the engine (``act._arm_max_hours``) BEFORE capping, never activates at None.

AC#3 — TTL cache on ``GET /api/pim/eligible``:
  - Two calls within TTL → enumeration runs once.
  - After TTL expiry → re-enumerates.
  - ``?fresh=1`` bypasses the cache unconditionally.

AC#4 (PIM-01) — ``list_eligible(planes=("entra","arm"))`` runs the Entra and ARM
  enumeration paths CONCURRENTLY, not sequentially, when both planes are requested.
"""
from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

import api.pim as pim_mod
from server import app
from shared.pim_engine import WebPIMActivator


# ---------------------------------------------------------------------------
# Helpers shared across AC#1 tests
# ---------------------------------------------------------------------------

def _eligible_instance(sub_id: str, guid: str, name: str) -> dict:
    """Minimal ARM roleEligibilityScheduleInstances item."""
    return {
        "properties": {
            "roleDefinitionId": (
                f"/subscriptions/{sub_id}/providers/"
                f"Microsoft.Authorization/roleDefinitions/{guid}"
            ),
            "scope": f"/subscriptions/{sub_id}",
            "expandedProperties": {"roleDefinition": {"displayName": name}},
        }
    }


_READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"


def _make_activator() -> WebPIMActivator:
    """Build a minimally-stubbed WebPIMActivator for engine-level tests."""
    act = WebPIMActivator(
        credential=MagicMock(),
        justification="t",
        client=MagicMock(),
        dry_run=True,
    )
    act._token_provider = MagicMock()
    act._token_provider.get_token = AsyncMock(return_value="arm-token")
    act._list_subscriptions = AsyncMock(return_value=["sub-1"])
    act._arm_all = AsyncMock(
        return_value=[_eligible_instance("sub-1", _READER, "Reader")]
    )
    act._arm_max_hours = AsyncMock(return_value=4.0)
    return act


# ---------------------------------------------------------------------------
# AC#1 — deferred max-hours flag
# ---------------------------------------------------------------------------

async def test_eligible_arm_defer_skips_per_role_policy_fetch():
    """With defer_max_hours=True: roles returned, _arm_max_hours never awaited."""
    act = _make_activator()
    roles = await act._eligible_arm(defer_max_hours=True)

    # (a) at least one role returned
    assert len(roles) == 1
    r = roles[0]
    # (b) deferred markers present
    assert r["max_duration_hours"] is None
    assert r["max_deferred"] is True
    # (c) per-role policy fetch skipped
    act._arm_max_hours.assert_not_awaited()


async def test_eligible_arm_defer_false_calls_per_role_policy():
    """With defer_max_hours=False (default): _arm_max_hours IS called for the role."""
    act = _make_activator()
    roles = await act._eligible_arm(defer_max_hours=False)

    assert len(roles) == 1
    r = roles[0]
    assert r["max_duration_hours"] == 4.0
    assert r.get("max_deferred") is not True
    # per-role fetch ran
    act._arm_max_hours.assert_awaited()


async def test_eligible_arm_default_preserves_current_behaviour():
    """Calling _eligible_arm() with no kwarg is identical to defer_max_hours=False."""
    act = _make_activator()
    roles = await act._eligible_arm()

    assert roles[0]["max_duration_hours"] == 4.0
    act._arm_max_hours.assert_awaited()


async def test_eligible_arm_defer_role_dict_shape():
    """Deferred roles have the same required keys as non-deferred rows."""
    required = {
        "plane", "role_definition_id", "scope", "scope_label",
        "display_name", "eligibility_end", "max_duration_hours",
    }
    act = _make_activator()
    roles = await act._eligible_arm(defer_max_hours=True)
    for r in roles:
        missing = required - r.keys()
        assert not missing, f"Deferred role missing keys: {missing}"


# ---------------------------------------------------------------------------
# AC#2 — activation cap fetches deferred max at activation time
# ---------------------------------------------------------------------------

def _fake_deferred_arm_role() -> dict:
    """An ARM role dict as it would arrive from _eligible_arm(defer_max_hours=True)."""
    return {
        "plane": "arm",
        "role_definition_id": f"/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/{_READER}",
        "display_name": "Reader",
        "scope": "/subscriptions/sub-1",
        "scope_label": "Subscription (name not read)",
        "max_duration_hours": None,
        "max_deferred": True,
        "eligibility_end": None,
        "id": f"arm|/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/{_READER}|/subscriptions/sub-1",
        "match_key": f"arm|{_READER}|/subscriptions/sub-1",
        "ir": False,
        "excluded": False,
    }


async def test_activate_set_fetches_deferred_max_for_arm_role(tmp_path, monkeypatch):
    """When a role's max_duration_hours is None/max_deferred, _activate_set fetches
    the real max from the engine before capping, never activates at None."""
    # Redirect settings to temp path
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: tmp_path / "s.json")
    for var in ("PIM_IR_ROLES", "PIM_EXCLUDED_ROLES",
                "PIM_DEFAULT_DURATION_HOURS", "PIM_IR_DURATION_HOURS"):
        monkeypatch.delenv(var, raising=False)

    deferred_role = _fake_deferred_arm_role()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.list_eligible = AsyncMock(return_value=[deferred_role])
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    # engine returns 6.0h for this role's true policy max
    fake_act._arm_max_hours = AsyncMock(return_value=6.0)

    role_id = deferred_role["id"]

    def _select(eligible):
        return [(r, None) for r in eligible if r["id"] == role_id]

    with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
        with patch.object(pim_mod, "make_client") as mc:
            mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
            mc.return_value.__aexit__ = AsyncMock(return_value=False)
            await pim_mod._activate_set(
                "test justification",
                _select,
                confirm=True,
                duration_hours=None,
            )

    # _arm_max_hours must have been called to resolve the deferred max
    fake_act._arm_max_hours.assert_awaited_once()
    # activate_one must be called with the resolved max (6.0), NOT None
    args = fake_act.activate_one.await_args.args
    assert args[3] == 6.0, f"Expected 6.0 (resolved max), got {args[3]}"


# ---------------------------------------------------------------------------
# AC#3 — TTL cache on GET /eligible
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_eligible_cache(tmp_path):
    """Clear the module-level TTL + disk caches before and after each test."""
    pim_mod._ELIGIBLE_CACHE.clear()
    pim_mod._REFRESH_IN_PROGRESS.clear()
    orig_path = pim_mod._DISK_CACHE_PATH
    pim_mod._DISK_CACHE_PATH = tmp_path / "pim-eligible-cache.json"
    yield
    pim_mod._ELIGIBLE_CACHE.clear()
    pim_mod._REFRESH_IN_PROGRESS.clear()
    pim_mod._DISK_CACHE_PATH = orig_path


@pytest.fixture()
def _tmp_settings(tmp_path, monkeypatch):
    """Redirect PIM settings to a tmp dir so tests don't share disk state."""
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: tmp_path / "s.json")
    for var in ("PIM_IR_ROLES", "PIM_EXCLUDED_ROLES",
                "PIM_DEFAULT_DURATION_HOURS", "PIM_IR_DURATION_HOURS"):
        monkeypatch.delenv(var, raising=False)


def _fake_eligible_roles():
    return [
        {
            "plane": "entra",
            "role_definition_id": "rdef-secrdr",
            "display_name": "Security Reader",
            "scope": "/",
            "scope_label": "Directory",
            "max_duration_hours": 8.0,
            "eligibility_end": None,
        }
    ]


def _make_fake_act(call_counter: list[int]):
    """Return a fake activator whose list_eligible increments call_counter."""
    act = MagicMock()
    act.arm_error = None
    act.arm_incomplete = None
    act.me = {"userPrincipalName": "user@example.com"}

    async def _list_eligible(*, defer_max_hours: bool = False):
        call_counter.append(1)
        return _fake_eligible_roles()

    act.list_eligible = _list_eligible
    return act


@pytest.fixture()
async def http_client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def test_second_call_within_ttl_uses_cache(http_client, _tmp_settings, monkeypatch):
    """Two /eligible calls within the TTL window → list_eligible called once."""
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")
    call_counter: list[int] = []
    fake = _make_fake_act(call_counter)

    with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake)):
        r1 = await http_client.get("/api/pim/eligible")
        r2 = await http_client.get("/api/pim/eligible")

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert len(call_counter) == 1, (
        f"Expected 1 enumeration, got {len(call_counter)} (cache miss on second call)"
    )


async def test_expired_cache_re_enumerates(http_client, _tmp_settings, monkeypatch):
    """After TTL expiry the cache is stale and re-enumeration runs."""
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")
    call_counter: list[int] = []
    fake = _make_fake_act(call_counter)

    # Pre-populate the cache with an already-expired entry
    expired_ts = datetime.now(timezone.utc) - timedelta(seconds=400)
    pim_mod._ELIGIBLE_CACHE["user@example.com:organizations:all"] = (
        expired_ts, _fake_eligible_roles(), None, None, []
    )

    with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake)):
        r = await http_client.get("/api/pim/eligible")

    assert r.status_code == 200
    assert len(call_counter) == 1, "Expected re-enumeration after TTL expiry"


async def test_fresh_param_bypasses_cache(http_client, _tmp_settings, monkeypatch):
    """?fresh=1 skips the cache and forces re-enumeration, even within TTL."""
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")
    call_counter: list[int] = []
    fake = _make_fake_act(call_counter)

    # Pre-populate the cache with a fresh (non-expired) entry
    now = datetime.now(timezone.utc)
    pim_mod._ELIGIBLE_CACHE["user@example.com:organizations:all"] = (
        now, _fake_eligible_roles(), None, None, []
    )

    with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake)):
        r = await http_client.get("/api/pim/eligible?fresh=1")

    assert r.status_code == 200
    assert len(call_counter) == 1, "Expected re-enumeration when ?fresh=1"
    # Cache should now be updated with the new entry
    assert "user@example.com:organizations:all" in pim_mod._ELIGIBLE_CACHE


async def test_cache_timestamps_are_timezone_aware(http_client, _tmp_settings, monkeypatch):
    """All cache timestamps must be timezone-aware UTC (never naive datetimes)."""
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")
    call_counter: list[int] = []
    fake = _make_fake_act(call_counter)

    with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake)):
        await http_client.get("/api/pim/eligible")

    # Inspect the stored timestamp
    for _key, (ts, *_rest) in pim_mod._ELIGIBLE_CACHE.items():
        assert ts.tzinfo is not None, "Cache timestamp must be timezone-aware UTC"
        assert ts.tzinfo == timezone.utc or ts.utcoffset().total_seconds() == 0


async def test_arm_error_result_is_cached_in_memory_only(http_client, _tmp_settings, monkeypatch):
    """An arm_error result is memoised in memory by the gate (a second call inside 900 s does not
    re-enumerate) but is NEVER written to disk or to the role cache, so it cannot outlive the process
    or be served as a healthy role list; sign-in, reset and ``?fresh=1`` drop it (tests/test_pim_cadence.py).
    """
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")
    calls: list[int] = []
    act = MagicMock()
    act.arm_error = "ARM token unavailable — sign in to grant ARM access"
    act.arm_incomplete = None
    act.me = {"userPrincipalName": "user@example.com"}

    async def _list_eligible(*, defer_max_hours: bool = False):
        calls.append(1)
        return _fake_eligible_roles()

    act.list_eligible = _list_eligible

    with patch.object(pim_mod, "_activator", AsyncMock(return_value=act)):
        r = await http_client.get("/api/pim/eligible")
        r2 = await http_client.get("/api/pim/eligible")

    assert r.status_code == 200 and r.json()["arm_available"] is False
    assert r2.json()["arm_available"] is False and len(calls) == 1, "second call inside 900 s re-enumerated"
    st = pim_mod.GATE.state("pim:enum:user@example.com:organizations:all")
    assert st["known"] is True and st["ok"] is False  # memoised under the gate, as a failure
    assert not pim_mod._ELIGIBLE_CACHE, "arm_error leaked into the role cache"
    assert not pim_mod._DISK_CACHE_PATH.exists(), "arm_error was written to disk"


# ---------------------------------------------------------------------------
# AC#4 (PIM-01) — Entra + ARM enumeration run concurrently, not sequentially
# ---------------------------------------------------------------------------

async def test_list_eligible_runs_entra_and_arm_concurrently():
    """Both planes requested: total elapsed time is ~max(entra, arm), not their
    sum -- proves the two enumeration paths overlap instead of running serially."""
    act = _make_activator()
    delay = 0.05

    async def _slow_entra():
        await asyncio.sleep(delay)
        return [{"plane": "entra", "role_definition_id": "r1", "display_name": "R1",
                  "scope": "/", "scope_label": "Directory",
                  "max_duration_hours": 8.0, "eligibility_end": None}]

    async def _slow_arm(*, defer_max_hours=False):
        await asyncio.sleep(delay)
        return [{"plane": "arm", "role_definition_id": "r2", "display_name": "R2",
                  "scope": "/subscriptions/sub-1", "scope_label": "Subscription sub-1",
                  "max_duration_hours": 4.0, "eligibility_end": None}]

    act._eligible_entra = _slow_entra
    act._eligible_arm = _slow_arm

    loop = asyncio.get_event_loop()
    start = loop.time()
    roles = await act.list_eligible(planes=("entra", "arm"))
    elapsed = loop.time() - start

    assert {r["plane"] for r in roles} == {"entra", "arm"}
    # Sequential would take ~2*delay; concurrent takes ~1*delay. Use a
    # generous threshold (1.5x) to absorb scheduler jitter without letting a
    # regression to sequential execution (~2x) pass.
    assert elapsed < delay * 1.5, (
        f"list_eligible took {elapsed:.3f}s for two {delay}s calls -- "
        "expected concurrent execution (~1x delay), got ~sequential (~2x delay)"
    )


async def test_list_eligible_entra_failure_is_fast_not_gated_on_slow_arm():
    """A fast Entra failure must propagate immediately, not wait for a slow
    concurrent ARM call to finish first (adversarial-review fix, 2026-07-03).

    An earlier version used asyncio.gather(..., return_exceptions=True) for
    both planes, which does not return until BOTH complete -- so a quick
    Entra 403 was held back for however long ARM took (up to the measured
    317.8s worst case this whole enumeration path exists to cut down)."""
    act = _make_activator()
    entra_delay = 0.01
    arm_delay = 0.3  # deliberately much slower than entra_delay

    async def _fast_failing_entra():
        await asyncio.sleep(entra_delay)
        raise RuntimeError("simulated fast Entra 403 PermissionScopeNotGranted")

    async def _slow_arm(*, defer_max_hours=False):
        await asyncio.sleep(arm_delay)
        return [{"plane": "arm", "role_definition_id": "r2", "display_name": "R2",
                  "scope": "/subscriptions/sub-1", "scope_label": "Subscription sub-1",
                  "max_duration_hours": 4.0, "eligibility_end": None}]

    act._eligible_entra = _fast_failing_entra
    act._eligible_arm = _slow_arm

    loop = asyncio.get_event_loop()
    start = loop.time()
    with pytest.raises(RuntimeError, match="simulated fast Entra 403"):
        await act.list_eligible(planes=("entra", "arm"))
    elapsed = loop.time() - start

    # Generous threshold: well under arm_delay proves we did NOT wait for ARM.
    assert elapsed < arm_delay / 2, (
        f"list_eligible took {elapsed:.3f}s to raise the Entra failure -- "
        f"expected fail-fast (~{entra_delay}s), got gated on the slow ARM call "
        f"(~{arm_delay}s), a regression to gather(..., return_exceptions=True) semantics"
    )


async def test_list_eligible_single_plane_still_skips_the_other_entirely():
    """Single-plane requests (entra-only / arm-only) never touch the gather path
    and never call the other plane's enumeration method at all."""
    act = _make_activator()
    act._eligible_entra = AsyncMock(return_value=[])
    act._eligible_arm = AsyncMock(return_value=[])

    await act.list_eligible(planes=("entra",))
    act._eligible_entra.assert_awaited_once()
    act._eligible_arm.assert_not_awaited()

    act._eligible_entra.reset_mock()
    act._eligible_arm.reset_mock()

    await act.list_eligible(planes=("arm",))
    act._eligible_arm.assert_awaited_once()
    act._eligible_entra.assert_not_awaited()


async def test_list_eligible_entra_exception_still_propagates_with_both_planes():
    """A non-403 exception from _eligible_entra still propagates out of
    list_eligible unchanged when run concurrently with ARM."""
    act = _make_activator()

    async def _boom():
        raise RuntimeError("entra enumeration failed")

    async def _fast_arm(*, defer_max_hours=False):
        return []

    act._eligible_entra = _boom
    act._eligible_arm = _fast_arm

    with pytest.raises(RuntimeError, match="entra enumeration failed"):
        await act.list_eligible(planes=("entra", "arm"))
