"""Regression tests: POST /api/pim/activate times out and NOTHING
activates, on both the Entra and ARM planes.

Two independent amplifiers inside api/pim.py::_activate_set(), each visible with a
large eligible set (dozens of ARM roles, every one carrying
``max_deferred=True``):

1. `_resolve_max_hours()` was called inline in the per-role activation loop. Each
   deferred ARM role costs TWO sequential ARM round-trips (policy-assignment list
   + policy GET) -- several seconds per role. Dozens of roles therefore burn minutes
   *before the first activation POST is ever sent*. The FORGE client aborts the STAGE (dry-run)
   call at 300 s, `pimStageThenSubmit()`'s `onConfirm` never fires, and so nothing
   is ever submitted to Azure -- which is exactly why the operator sees "timeout,
   and no role activated" rather than a partial activation.

2. `_top_up()` discarded its enumeration instead of caching it. A STAGE that had to
   enumerate paid the full (2-3 min) multi-tenant cost, threw the result away, and
   the live SUBMIT that followed re-enumerated from scratch -- two full enumeration
   costs inside one operator action.

Fix 1 pre-resolves the deferred ARM policy maxes concurrently, bounded by
`PIM_ARM_POLICY_CONCURRENCY` (default 8). These are read-only GETs on the ARM
audience (`_a_headers()`); unlike the Graph path they never mutate the activator's
`_active_graph_scope` probe state, so overlapping them is safe. The bound is
load-bearing: unbounded concurrent ARM GETs invite 429s whose retry/backoff would
erase the win.

Fix 2 persists each `_top_up()` enumeration under the same cache key `/eligible`
uses, so the SUBMIT reuses the STAGE's work.

Hermetic: mocks _resolve_session/_activator/make_client exactly like the sibling
test_pim_gap015_arm_cache.py regressions. No network.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import api.pim as pim_mod

pytestmark = pytest.mark.asyncio

_TENANT_IDS = ["organizations"]
_USERNAME = "user@example.com"


@pytest.fixture(autouse=True)
def _tmp_pim_state(tmp_path, monkeypatch):
    """Redirect the PIM settings file + disk cache to tmp paths; clear the
    in-memory eligible cache around each test (mirrors test_pim_gap015_arm_cache.py,
    duplicated so this module stays independently runnable)."""
    path = tmp_path / "pim-settings.json"
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: path)
    monkeypatch.setattr(pim_mod, "_DISK_CACHE_PATH", tmp_path / "pim-eligible-cache.json")
    for var in ("PIM_IR_ROLES", "PIM_EXCLUDED_ROLES",
                "PIM_DEFAULT_DURATION_HOURS", "PIM_IR_DURATION_HOURS",
                "PIM_REQUEST_ENTRA", "PIM_REQUEST_ARM"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")
    pim_mod._ELIGIBLE_CACHE.clear()
    yield
    pim_mod._ELIGIBLE_CACHE.clear()


def _deferred_arm_role(n: int) -> dict:
    """An ARM role as `/eligible` enumerates it with defer_max_hours=True: the
    policy max is unresolved (None) and flagged for lazy resolution."""
    scope = f"/subscriptions/sub-{n:04d}"
    rid = f"rdef-{n:04d}"
    return {
        "plane": "arm",
        "role_definition_id": rid,
        "display_name": f"ARM Role {n}",
        "scope": scope,
        "scope_label": "Subscription",
        "max_duration_hours": None,
        "max_deferred": True,
        "eligibility_end": None,
        "id": f"arm|{rid}|{scope}",
        "match_key": f"arm|{rid}|{scope}",
        "ir": False, "excluded": False,
        "tenant_id": None, "tenant_name": None,
    }


def _select_all(eligible):
    """Activate every eligible role at its policy max (mirrors pimActivateMax)."""
    return [(role, None) for role in eligible]


def _seed_arm_cache(roles: list[dict]) -> None:
    arm_key = pim_mod._aggregate_cache_key(_USERNAME, _TENANT_IDS, ("arm",))
    entra_key = pim_mod._aggregate_cache_key(_USERNAME, _TENANT_IDS, ("entra",))
    now = datetime.now(timezone.utc)
    pim_mod._ELIGIBLE_CACHE[arm_key] = (now, [dict(r) for r in roles], None, None, [])
    pim_mod._ELIGIBLE_CACHE[entra_key] = (now, [], None, None, [])


async def test_deferred_arm_policy_maxes_resolve_concurrently_and_bounded(monkeypatch):
    """The 37 deferred ARM policy GETs must overlap (not run one-at-a-time), and
    must never exceed PIM_ARM_POLICY_CONCURRENCY in flight at once.

    Pre-fix this ran strictly sequentially -- peak in-flight would be 1 -- which is
    the ~250 s that blew the client's 300 s STAGE budget.
    """
    monkeypatch.setenv("PIM_ARM_POLICY_CONCURRENCY", "8")
    roles = [_deferred_arm_role(n) for n in range(37)]
    _seed_arm_cache(roles)

    in_flight = 0
    peak = 0

    async def _slow_arm_max_hours(_scope, _rid):
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        try:
            await asyncio.sleep(0.01)  # stand in for the 2 real ARM round-trips
            return 8.0
        finally:
            in_flight -= 1

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.list_eligible = AsyncMock(side_effect=AssertionError("Should not re-enumerate"))
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(side_effect=_slow_arm_max_hours)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _select_all, confirm=True, duration_hours=None
                )

    assert len(result["results"]) == 37
    assert all(r["status"] == "activated" for r in result["results"]), result["results"]
    # Every deferred role's max was resolved exactly once.
    assert fake_act._arm_max_hours.await_count == 37
    # Overlapped (the whole point) ...
    assert peak > 1, f"ARM policy GETs still serialized (peak in-flight={peak})"
    # ... but never beyond the configured bound (429 protection).
    assert peak <= 8, f"exceeded PIM_ARM_POLICY_CONCURRENCY (peak in-flight={peak})"


async def test_arm_policy_concurrency_bound_is_honoured(monkeypatch):
    """A tightened bound is respected exactly -- the semaphore, not chance, caps it."""
    monkeypatch.setenv("PIM_ARM_POLICY_CONCURRENCY", "2")
    roles = [_deferred_arm_role(n) for n in range(10)]
    _seed_arm_cache(roles)

    in_flight = 0
    peak = 0

    async def _slow_arm_max_hours(_scope, _rid):
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        try:
            await asyncio.sleep(0.01)
            return 4.0
        finally:
            in_flight -= 1

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(side_effect=_slow_arm_max_hours)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                await pim_mod._activate_set(
                    "test", _select_all, confirm=True, duration_hours=None
                )

    # Both halves matter: `peak <= 2` alone would also pass against a fully
    # SEQUENTIAL (regressed) prefetch, where peak is 1. Assert overlap happened.
    assert peak > 1, f"ARM policy GETs serialized (peak in-flight={peak})"
    assert peak <= 2, f"semaphore bound not honoured (peak in-flight={peak})"


async def test_prefetch_builds_one_activator_per_tenant_without_racing():
    """The prefetch's own safety argument: `_act_for()` is a lazy read-modify-write
    on `act_cache`, so activators must be built SERIALLY per tenant before the
    gather. With roles spread across two tenants, each tenant's activator must be
    constructed exactly once even though the policy GETs then run concurrently.

    A regression that moved `_act_for()` inside the gathered coroutine would build
    a tenant's activator more than once (and race on act_cache).
    """
    roles = []
    for n, tid in enumerate(["tenant-a", "tenant-b", "tenant-a", "tenant-b"]):
        r = _deferred_arm_role(n)
        r["tenant_id"] = tid
        roles.append(r)
    _seed_arm_cache(roles)

    build_calls: list[str] = []
    concurrent_builds = 0
    peak_builds = 0

    def _make_act():
        act = MagicMock()
        act.arm_error = None
        act.arm_incomplete = None
        act.activate_one = AsyncMock(return_value={"status": "activated"})

        async def _max_hours(_scope, _rid):
            await asyncio.sleep(0.01)
            return 4.0

        act._arm_max_hours = AsyncMock(side_effect=_max_hours)
        return act

    async def _fake_activator(_client, *, justification, dry_run, tenant_id, app, username):
        nonlocal concurrent_builds, peak_builds
        concurrent_builds += 1
        peak_builds = max(peak_builds, concurrent_builds)
        try:
            build_calls.append(tenant_id)
            await asyncio.sleep(0.01)  # widen any race window
            return _make_act()
        finally:
            concurrent_builds -= 1

    fake_app = MagicMock()

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, MagicMock(), _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", _fake_activator):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _select_all, confirm=True, duration_hours=None
                )

    # Exactly one activator per distinct tenant -- 4 roles, 2 tenants, 2 builds.
    assert sorted(build_calls) == ["tenant-a", "tenant-b"], build_calls
    # And they were built serially, never overlapping.
    assert peak_builds == 1, f"activators built concurrently (peak={peak_builds})"
    assert all(r["status"] == "activated" for r in result["results"]), result["results"]


async def test_prefetch_never_mutates_the_shared_eligible_cache():
    """The prefetch must resolve into a CALL-LOCAL map, never write back onto the
    role dicts -- those dicts are the very objects held by `_ELIGIBLE_CACHE`
    (`eligible` is a shallow copy of the cached list).

    This is a least-privilege guard, not just tidiness. `_arm_max_hours()` does NOT
    raise on a failed policy GET: it logs and returns a conservative 8.0h DEFAULT.
    So a write-back cannot tell a real 8h max from a defaulted one, and would cache
    8.0h for a role whose true policy max is lower -- making `_cap_hours()` request
    more elevation time than policy allows on every later call inside the TTL.

    Uses the real (non-raising) engine contract: return 8.0, don't throw.
    """
    roles = [_deferred_arm_role(0)]
    _seed_arm_cache(roles)
    arm_key = pim_mod._aggregate_cache_key(_USERNAME, _TENANT_IDS, ("arm",))
    cached_role = pim_mod._ELIGIBLE_CACHE[arm_key][1][0]
    assert cached_role["max_duration_hours"] is None  # precondition

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    # Mirrors the real engine: silently returns the 8.0h default, never raises.
    fake_act._arm_max_hours = AsyncMock(return_value=8.0)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _select_all, confirm=True, duration_hours=None
                )

    assert result["results"][0]["status"] == "activated"
    assert cached_role["max_duration_hours"] is None, (
        "prefetch mutated the shared _ELIGIBLE_CACHE role dict"
    )


async def test_prefetched_max_is_used_by_the_loop_without_refetching():
    """A prefetched role's policy max feeds the activation cap from the call-local
    map -- the per-role loop must NOT issue a second ARM policy fetch for it."""
    roles = [_deferred_arm_role(0)]
    _seed_arm_cache(roles)

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(return_value=2.0)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                await pim_mod._activate_set(
                    "test", _select_all, confirm=True, duration_hours=None
                )

    # Fetched exactly once (in the prefetch), not twice.
    assert fake_act._arm_max_hours.await_count == 1
    # The real 2.0h max capped the activation, not the 8.0h default.
    assert fake_act.activate_one.await_args.args[3] == 2.0


async def test_prefetch_failure_falls_back_to_conservative_max_not_an_exception():
    """A failed ARM policy fetch must degrade to the 8.0 h conservative default and
    still activate -- never abort the whole activation set."""
    roles = [_deferred_arm_role(0)]
    _seed_arm_cache(roles)

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(side_effect=RuntimeError("ARM policy GET failed"))

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
            with patch.object(pim_mod, "make_client") as mc:
                mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                mc.return_value.__aexit__ = AsyncMock(return_value=False)
                result = await pim_mod._activate_set(
                    "test", _select_all, confirm=True, duration_hours=None
                )

    assert result["results"][0]["status"] == "activated", result["results"]
    # Capped against the 8.0 h fallback, never against None (which raised TypeError).
    assert fake_act.activate_one.await_args.args[3] == 8.0


async def test_top_up_caches_its_enumeration_so_submit_does_not_re_enumerate():
    """A STAGE that enumerates must leave the result in `_ELIGIBLE_CACHE`, so the
    SUBMIT that follows serves from cache instead of paying the enumeration twice.

    Pre-fix `_top_up()` dropped `_new` on the floor and the second call re-enumerated.
    """
    roles = [_deferred_arm_role(0)]
    enumerations = 0

    async def _fake_enumerate(_client, _app, _user, _tids, _names, *, defer_max_hours, planes):
        nonlocal enumerations
        enumerations += 1
        emitted = [dict(r) for r in roles] if "arm" in planes else []
        return emitted, None, None, {}

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.arm_error = None
    fake_act.arm_incomplete = None
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})
    fake_act._arm_max_hours = AsyncMock(return_value=8.0)

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_enumerate_tenants", _fake_enumerate):
            with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
                with patch.object(pim_mod, "make_client") as mc:
                    mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                    mc.return_value.__aexit__ = AsyncMock(return_value=False)
                    # STAGE (dry-run) -- cold cache, must enumerate once.
                    await pim_mod._activate_set(
                        "test", _select_all, confirm=False, duration_hours=None
                    )
                    assert enumerations == 1
                    # SUBMIT (live) -- must reuse the STAGE's cached enumeration.
                    result = await pim_mod._activate_set(
                        "test", _select_all, confirm=True, duration_hours=None
                    )

    assert enumerations == 1, (
        f"SUBMIT re-enumerated ({enumerations} total); _top_up() did not cache its result"
    )
    assert result["results"][0]["status"] == "activated", result["results"]


async def test_top_up_does_not_cache_an_arm_error_enumeration():
    """An arm_error enumeration is never cached -- otherwise a stale "no ARM roles"
    entry would block the post-consent re-enumeration. Mirrors list_eligible()'s guard.
    """
    enumerations = 0

    async def _fake_enumerate(_client, _app, _user, _tids, _names, *, defer_max_hours, planes):
        nonlocal enumerations
        enumerations += 1
        if "arm" in planes:
            return [], "ARM sign-in unavailable", None, {}
        return [], None, None, {}

    fake_app = MagicMock()
    fake_act = MagicMock()
    fake_act.activate_one = AsyncMock(return_value={"status": "activated"})

    async def _fake_resolve_session(_client, force=False):
        return fake_app, _USERNAME, fake_act, _TENANT_IDS, {}

    with patch.object(pim_mod, "_resolve_session", _fake_resolve_session):
        with patch.object(pim_mod, "_enumerate_tenants", _fake_enumerate):
            with patch.object(pim_mod, "_activator", AsyncMock(return_value=fake_act)):
                with patch.object(pim_mod, "make_client") as mc:
                    mc.return_value.__aenter__ = AsyncMock(return_value=MagicMock())
                    mc.return_value.__aexit__ = AsyncMock(return_value=False)
                    await pim_mod._activate_set(
                        "test", _select_all, confirm=False, duration_hours=None
                    )
                    await pim_mod._activate_set(
                        "test", _select_all, confirm=True, duration_hours=None
                    )

    # Both calls had to enumerate: the arm_error result was correctly not cached.
    assert enumerations == 2, f"an arm_error enumeration was cached (enumerations={enumerations})"
