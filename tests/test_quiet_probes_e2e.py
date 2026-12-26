"""S1/S2 end to end: three hours of browser polling against an expired grant (injected clock, real routes)."""
from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

import api.pim as pim
import shared.log_ring as lr
from shared import log_ring, probe_gate
from tests.test_pim_cadence import _BLIP, _NOTE, _ROLES, _status_apps, env, http  # noqa: F401 - fixtures reused

PLAN = "/api/pim/eligible?planes=arm"
EXPECTED = [0, 900, 2700, 6300, 9900]  # 15 min, then 30, 60, 60 min backoff
TICKS = range(0, 10800, 60)


@pytest.fixture
def poll(env, http, monkeypatch):  # noqa: F811
    """A poll rig whose three probes (ARM enum, /active, silent auth) all fail and record the clock of each REAL call."""
    ring = log_ring.RingBufferHandler()
    logging.getLogger().addHandler(ring)
    monkeypatch.setattr(probe_gate, "_ring", lambda: ring)  # the gate clears issues on THIS ring
    monkeypatch.setattr(lr.time, "monotonic", lambda: env.clk[0])
    rig = SimpleNamespace(env=env, http=http, ring=ring, times={"enum": [], "active": [], "auth": [], "session": []},
                          fresh_active=0)
    home, _apps = _status_apps(monkeypatch, ())
    rig.healthy = False
    home.acquire_token_silent_with_error.side_effect = (
        lambda *a, **k: rig.times["auth"].append(env.clk[0]) or ({"access_token": "t"} if rig.healthy else dict(_BLIP)))
    raw = pim.AuthError("invalid_grant: AADSTS70043: expired. Trace ID: 0a1b Correlation ID: 0a1c Timestamp: 2026-10-22 16:36:01Z")

    async def enum(*_a, **_k):
        env.enum += 1
        rig.times["enum"].append(env.clk[0])
        if rig.healthy:
            return [dict(r) for r in _ROLES], None, None, []
        pim.log_pim_failure("ARM eligible-role listing", raw)
        return [], pim.ARM_LEAD, None, [dict(n) for n in _NOTE]

    async def active(*_a, **_k):
        rig.times["active"].append(env.clk[0])
        return ([], []) if rig.healthy else ([], [dict(n) for n in _NOTE])

    real_discover = pim._discover_tenants

    async def discover(*a, **k):
        rig.times["session"].append(env.clk[0])
        return await real_discover(*a, **k)

    monkeypatch.setattr(pim, "_enumerate_tenants", enum)
    monkeypatch.setattr(pim, "_list_active_all_tenants", active)
    monkeypatch.setattr(pim, "_discover_tenants", discover)

    async def tick(t, *, fresh=False):
        env.clk[0] = float(t)
        urls = (PLAN, "/api/pim/active" + ("?fresh=1" if fresh else ""), "/api/pim/auth/status")
        return [await http.get(u) for u in urls]

    async def run(*, tabs=1, fresh_every=0, ticks=TICKS):
        for i, t in enumerate(ticks):
            fresh = bool(fresh_every) and i % fresh_every == 0
            rig.fresh_active += fresh
            await asyncio.gather(*[tick(t, fresh=fresh and n == 0) for n in range(tabs)])

    rig.tick, rig.run = tick, run
    yield rig
    logging.getLogger().removeHandler(ring)


def _arm_lines(rig):
    return [e["message"] for e in rig.ring.since(0) if "ARM" in e["message"]]


async def test_three_hour_poll_with_expired_grant_real_calls_at_exactly_0_900_2700_6300_9900(poll):
    await poll.run()
    assert poll.times["enum"] == poll.times["active"] == poll.times["auth"] == [float(t) for t in EXPECTED], poll.times


async def test_same_three_hour_poll_ring_has_exactly_two_arm_lines(poll):
    await poll.run()
    lines = _arm_lines(poll)
    assert len(lines) == 2, lines  # S1: the first line plus the one reminder, then silence to the 3 h mark
    assert not any(x in m for m in lines for x in ("AADSTS", "Trace ID", "Correlation ID", "Timestamp"))


async def test_healthy_session_with_failing_enum_still_yields_two_lines(poll):
    """F-M2: the session probe succeeds every 15 min; its success must not clear the ARM issue."""
    await poll.run()
    assert poll.env.gate.state("pim:session:organizations:cid-1")["known"] or poll.times["session"]
    assert len(poll.times["session"]) >= 12 and len(poll.times["enum"]) == len(EXPECTED)
    assert len(_arm_lines(poll)) == 2


def _bound(rig):
    for key, times in rig.times.items():
        assert len(times) <= 12, f"{key}: {len(times)} real calls in 3 h: {times}"


async def test_three_hour_poll_with_a_healthy_tenant_makes_at_most_12_real_calls_per_key(poll):
    poll.healthy = True
    await poll.run()
    _bound(poll)
    on_the_grid = {float(t) for t in range(0, 10800, 900)}  # never more often than 1 per 15 min (the wall-clock eligible cache may serve some)
    assert all(set(ts) <= on_the_grid and ts[0] == 0.0 for ts in poll.times.values() if ts), poll.times
    assert len(poll.times["session"]) == len(poll.times["auth"]) == len(poll.times["active"]) == 12


async def test_recovery_clears_the_issue_and_a_new_failure_speaks_again(poll):
    await poll.run(ticks=range(0, 900, 60))
    assert len(_arm_lines(poll)) == 1
    poll.healthy = True
    await poll.run(ticks=range(900, 1800, 60))  # the 900 s retries of all three keys succeed and clear the shared issue
    assert "pim-arm-signin-unavailable" not in poll.ring._issues, poll.ring._issues
    poll.healthy = False
    pim._ELIGIBLE_CACHE.clear()  # the role cache (memory + disk) is wall-clock: the injected clock cannot age it
    pim._DISK_CACHE_PATH.unlink(missing_ok=True)
    await poll.run(ticks=range(1800, 2700, 60))  # the next window (1800 s) fails again
    assert len(_arm_lines(poll)) == 2  # one line before recovery, a fresh first line after it
    assert poll.times["enum"] == [0.0, 900.0, 1800.0]


async def test_server_start_with_no_user_makes_zero_probe_calls(poll, monkeypatch):
    import server
    monkeypatch.setattr(pim, "has_cached_account", lambda: False)   # the rig above signs a user in; this test starts with none
    assert pim.has_cached_account() is False
    async with server._lifespan(server.app):
        await asyncio.gather(*list(pim._WARM_TASKS))  # the warm may run, but finds no cached user and probes nothing
    assert poll.env.discover == poll.env.enum == 0 and not any(poll.times.values())
    assert poll.env.gate._entries == {}


# --- attacks ------------------------------------------------------------------------------------

async def test_attack_a_gate_bypass_makes_the_call_count_tests_fail(poll, monkeypatch):
    class Bypass:
        def __getattr__(self, name):
            return getattr(poll.env.gate, name)

        async def call(self, key, fn, **_k):
            return await fn()

    monkeypatch.setattr(pim, "GATE", Bypass())
    poll.healthy = True
    await poll.run(ticks=range(0, 3600, 60))
    with pytest.raises(AssertionError):
        assert len(poll.times["active"]) <= 12 and len(poll.times["auth"]) <= 12
    assert len(poll.times["active"]) == len(poll.times["auth"]) == 60  # one real call per poll: what the gate prevents


async def test_attack_two_tabs_polling_concurrently_share_one_real_call_per_key(poll):
    await poll.run(tabs=2)
    assert poll.times["enum"] == poll.times["active"] == poll.times["auth"] == [float(t) for t in EXPECTED], poll.times
    assert len(_arm_lines(poll)) == 2


async def test_attack_fresh_1_in_the_loop_is_the_only_extra_active_calls_and_leaves_other_keys_alone(poll):
    await poll.run(fresh_every=10)  # every 10th tick (600 s) the operator override hits /active
    assert poll.fresh_active == 18
    assert len(poll.times["active"]) >= poll.fresh_active  # each override is a real, separately counted call
    assert poll.times["enum"] == poll.times["auth"] == [float(t) for t in EXPECTED], poll.times
    assert len(_arm_lines(poll)) == 2


# --- Quiet rule (one message per issue, at most one reminder, silent until a real success clears it) ----------

_ERRORS = {
    "5xx": "ARM enumeration failed: HTTP 503 Service Unavailable",
    "aadsts": "ARM enumeration failed: AADSTS700082 refresh token has expired due to inactivity",
    "arm-phrase": "ARM (Azure Resource Manager) sign-in unavailable (cause: interaction_required: AADSTS50076 mfa)",
}


@pytest.mark.parametrize("kind", sorted(_ERRORS))
async def test_b1_background_refresh_failing_for_three_hours_gives_exactly_one_message_and_one_reminder(poll, monkeypatch, kind):
    """Plain 5xx included: 5 real failing runs in 3 h (0/900/2700/6300/9900 s) -> 2 lines, not 5."""
    err = _ERRORS[kind]

    async def session(_client, *, force=False):
        return ("app", "u@example.test", None, ["t1"], {}, False)

    async def failing_enum(*_a, **_k):
        poll.times["enum"].append(poll.env.clk[0])
        return [], pim.public_arm_note(err), None, []

    monkeypatch.setattr(pim, "_resolve_session", session)
    monkeypatch.setattr(pim, "_enumerate_tenants", failing_enum)
    for t in TICKS:
        poll.env.clk[0] = float(t)
        await pim._refresh_eligible_bg("k1", ("entra", "arm"))
    assert poll.times["enum"] == [float(t) for t in EXPECTED], poll.times["enum"]
    lines = [e["message"] for e in poll.ring.since(0)]
    assert len(lines) == 2, lines


async def _write_cycles(poll, monkeypatch, *, between=None):
    """Only pim:active fails; each cycle = a forced /active listing, then the memo drop of an activation."""
    async def failing_active(*_a, **_k):
        pim.log_pim_failure("Per-tenant active-role listing", _ERRORS["arm-phrase"], fallback=False)
        return [], [dict(n) for n in _NOTE]

    async def session(_client, *, force=False):
        return ("app", "u@example.test", None, ["t1"], {}, False)

    monkeypatch.setattr(pim, "_resolve_session", session)
    monkeypatch.setattr(pim, "_list_active_all_tenants", failing_active)
    for cycle, t in enumerate((0, 400, 800, 1200)):
        poll.env.clk[0] = float(t)
        await pim.list_active(fresh=True)
        if between:
            between(cycle)
        pim._drop_active_memo_after_write()


async def test_b2_only_active_failing_four_write_cycles_over_15_min_give_two_lines_in_total(poll, monkeypatch):
    await _write_cycles(poll, monkeypatch)
    lines = [e["message"] for e in poll.ring.since(0)]
    assert len(lines) == 2, lines  # the message plus one reminder; a memo drop must not re-announce


async def test_b2_a_memo_drop_leaves_the_failure_accounted_and_a_real_success_still_clears_it(poll, monkeypatch):
    await _write_cycles(poll, monkeypatch)
    assert poll.env.gate._failing.get(pim._SESSION_ISSUE) == {"pim:active"}
    assert pim._SESSION_ISSUE in poll.ring._issues
    async def healthy(*_a, **_k):
        return [], []
    monkeypatch.setattr(pim, "_list_active_all_tenants", healthy)
    poll.env.clk[0] = 2000.0
    await pim.list_active(fresh=True)  # a real success
    assert pim._SESSION_ISSUE not in poll.ring._issues and not poll.env.gate._failing


async def test_b2_sign_in_sign_out_and_reset_still_clear_the_issue_so_the_next_failure_speaks(poll, monkeypatch):
    await _write_cycles(poll, monkeypatch)
    assert len(poll.ring.since(0)) == 2
    pim.reset_pim_probe_state()  # sign-in / sign-out / auth reset
    assert pim._SESSION_ISSUE not in poll.ring._issues
    poll.env.clk[0] = 1300.0
    await pim.list_active(fresh=True)
    assert len(poll.ring.since(0)) == 3  # a fresh first line


async def test_r01_write_drop_then_sign_out_clears_the_issue_and_strands_no_failing_key(poll, monkeypatch):
    """Re-review R-01: the memo drop deleted the entry, so a later invalidate (default) never found the failing key."""
    await _write_cycles(poll, monkeypatch)
    assert poll.env.gate._failing == {pim._SESSION_ISSUE: {"pim:active"}} and "pim:active" not in poll.env.gate._entries
    poll.env.gate.invalidate("pim:")  # what sign-out / reset / 401 do to the gate
    assert poll.env.gate._failing == {} and pim._SESSION_ISSUE not in poll.ring._issues
    poll.env.clk[0] = 1300.0
    await pim.list_active(fresh=True)
    assert len(poll.ring.since(0)) == 3  # the failure after the sign-out speaks again (control without a drop also gives 3)


async def test_r01_reset_pim_probe_state_after_a_write_drop_leaves_the_gate_clean(poll, monkeypatch):
    await _write_cycles(poll, monkeypatch)
    pim.reset_pim_probe_state()
    assert poll.env.gate._failing == {}


@pytest.mark.parametrize("failing, what", [("/subscriptions", "Subscription display-name resolution"),
                                          ("managementGroups", "Management-group display-name resolution")])
async def test_r05_enrichment_failure_speaks_twice_then_a_success_clears_it_and_a_new_failure_speaks_again(poll, failing, what):
    """Re-review R-05: the enrichment lookups speak an issue (b1), so a success must clear it."""
    from tests.test_pim_arm_resilience import _activator
    act, state = _activator(), {"fail": True}

    async def arm_all(url, params=None, **kwargs):
        if state["fail"] and failing in url:
            raise RuntimeError("HTTP 503 Service Unavailable")
        return []

    act._arm_all = arm_all

    def lines():
        return [e["message"] for e in poll.ring.since(0) if what in e["message"]]

    for t in range(0, 3600, 60):  # an hour of failing lookups: the message plus one reminder
        poll.env.clk[0] = float(t)
        await act._lookup_scope_names()
    assert len(lines()) == 2, lines()
    state["fail"] = False
    poll.env.clk[0] = 3700.0
    await act._lookup_scope_names()  # a real success clears the issue
    state["fail"] = True
    poll.env.clk[0] = 3760.0
    await act._lookup_scope_names()
    assert len(lines()) == 3, lines()
