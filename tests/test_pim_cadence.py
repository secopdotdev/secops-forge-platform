"""PIM session cadence: one discovery per 15 min, MSAL app built once, invalidated by operator events."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from httpx import ASGITransport, AsyncClient

import api.auth_reset as ar
import api.pim as pim
from server import app
from shared import log_ring, probe_gate, token_claims
from shared.probe_gate import INTERVAL_S, ProbeGate
from tests.forge_client import forge_headers

KEY = "pim:session:organizations:cid-1"
ISSUE = "pim-arm-signin-unavailable"


class _Ring:
    def __init__(self):
        self.cleared = []

    def clear_issue(self, key):
        self.cleared.append(key)
        return True


def _msal_app():
    a = MagicMock()
    a.get_accounts.return_value = [{"username": "u@x"}]
    a.acquire_token_silent.return_value = {"access_token": "t"}
    a.acquire_token_silent_with_error.return_value = {"access_token": "t"}
    return a


@pytest.fixture
def env(monkeypatch, tmp_path):
    clk = [0.0]
    gate, ring = ProbeGate(clock=lambda: clk[0]), _Ring()
    st = SimpleNamespace(clk=clk, gate=gate, ring=ring, discover=0, enum=0, fail=False, block=None)

    async def discover(_client, _act):
        st.discover += 1
        if st.block is not None:
            await st.block.wait()
        if getattr(_client, "is_closed", False):
            raise RuntimeError("Cannot send a request, as the client has been closed.")
        if st.fail:
            raise RuntimeError("boom")
        return ["t1"], {"t1": "T1"}, False

    async def enum(*_a, **_k):
        st.enum += 1
        return [], None, None, []

    monkeypatch.setattr(pim, "GATE", gate)
    monkeypatch.setattr(probe_gate, "_ring", lambda: ring)
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-1")
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: tmp_path / "s.json")
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "c.json")
    monkeypatch.setattr(pim, "_discover_tenants", discover)
    monkeypatch.setattr(pim, "_enumerate_tenants", enum)
    monkeypatch.setattr(pim, "_activator", AsyncMock(return_value=SimpleNamespace(me={"userPrincipalName": "u@x"})))
    monkeypatch.setattr(pim, "_build_app", _msal_app)
    monkeypatch.setattr(pim, "_build_tenant_app", lambda _t: _msal_app())
    monkeypatch.setattr(pim, "_list_active_all_tenants", AsyncMock(return_value=([], [])))
    monkeypatch.setattr(pim, "_ensure_arm_token", lambda _a: True)
    monkeypatch.setattr(ar, "_record_reset_audit", lambda *a, **k: None)
    pim._ELIGIBLE_CACHE.clear()
    yield st
    pim._ELIGIBLE_CACHE.clear()


@pytest.fixture
async def http():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


async def _ok():
    return 1


async def test_ten_sequential_eligible_calls_discover_tenants_once(env, http):
    for _ in range(10):
        assert (await http.get("/api/pim/eligible")).status_code == 200
    assert env.discover == 1


async def test_load_pim_data_sequence_discovers_once(env, http):
    for url in ("/api/pim/eligible?planes=entra", "/api/pim/active", "/api/pim/eligible?planes=arm", "/api/pim/active"):
        assert (await http.get(url)).status_code == 200
    assert env.discover == 1


async def test_failed_session_not_retried_inside_15_min_then_backs_off_15_30_60(env):
    env.fail = True
    seen = []
    for t in (0, 899, 900, 900 + 1799, 900 + 1800, 900 + 1800 + 3599, 900 + 1800 + 3600, 900 + 1800 + 7199, 900 + 1800 + 7200):
        env.clk[0] = float(t)
        with pytest.raises(RuntimeError):
            await pim._resolve_session(object())
        seen.append(env.discover)
    assert seen == [1, 1, 2, 2, 3, 3, 4, 4, 5]


async def test_login_logout_and_msal_reset_invalidate_the_memo(env):
    async def seeded():
        await pim._resolve_session(object())
        assert env.gate.state(KEY)["known"] is True
    await seeded()
    await pim.auth_login()
    assert env.gate.state(KEY)["known"] is False
    await seeded()
    await pim.auth_logout()
    assert env.gate.state(KEY)["known"] is False
    await seeded()
    await ar._reset_msal(True)
    assert env.gate.state(KEY)["known"] is False
    assert [c for c in env.ring.cleared if c == ISSUE] == [ISSUE] * 3  # the recovery helpers may clear other ids


async def test_activate_and_deactivate_force_a_fresh_session(env, http):
    await pim._resolve_session(object())
    assert (await http.get("/api/pim/active")).status_code == 200 and env.discover == 1
    assert (await http.post("/api/pim/deactivate", json={"ids": []})).status_code == 200
    assert env.discover == 2
    r = await http.post("/api/pim/activate", json={"justification": "t", "roles": [], "confirm": False})
    assert r.status_code == 200 and env.discover == 3


async def test_revoke_all_passes_force_to_the_session(env, http, monkeypatch):
    seen = []

    async def rec(_client, force=False):
        seen.append(force)
        return None, "u@x", None, [], {}, False

    monkeypatch.setattr(pim, "_resolve_session", rec)
    assert (await http.post("/api/pim/revoke-all")).status_code == 200
    assert seen == [True]


async def test_msal_app_built_once_per_tenant_client(monkeypatch):
    built = []
    monkeypatch.setattr(pim, "get_public_app", lambda t, c, cfg: built.append((t, c)) or object())
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-1")
    assert pim._build_app() is pim._build_app() and len(built) == 1
    assert pim._build_tenant_app("t2") is pim._build_tenant_app("t2") and len(built) == 2
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-2")
    pim._build_app()
    assert built[-1] == ("organizations", "cid-2")
    token_claims.clear()  # a lock/unlock bumps the epoch: an app built before it is never reused
    pim._build_app()
    assert len(built) == 4
    pim.reset_pim_probe_state()
    assert pim._APP_MEMO == {}


async def test_sign_in_after_a_remembered_failure_is_not_blocked(env):
    env.fail = True
    with pytest.raises(RuntimeError):
        await pim._resolve_session(object())
    await pim.auth_login()  # its own tenant bootstrap discovers once (failing, tolerated)
    env.fail, before = False, env.discover
    await pim._resolve_session(object())
    assert env.discover == before + 1


async def test_session_key_changes_when_client_id_or_tenant_env_changes(env, monkeypatch):
    await pim._resolve_session(object())
    await pim._resolve_session(object())
    assert env.discover == 1
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-2")
    await pim._resolve_session(object())
    monkeypatch.setenv("AZURE_TENANT_ID", "tenant-x")
    await pim._resolve_session(object())
    await pim._resolve_session(object())
    assert env.discover == 3
    assert env.gate.state("pim:session:tenant-x:cid-2")["known"] and env.gate.state(KEY)["known"]


async def test_pim_tenant_reset_invalidates_the_enum_memo(env, http):
    assert (await http.get("/api/pim/eligible")).status_code == 200
    (cache_key,) = list(pim._ELIGIBLE_CACHE)
    await env.gate.call(f"pim:enum:{cache_key}", _ok)
    await env.gate.call("pim:active", _ok)
    await ar._reset_pim_tenant("t1", True)
    assert not env.gate.state(f"pim:enum:{cache_key}")["known"] and not env.gate.state("pim:active")["known"]
    assert (await http.get("/api/pim/eligible")).status_code == 200
    assert env.enum == 2 and env.discover == 2


async def test_a_401_invalidates_the_auth_and_session_memos(env, http, monkeypatch):
    await env.gate.call("pim:auth:x", _ok)
    await pim._resolve_session(object())  # a healthy memo; the rebuilt activator then finds no account
    monkeypatch.setattr(pim, "_activator", AsyncMock(side_effect=pim._AuthRequired("no account")))
    assert (await http.get("/api/pim/eligible")).status_code == 401
    assert env.gate.state("pim:auth:x")["known"] is False and env.gate.state(KEY)["known"] is False


async def test_fresh_bypasses_a_remembered_session_failure_backoff(env):
    env.fail = True
    with pytest.raises(RuntimeError):
        await pim._resolve_session(object())
    with pytest.raises(RuntimeError):
        await pim._resolve_session(object())  # remembered: engine not run
    assert env.discover == 1
    env.fail = False
    out = await pim._resolve_session(object(), force=True)
    assert env.discover == 2 and out[1] == "u@x" and env.gate.state(KEY)["failures"] == 0
    await pim._resolve_session(object())
    assert env.discover == 2


async def test_reset_pim_probe_state_clears_the_arm_issue_unconditionally(monkeypatch):
    ring = log_ring.RingBufferHandler()
    lg = logging.getLogger("t5.cadence")
    lg.propagate, lg.level = False, logging.INFO
    lg.addHandler(ring)
    monkeypatch.setattr(probe_gate, "_ring", lambda: ring)
    try:
        for _ in range(2):
            lg.warning("ARM sign-in unavailable", extra={"ui_issue": ISSUE})
        assert len(ring.since(0)) == 1  # no gate state at all, only the ring's issue
        pim.reset_pim_probe_state()
        lg.warning("ARM sign-in unavailable", extra={"ui_issue": ISSUE})
        assert len(ring.since(0)) == 2
    finally:
        lg.removeHandler(ring)


async def test_healthy_session_success_does_not_clear_the_arm_issue(monkeypatch):
    clk = [0.0]
    ring = log_ring.RingBufferHandler()
    lg = logging.getLogger("t5.cadence3h")
    lg.propagate, lg.level = False, logging.INFO
    lg.addHandler(ring)
    gate = ProbeGate(clock=lambda: clk[0])
    monkeypatch.setattr(probe_gate, "_ring", lambda: ring)
    monkeypatch.setattr(log_ring, "time", SimpleNamespace(monotonic=lambda: clk[0]))

    async def enum_fails():
        lg.warning("ARM sign-in unavailable", extra={"ui_issue": ISSUE, "ui_dedup_s": 900.0})
        raise RuntimeError("arm")

    try:
        for minute in range(0, 181, 15):
            clk[0] = minute * 60.0
            await gate.call("pim:session:o:c", _ok, issue=ISSUE)
            with pytest.raises(RuntimeError):
                await gate.call("pim:enum:k", enum_fails, issue=ISSUE)
        assert len(ring.since(0)) == 2
    finally:
        lg.removeHandler(ring)


async def test_a_replaced_gate_is_honoured_and_the_module_gate_is_the_shared_one(env):
    await pim._resolve_session(object())
    assert env.gate.state(KEY)["known"] is True and probe_gate.GATE.state(KEY)["known"] is False
    assert INTERVAL_S == 900.0


def test_api_pim_gate_is_the_shared_gate():
    assert pim.GATE is probe_gate.GATE


async def test_a_cancelled_leader_does_not_poison_the_joiner_or_the_memo(env):
    env.block = asyncio.Event()

    async def leader():
        async with pim.make_client(pim._CFG) as lc:  # closed when the leader is cancelled
            await pim._resolve_session(lc)

    lead = asyncio.ensure_future(leader())
    await asyncio.sleep(0.05)
    join = asyncio.ensure_future(pim._resolve_session(object()))
    await asyncio.sleep(0.05)
    lead.cancel()
    await asyncio.sleep(0.05)
    env.block.set()
    assert (await join)[1] == "u@x" and env.discover == 1
    st = env.gate.state(KEY)
    assert st["ok"] is True and st["failures"] == 0
    await pim._resolve_session(object())
    assert env.discover == 1


async def test_the_replayed_session_rebuilds_the_activator_with_the_memoised_me(env, monkeypatch):
    me, seen = {"userPrincipalName": "u@x"}, []

    async def act(_client, **kw):
        seen.append(kw.get("me"))
        return SimpleNamespace(me=kw.get("me") or dict(me))

    monkeypatch.setattr(pim, "_activator", act)
    await pim._resolve_session(object())  # probe (loads /me), then the per-request rebuild
    out = await pim._resolve_session(object())  # replay: rebuilt from the memo alone
    assert seen == [None, me, me] and out[2].me == me


async def test_the_background_refresh_auth_path_invalidates_the_auth_and_session_memos(env, monkeypatch):
    await env.gate.call("pim:auth:x", _ok)
    await pim._resolve_session(object())
    monkeypatch.setattr(pim, "_activator", AsyncMock(side_effect=pim._AuthRequired("no account")))
    await pim._refresh_eligible_bg("k", ("entra",))
    assert env.gate.state("pim:auth:x")["known"] is False and env.gate.state(KEY)["known"] is False


# ---- T6: /api/pim/active runs through the gate under pim:active -----------------------------
ACTIVE_KEY = "pim:active"
_ROLE = {"plane": "entra", "role_definition_id": "rd-1", "scope": "/", "display_name": "Role 1",
         "tenant_id": "t1", "end_date_time": "2030-01-01T01:00:00+00:00"}


def _active_mock(monkeypatch, notes=None, roles=None):
    m = AsyncMock(side_effect=lambda *_a, **_k: ([dict(r) for r in (roles if roles is not None else [_ROLE])],
                                                 [dict(n) for n in (notes or [])]))
    monkeypatch.setattr(pim, "_list_active_all_tenants", m)
    return m


async def test_ten_sequential_active_calls_run_the_engine_once(env, http, monkeypatch):
    m = _active_mock(monkeypatch)
    bodies = [(await http.get("/api/pim/active")).json() for _ in range(10)]
    assert m.await_count == 1 and env.discover == 1
    assert bodies[0]["cached"] is False and all(b["cached"] is True for b in bodies[1:])
    assert all(b["count"] == 1 and b["checked_at"] for b in bodies)
    env.clk[0] = 300.0  # checked_at is the time of the last real run, not of this request
    late = (await http.get("/api/pim/active")).json()
    lag = datetime.now(timezone.utc) - datetime.fromisoformat(late["checked_at"])
    assert late["cached"] is True and 295 < lag.total_seconds() < 310 and m.await_count == 1


async def test_fresh_flag_and_activate_and_deactivate_force_a_new_run(env, http, monkeypatch):
    m = _active_mock(monkeypatch)
    sessions = []
    real = pim._resolve_session

    async def spy(client, force=False):
        sessions.append(force)
        return await real(client, force=force)

    monkeypatch.setattr(pim, "_resolve_session", spy)
    await http.get("/api/pim/active")
    await http.get("/api/pim/active")
    assert m.await_count == 1 and sessions == [False, False]
    r = await http.get("/api/pim/active?fresh=1")
    assert m.await_count == 2 and sessions[-1] is True and r.json()["cached"] is False
    # a successful activation / deactivation drops the memo, so the next plain call re-lists
    act = SimpleNamespace(me={"userPrincipalName": "u@x"}, active_arm_error=None,
                          activate_one=AsyncMock(return_value={"status": "activated"}),
                          deactivate_one=AsyncMock(return_value={"status": "deactivated"}))
    monkeypatch.setattr(pim, "_activator", AsyncMock(return_value=act))
    elig = {"id": "entra|rd-1|/", "display_name": "Role 1", "plane": "entra", "scope_label": "Directory",
            "role_definition_id": "rd-1", "scope": "/", "tenant_id": "t1", "max_duration_hours": 8.0}
    monkeypatch.setattr(pim, "_enumerate_tenants", AsyncMock(return_value=([elig], None, None, [])))
    for body, url in (({"justification": "t", "roles": [{"id": elig["id"]}], "confirm": True}, "/api/pim/activate"),
                      ({"ids": ["entra|rd-1|/"]}, "/api/pim/deactivate")):
        await http.get("/api/pim/active")
        before = m.await_count
        await http.get("/api/pim/active")
        assert m.await_count == before  # memo is warm
        assert (await http.post(url, json=body)).status_code in (200, 202)
        m.reset_mock()
        await http.get("/api/pim/active")
        assert m.await_count == 1, url  # a stale list is never shown after a write
    assert act.activate_one.await_count == 1 and act.deactivate_one.await_count == 1


async def test_remaining_seconds_is_recomputed_on_a_cached_response(env, http, monkeypatch):
    _active_mock(monkeypatch)
    now = [pim.datetime(2030, 1, 1, 0, 0, tzinfo=pim.timezone.utc)]

    class _DT(pim.datetime):
        @classmethod
        def now(cls, tz=None):
            return now[0]

    monkeypatch.setattr(pim, "datetime", _DT)
    first = (await http.get("/api/pim/active")).json()
    now[0] = now[0] + pim.timedelta(minutes=10)
    second = (await http.get("/api/pim/active")).json()
    assert second["cached"] is True
    assert first["active"][0]["remaining_seconds"] == 3600 and second["active"][0]["remaining_seconds"] == 3000
    assert second["active"][0]["id"] == "entra|rd-1|/" and second["active"][0]["match_key"] == "entra|rd-1|/"


async def test_degraded_active_response_counts_as_failure_for_backoff(env, http, monkeypatch):
    notes = [{"tenant_id": "t1", "tenant_name": "T1", "note": "ARM sign-in unavailable. Fix: sign in again"}]
    m = _active_mock(monkeypatch, notes=notes)
    r = await http.get("/api/pim/active")
    assert r.status_code == 200 and r.json()["tenant_notes"] and env.gate.state(ACTIVE_KEY)["ok"] is False
    for _ in range(3):
        assert (await http.get("/api/pim/active")).json()["tenant_notes"] == notes
    assert m.await_count == 1  # remembered inside the 15 min backoff, not re-run
    env.clk[0] = 899.0
    await http.get("/api/pim/active")
    assert m.await_count == 1
    env.clk[0] = 900.0
    await http.get("/api/pim/active")
    assert m.await_count == 2 and env.gate.state(ACTIVE_KEY)["failures"] == 2
    _active_mock(monkeypatch)  # healthy again: success resets the backoff
    env.clk[0] = 900.0 + 1800.0
    assert (await http.get("/api/pim/active")).json()["tenant_notes"] == []
    assert env.gate.state(ACTIVE_KEY)["failures"] == 0


async def test_cached_response_is_not_mutated_by_the_per_request_copy(env, http, monkeypatch):
    _active_mock(monkeypatch)
    one = (await http.get("/api/pim/active")).json()
    assert env.gate._entries[ACTIVE_KEY].value[0] == [dict(_ROLE)]  # raw: no id/match_key/remaining_seconds
    two = (await http.get("/api/pim/active")).json()
    assert two["cached"] is True and two["active"][0]["id"] == one["active"][0]["id"]
    assert set(env.gate._entries[ACTIVE_KEY].value[0][0]) == set(_ROLE)


async def test_fresh_active_after_a_stored_failure_runs_inside_the_backoff_window(env, http, monkeypatch):
    notes = [{"tenant_id": "t1", "tenant_name": "T1", "note": "ARM sign-in unavailable. Fix: sign in again"}]
    m = _active_mock(monkeypatch, notes=notes)
    await http.get("/api/pim/active")
    await http.get("/api/pim/active")
    assert m.await_count == 1
    env.fail = True  # the session failure is remembered too
    with pytest.raises(RuntimeError):
        await pim._resolve_session(object(), force=True)
    env.fail = False
    m = _active_mock(monkeypatch)
    r = await http.get("/api/pim/active?fresh=1")
    assert r.status_code == 200 and m.await_count == 1 and r.json()["tenant_notes"] == []
    assert env.gate.state(ACTIVE_KEY)["ok"] is True and env.gate.state(KEY)["ok"] is True


async def test_concurrent_fresh_active_calls_share_one_run(env, http, monkeypatch):
    release, resolved, real = asyncio.Event(), [], pim._resolve_session

    async def spy(client, force=False):
        out = await real(client, force=force)
        resolved.append(1)  # the next statement of the route attaches to the gate with no await in between
        return out

    async def slow(*_a, **_k):
        await release.wait()
        return [dict(_ROLE)], []

    monkeypatch.setattr(pim, "_resolve_session", spy)
    m = AsyncMock(side_effect=slow)
    monkeypatch.setattr(pim, "_list_active_all_tenants", m)
    calls = [asyncio.ensure_future(http.get("/api/pim/active?fresh=1")) for _ in range(6)]
    async with asyncio.timeout(10):
        while len(resolved) < 6:  # hold the first run open until all six calls have attached (not a sleep)
            await asyncio.sleep(0.01)
    release.set()
    assert [r.status_code for r in await asyncio.gather(*calls)] == [200] * 6
    assert m.await_count == 1  # a fresh=1 call arriving AFTER the run finished would legitimately run again


async def _warm_then_write(env, http, monkeypatch, method_url, body, out):
    m = _active_mock(monkeypatch)
    act = SimpleNamespace(me={"userPrincipalName": "u@x"}, active_arm_error=None,
                          cancel_all_roles=AsyncMock(return_value=out))
    monkeypatch.setattr(pim, "_activator", AsyncMock(return_value=act))
    await http.get("/api/pim/active")
    await http.get("/api/pim/active")
    assert m.await_count == 1
    m.reset_mock()
    assert (await http.post(method_url, json=body)).status_code == 200
    r = (await http.get("/api/pim/active")).json()
    return m.await_count, r["cached"]


async def test_not_active_deactivate_still_drops_the_memo(env, http, monkeypatch):
    runs, cached = await _warm_then_write(env, http, monkeypatch, "/api/pim/deactivate",
                                          {"ids": ["entra|gone|/"]}, [])
    assert runs >= 2 and cached is False  # the live listing inside /deactivate + a fresh /active


async def test_empty_live_revoke_all_still_drops_the_memo(env, http, monkeypatch):
    runs, cached = await _warm_then_write(env, http, monkeypatch, "/api/pim/revoke-all", {"confirm": True}, [])
    assert runs == 1 and cached is False


async def test_successful_revoke_all_drops_the_memo(env, http, monkeypatch):
    out = [{"display_name": "Role 1", "status": "cancelled"}]
    runs, cached = await _warm_then_write(env, http, monkeypatch, "/api/pim/revoke-all", {"confirm": True}, out)
    assert runs == 1 and cached is False


async def test_a_revoke_all_preview_keeps_the_memo(env, http, monkeypatch):
    runs, cached = await _warm_then_write(env, http, monkeypatch, "/api/pim/revoke-all", {"confirm": False},
                                          [{"display_name": "Role 1", "status": "dry-run"}])
    assert runs == 0 and cached is True  # a preview changes nothing


# ---- T7: /api/pim/eligible runs through the gate under pim:enum:<cache_key> -----------------
ARM_KEY, ALL_KEY = "pim:enum:u@x:t1:arm", "pim:enum:u@x:t1:all"
_ROLES = [{"plane": "arm", "role_definition_id": "rd-1", "scope": "/subscriptions/s1", "display_name": "R1"}]
_NOTE = [{"tenant_id": "t1", "tenant_name": "T1", "note": pim.ARM_LEAD}]


def _enum_mock(env, monkeypatch, arm_error=None, roles=None):
    """Counting enumeration; `st.arm_error` can be changed between calls (the mock reads it per run)."""
    env.arm_error = arm_error

    async def enum(*_a, **_k):
        env.enum += 1
        return [dict(r) for r in (_ROLES if roles is None else roles)], env.arm_error, None, [dict(n) for n in _NOTE]

    monkeypatch.setattr(pim, "_enumerate_tenants", enum)


async def test_arm_stale_grant_ten_eligible_arm_calls_enumerate_once_and_keep_the_degraded_note(env, http, monkeypatch):
    _enum_mock(env, monkeypatch, arm_error=pim.ARM_LEAD)
    bodies = [(await http.get("/api/pim/eligible?planes=arm")).json() for _ in range(10)]
    assert env.enum == 1 and env.gate.state(ARM_KEY)["ok"] is False
    assert all(b["arm_available"] is False and b["arm_note"] == pim.ARM_LEAD for b in bodies)
    assert all(b["tenant_notes"] == _NOTE for b in bodies)  # the degraded note survives the replay


async def test_arm_failure_ring_shows_one_line_then_one_reminder_after_900s_then_silence_to_3600s(env, http, monkeypatch):
    import shared.log_ring as lr
    ring = log_ring.RingBufferHandler()
    logging.getLogger().addHandler(ring)
    monkeypatch.setattr(lr.time, "monotonic", lambda: env.clk[0])
    raw = pim.AuthError("invalid_grant: AADSTS70043: expired. Trace ID: 0a1b Correlation ID: 0a1c Timestamp: 2026-10-22 16:36:01Z")

    async def enum(*_a, **_k):
        env.enum += 1
        pim.log_pim_failure("ARM eligible-role listing", raw)
        return [], pim.ARM_LEAD, None, []

    monkeypatch.setattr(pim, "_enumerate_tenants", enum)
    try:
        for t in range(0, 3601, 60):
            env.clk[0] = float(t)
            await http.get("/api/pim/eligible?planes=arm")
        msgs = [e["message"] for e in ring.since(0)]
    finally:
        logging.getLogger().removeHandler(ring)
    assert env.enum == 3  # real runs at 0, 900 and 2700 (15, then 30 min backoff)
    assert len(msgs) == 2 and not any(x in m for m in msgs for x in ("AADSTS", "Trace ID", "Correlation ID", "Timestamp"))


async def test_background_refresh_does_not_restart_every_request_when_failing(env, http, monkeypatch):
    _enum_mock(env, monkeypatch, arm_error=pim.ARM_LEAD)
    queued, real = [], pim._refresh_eligible_bg

    async def spy(key, planes):
        queued.append(key)
        await real(key, planes)

    monkeypatch.setattr(pim, "_refresh_eligible_bg", spy)
    stale = datetime(2020, 1, 1, tzinfo=timezone.utc)
    for t in (0, 60, 120, 899):
        env.clk[0] = float(t)
        pim._ELIGIBLE_CACHE["u@x:t1:arm"] = (stale, [dict(r) for r in _ROLES], None, None, [])  # a stale disk-warmed entry
        r = await http.get("/api/pim/eligible?planes=arm")
        assert r.json()["stale"] is True
    assert queued == ["u@x:t1:arm"] and env.enum == 1  # one refresh, then backoff holds it off
    env.clk[0] = 900.0
    pim._ELIGIBLE_CACHE["u@x:t1:arm"] = (stale, [dict(r) for r in _ROLES], None, None, [])
    await http.get("/api/pim/eligible?planes=arm")
    assert len(queued) == 2 and env.enum == 2


async def test_fresh_flag_forces_a_new_enumeration(env, http, monkeypatch):
    _enum_mock(env, monkeypatch)
    sessions, real = [], pim._resolve_session

    async def spy(client, force=False):
        sessions.append(force)
        return await real(client, force=force)

    monkeypatch.setattr(pim, "_resolve_session", spy)
    await http.get("/api/pim/eligible?planes=arm")
    await http.get("/api/pim/eligible?planes=arm")
    assert env.enum == 1
    r = await http.get("/api/pim/eligible?planes=arm&fresh=1")
    assert env.enum == 2 and r.json()["cached"] is False and sessions == [False, False, True]


def test_eligible_ttl_default_is_900(monkeypatch):
    monkeypatch.delenv("PIM_ELIGIBLE_CACHE_TTL", raising=False)
    assert pim._eligible_cache_ttl() == 900
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "junk")
    assert pim._eligible_cache_ttl() == 900


async def test_arm_error_result_never_written_to_disk(env, http, monkeypatch, tmp_path):
    _enum_mock(env, monkeypatch, arm_error=pim.ARM_LEAD)
    assert (await http.get("/api/pim/eligible?planes=arm")).status_code == 200
    assert not (tmp_path / "c.json").exists() and not pim._ELIGIBLE_CACHE
    env.arm_error = None  # control: a healthy result IS written, so the path above is the live one
    assert (await http.get("/api/pim/eligible?planes=arm&fresh=1")).status_code == 200
    assert (tmp_path / "c.json").exists() and "u@x:t1:arm" in pim._ELIGIBLE_CACHE


async def test_enum_failure_then_recovery_clears_the_issue_only_when_all_failing_keys_recovered(env, http, monkeypatch):
    _enum_mock(env, monkeypatch, arm_error=pim.ARM_LEAD)
    await http.get("/api/pim/eligible?planes=arm")
    await http.get("/api/pim/eligible")
    assert env.enum == 2 and env.gate.state(ARM_KEY)["ok"] is False and env.gate.state(ALL_KEY)["ok"] is False
    env.arm_error, env.clk[0] = None, 900.0
    await http.get("/api/pim/eligible?planes=arm")
    assert env.gate.state(ARM_KEY)["ok"] is True and env.ring.cleared == []  # the other key still fails
    await http.get("/api/pim/eligible")
    assert env.ring.cleared == [ISSUE]


async def test_cached_enum_value_is_copied_per_request(env, http, monkeypatch):
    _enum_mock(env, monkeypatch)
    one = (await http.get("/api/pim/eligible?planes=arm")).json()
    two = (await http.get("/api/pim/eligible?planes=arm&fresh=1")).json()
    assert one["eligible"][0]["id"] and two["eligible"][0]["id"]  # each response is decorated
    stored = env.gate._entries[ARM_KEY].value
    assert set(stored[0][0]) == {"plane", "role_definition_id", "scope", "display_name"}  # the memo holds the raw roles: no id/match_key/ir/excluded
    assert stored[0][0] is not pim._ELIGIBLE_CACHE["u@x:t1:arm"][1][0]  # and does not alias the role cache


async def test_fresh_after_a_stored_arm_error_re_enumerates_inside_the_memo_window(env, http, monkeypatch):
    _enum_mock(env, monkeypatch, arm_error=pim.ARM_LEAD)
    first = (await http.get("/api/pim/eligible?planes=arm")).json()
    again = (await http.get("/api/pim/eligible?planes=arm")).json()
    assert env.enum == 1 and first["arm_available"] is False and again["arm_available"] is False
    env.arm_error, env.clk[0] = None, 60.0  # still inside the 15 min failure window
    r = (await http.get("/api/pim/eligible?planes=arm&fresh=1")).json()
    assert env.enum == 2 and r["arm_available"] is True and r["cached"] is False
    assert env.gate.state(ARM_KEY)["ok"] is True


_PERF_KEY = "pim:enum:user@example.com:organizations:all"


async def _drive_perf_style_eligible(monkeypatch, tmp_path):
    """The REAL module gate and a perf-test style fake activator: no env fixture, no gate replacement."""
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: tmp_path / "s.json")
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "c.json")
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")
    fake = MagicMock(arm_error=None, arm_incomplete=None, me={"userPrincipalName": "user@example.com"})
    fake.list_eligible = AsyncMock(return_value=[])
    monkeypatch.setattr(pim, "_activator", AsyncMock(return_value=fake))
    monkeypatch.setattr(pim, "_build_app", _msal_app)  # no MSAL authority discovery over the network
    monkeypatch.setattr(pim, "_discover_tenants", AsyncMock(return_value=(["organizations"], {}, False)))
    pim._ELIGIBLE_CACHE.clear()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        return (await c.get("/api/pim/eligible")).status_code


async def test_the_pim_eligible_perf_cache_key_is_cold_after_the_between_test_reset(monkeypatch, tmp_path, request):
    """One self-contained test: fill the REAL gate, then run the autouse reset the next test would start with."""
    from tests.conftest import reset_quiet_probes_state
    assert "_reset_quiet_probes_state" in request.fixturenames      # the reset is autouse, not opt-in
    assert await _drive_perf_style_eligible(monkeypatch, tmp_path) == 200
    assert pim.GATE.state(_PERF_KEY)["known"] is True
    pim._ELIGIBLE_CACHE.clear()
    reset_quiet_probes_state()
    assert pim.GATE.state(_PERF_KEY)["known"] is False


async def test_an_auth_failure_in_the_enumeration_is_not_remembered_as_an_arm_failure(env, http, monkeypatch):
    async def deny(*_a, **_k):
        raise pim._AuthRequired("no account")

    monkeypatch.setattr(pim, "_enumerate_tenants", deny)
    assert (await http.get("/api/pim/eligible?planes=arm")).status_code == 401
    assert env.gate.state(ARM_KEY)["known"] is False  # signing in again must not hit a 15 min replay
    _enum_mock(env, monkeypatch)
    assert (await http.get("/api/pim/eligible?planes=arm")).json()["arm_available"] is True and env.enum == 1


async def test_ttl_zero_writes_no_role_cache_but_the_gate_still_limits_probes(env, http, monkeypatch):
    _enum_mock(env, monkeypatch)
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "0")
    for _ in range(10):
        await http.get("/api/pim/eligible?planes=arm")
    assert env.enum == 1 and not pim._ELIGIBLE_CACHE  # <= 1 probe per 15 min; fresh=1 is the escape hatch
    await http.get("/api/pim/eligible?planes=arm&fresh=1")
    assert env.enum == 2


async def test_a_background_refresh_served_from_the_memo_does_not_bump_the_cache_timestamp(env, http, monkeypatch):
    _enum_mock(env, monkeypatch)
    await http.get("/api/pim/eligible?planes=arm")  # real run: memo + role cache written
    old = datetime(2020, 1, 1, tzinfo=timezone.utc)
    pim._ELIGIBLE_CACHE["u@x:t1:arm"] = (old, [dict(r) for r in _ROLES], None, None, [])
    await pim._refresh_eligible_bg("u@x:t1:arm", ("arm",))
    assert env.enum == 1 and pim._ELIGIBLE_CACHE["u@x:t1:arm"][0] == old


async def test_a_background_refresh_in_flight_across_a_sign_in_never_caches_an_arm_error(env, http, monkeypatch):
    release = asyncio.Event()

    async def slow(*_a, **_k):
        env.enum += 1
        await release.wait()
        return [dict(r) for r in _ROLES], pim.ARM_LEAD, None, []

    monkeypatch.setattr(pim, "_enumerate_tenants", slow)
    bg = asyncio.ensure_future(pim._refresh_eligible_bg("u@x:t1:arm", ("arm",)))
    await asyncio.sleep(0.2)
    await pim.auth_login()  # clears the role cache and the gate while the refresh is in flight
    release.set()
    await bg
    assert not pim._ELIGIBLE_CACHE  # the late arm_error must not be re-inserted after the clear
    _enum_mock(env, monkeypatch)
    body = (await http.get("/api/pim/eligible?planes=arm")).json()
    assert env.enum == 2 and body["arm_available"] is True and body["cached"] is False


async def test_a_joiner_of_a_cancelled_leader_still_fills_the_role_cache_and_disk(env, http, monkeypatch, tmp_path):
    release = asyncio.Event()

    async def slow(*_a, **_k):
        env.enum += 1
        await release.wait()
        return [dict(r) for r in _ROLES], None, None, []

    monkeypatch.setattr(pim, "_enumerate_tenants", slow)
    lead = asyncio.ensure_future(http.get("/api/pim/eligible?planes=arm"))
    await asyncio.sleep(0.2)
    join = asyncio.ensure_future(http.get("/api/pim/eligible?planes=arm"))
    await asyncio.sleep(0.2)
    lead.cancel()
    await asyncio.sleep(0.1)
    release.set()
    assert (await join).status_code == 200 and env.enum == 1
    assert "u@x:t1:arm" in pim._ELIGIBLE_CACHE and (tmp_path / "c.json").exists()


# ---------------------------------------------------------------------------
# auth_status silent acquisition and scope-name lookups go through the gate.
# ---------------------------------------------------------------------------
HOME_AUTH = "pim:auth:organizations:cid-1:home"
_DEAD = {"error": "invalid_grant", "error_description": "AADSTS70043: expired"}


def _status_apps(monkeypatch, tenants=("t1", "t2")):
    home, apps = _msal_app(), {t: _msal_app() for t in tenants}
    monkeypatch.setattr(pim, "_build_app", lambda: home)
    monkeypatch.setattr(pim, "_build_tenant_app", lambda t: apps[t])
    monkeypatch.setattr(pim, "_last_known_tenant_set", lambda: list(tenants))
    monkeypatch.setattr(pim, "has_cached_account", lambda: True)   # auth_status builds the app only when the local cache holds an account
    return home, apps


def _silent_calls(home, apps):
    return [home.acquire_token_silent_with_error.call_count] + [a.acquire_token_silent_with_error.call_count for a in apps.values()]


async def test_auth_status_ten_calls_silent_once_per_tenant(env, monkeypatch):
    home, apps = _status_apps(monkeypatch)
    for _ in range(10):
        body = await pim.auth_status()
        assert body["authenticated"] is True and [t["authenticated"] for t in body["tenants"]] == [True] * 3
    assert _silent_calls(home, apps) == [1, 1, 1]
    assert home.acquire_token_silent.call_count == 0  # never the plain call: it hides the real cause
    assert home.get_accounts.call_count == 10  # the local account read still runs on every call
    assert env.gate.state(f"pim:auth:organizations:cid-1:t1")["known"] is True


async def test_auth_login_then_invalidates_auth_status_memo(env, monkeypatch):
    home, apps = _status_apps(monkeypatch)
    await pim.auth_status()
    assert env.gate.state(HOME_AUTH)["known"] is True
    await pim.auth_login()
    assert env.gate.state(HOME_AUTH)["known"] is False
    await pim.auth_status()
    assert home.acquire_token_silent_with_error.call_count == 2


async def test_auth_status_with_no_accounts_reports_unauthenticated_with_no_gate_call(env, monkeypatch):
    home, apps = _status_apps(monkeypatch)
    home.get_accounts.return_value = []
    body = await pim.auth_status()
    assert body["authenticated"] is False and body["tenants"] == []
    assert env.gate.state(HOME_AUTH)["known"] is False and home.acquire_token_silent_with_error.call_count == 0
    home.get_accounts.return_value = [{"username": "u@x"}]  # signing in later is seen at once: nothing was memoised
    assert (await pim.auth_status())["authenticated"] is True
    apps["t1"].get_accounts.return_value = []  # an empty tenant account list is not memoised either
    await pim.auth_status(fresh=True)
    assert env.gate.state("pim:auth:organizations:cid-1:t1")["known"] is True  # from the earlier non-empty pass
    env.gate.invalidate("pim:auth:")
    await pim.auth_status()
    assert env.gate.state("pim:auth:organizations:cid-1:t1")["known"] is False


async def test_scope_names_negative_cache_lasts_900s_not_300s(env, monkeypatch):
    from shared import pim_engine
    monkeypatch.setattr(pim_engine, "GATE", env.gate)
    act = pim_engine.WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True, tenant_id="t1")
    calls = []

    async def arm_all(url, params=None, **kwargs):
        calls.append(url)
        raise RuntimeError("403")

    monkeypatch.setattr(act, "_arm_all", arm_all)
    await act._ensure_scope_names()
    assert len(calls) == 2  # subscriptions + management groups, both empty
    env.clk[0] = 400.0  # past the old 300 s negative cache, inside 900 s
    await act._ensure_scope_names()
    assert len(calls) == 2
    env.clk[0] = 901.0
    await act._ensure_scope_names()
    assert len(calls) == 4
    ok = [{"subscriptionId": "s1", "displayName": "Sub One"}]
    monkeypatch.setattr(act, "_arm_all", AsyncMock(return_value=ok))
    env.clk[0] = 5000.0
    await act._ensure_scope_names()
    assert act._sub_names == {"s1": "Sub One"}


async def test_memoised_authenticated_then_a_401_then_auth_status_reports_unauthenticated(env, http, monkeypatch):
    home, apps = _status_apps(monkeypatch)
    assert (await pim.auth_status())["authenticated"] is True  # memoised "authenticated"
    home.acquire_token_silent_with_error.return_value = dict(_DEAD)  # the token really died
    assert (await pim.auth_status())["authenticated"] is True  # still replayed inside the interval
    monkeypatch.setattr(pim, "_activator", AsyncMock(side_effect=pim._AuthRequired("no account")))
    assert (await http.get("/api/pim/eligible")).status_code == 401
    body = await pim.auth_status()
    assert body["authenticated"] is False and home.acquire_token_silent_with_error.call_count == 2


async def test_auth_status_fresh_forces_one_silent_call(env, monkeypatch):
    home, apps = _status_apps(monkeypatch)
    await pim.auth_status()
    home.acquire_token_silent_with_error.return_value = dict(_DEAD)
    assert (await pim.auth_status())["authenticated"] is True
    body = await pim.auth_status(fresh=True)
    assert body["authenticated"] is False and _silent_calls(home, apps) == [2, 2, 2]
    assert (await pim.auth_status())["authenticated"] is False  # the forced answer is now the memo
    assert _silent_calls(home, apps) == [2, 2, 2]


# --- no nested pool waits, a third "unknown" state, one ring line per failure ---
_BLIP = {"error": "temporarily_unavailable", "error_description": "service busy"}


async def test_auth_status_small_executor_with_more_tenants_than_threads_does_not_deadlock(env, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    tenants = tuple(f"t{i}" for i in range(8))
    home, apps = _status_apps(monkeypatch, tenants)
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=2))
    body = await asyncio.wait_for(pim.auth_status(), 8)
    assert [t["state"] for t in body["tenants"]] == ["authenticated"] * 9
    assert _silent_calls(home, apps) == [1] * 9
    assert (await asyncio.wait_for(asyncio.get_running_loop().run_in_executor(None, lambda: 1), 2)) == 1


async def test_transient_error_result_is_unknown_not_memoised_as_signed_out_and_fresh_recovers(env, monkeypatch):
    home, apps = _status_apps(monkeypatch, ())
    home.acquire_token_silent_with_error.return_value = dict(_BLIP)
    body = await pim.auth_status()
    assert (body["state"], body["authenticated"], body["tenants"][0]["state"]) == ("unknown", False, "unknown")
    env.clk[0] = 60.0
    home.acquire_token_silent_with_error.return_value = {"access_token": "t"}
    assert (await pim.auth_status())["state"] == "unknown" and home.acquire_token_silent_with_error.call_count == 1  # backoff
    body = await pim.auth_status(fresh=True)
    assert (body["state"], body["authenticated"]) == ("authenticated", True)


async def test_a_repeated_transient_error_result_backs_off_15_then_30_min(env, monkeypatch):
    home, apps = _status_apps(monkeypatch, ())
    home.acquire_token_silent_with_error.return_value = dict(_BLIP)
    for t in (0.0, 900.0, 1800.0, 2699.0):
        env.clk[0] = t
        await pim.auth_status()
    assert home.acquire_token_silent_with_error.call_count == 2  # runs at 0 and 900; the next step is 30 min
    env.clk[0] = 2700.0
    await pim.auth_status()
    assert home.acquire_token_silent_with_error.call_count == 3


async def test_transient_exception_is_unknown_and_fresh_recovers(env, monkeypatch):
    home, apps = _status_apps(monkeypatch, ("t1",))
    home.acquire_token_silent_with_error.side_effect = ConnectionError("blip")
    apps["t1"].acquire_token_silent_with_error.side_effect = ConnectionError("blip")
    body = await pim.auth_status()
    assert [t["state"] for t in body["tenants"]] == ["unknown", "unknown"] and body["state"] == "unknown"
    home.acquire_token_silent_with_error.side_effect = apps["t1"].acquire_token_silent_with_error.side_effect = None
    body = await pim.auth_status(fresh=True)
    assert [t["state"] for t in body["tenants"]] == ["authenticated"] * 2 and body["authenticated"] is True


async def test_definitive_no_token_stays_unauthenticated_and_memoised(env, monkeypatch):
    home, apps = _status_apps(monkeypatch, ("t1",))
    home.acquire_token_silent_with_error.return_value = None  # cache miss
    apps["t1"].acquire_token_silent_with_error.return_value = {"error": "interaction_required", "error_description": "AADSTS50076: mfa"}
    for _ in range(3):
        body = await pim.auth_status()
        assert [t["state"] for t in body["tenants"]] == ["unauthenticated"] * 2 and body["state"] == "unauthenticated"
    assert _silent_calls(home, apps) == [1, 1]


async def test_a_transient_blip_keeps_the_last_known_authenticated_value(env, monkeypatch):
    home, apps = _status_apps(monkeypatch, ())
    assert (await pim.auth_status())["authenticated"] is True
    home.acquire_token_silent_with_error.return_value = dict(_BLIP)
    body = await pim.auth_status(fresh=True)
    assert (body["state"], body["authenticated"]) == ("unknown", True)
    pim._invalidate_auth_memos()  # a 401/sign-out forgets the last known value
    assert (await pim.auth_status())["authenticated"] is False


@pytest.mark.parametrize("fail", ["exception", "result"])
async def test_failure_line_is_logged_by_the_real_acquisition_only_not_by_every_replay(env, monkeypatch, fail):
    import shared.log_ring as lr
    ring = log_ring.RingBufferHandler()
    logging.getLogger().addHandler(ring)
    monkeypatch.setattr(lr.time, "monotonic", lambda: env.clk[0])
    home, apps = _status_apps(monkeypatch, ())
    if fail == "exception":
        home.acquire_token_silent_with_error.side_effect = ConnectionError("blip")
    else:
        home.acquire_token_silent_with_error.return_value = dict(_BLIP)
    logged = []
    real = pim.log_pim_failure
    monkeypatch.setattr(pim, "log_pim_failure", lambda *a, **k: logged.append(a) or real(*a, **k))
    try:
        for i in range(20):
            env.clk[0] = i * 100.0
            await pim.auth_status()
        msgs = [e["message"] for e in ring.since(0)]
    finally:
        logging.getLogger().removeHandler(ring)
    assert home.acquire_token_silent_with_error.call_count == 2  # 0 s, then after the 900 s backoff
    assert len(logged) == 2  # a replay of the stored failure does not log again
    assert len(msgs) <= 2 and all("Fix:" in m for m in msgs), msgs
    assert not any("pim:auth:" in m or "cid-1" in m for m in msgs), msgs  # no gate key / client id in the ring text  # one line + the one reminder rule


async def test_a_timed_out_silent_acquisition_is_unknown_not_unauthenticated(env, monkeypatch):
    import time
    home, apps = _status_apps(monkeypatch, ("t1",))
    monkeypatch.setattr(pim, "_TENANT_STATUS_PROBE_TIMEOUT_S", 0.05)
    for a in (home, apps["t1"]):
        a.acquire_token_silent_with_error.side_effect = lambda *x, **k: time.sleep(0.4) or {"access_token": "t"}
    body = await pim.auth_status()
    assert body["state"] == "unknown" and [t["state"] for t in body["tenants"]] == ["unknown", "unknown"]


async def test_last_known_authenticated_survives_a_raised_acquisition_error(env, monkeypatch):
    home, apps = _status_apps(monkeypatch, ())
    assert (await pim.auth_status())["authenticated"] is True
    home.acquire_token_silent_with_error.side_effect = ConnectionError("blip")
    body = await pim.auth_status(fresh=True)
    assert (body["state"], body["authenticated"]) == ("unknown", True)


async def test_reset_pim_probe_state_forgets_the_last_known_value(env, monkeypatch):
    home, apps = _status_apps(monkeypatch, ())
    assert (await pim.auth_status())["authenticated"] is True
    pim.reset_pim_probe_state()  # sign-in / sign-out / msal reset
    home.acquire_token_silent_with_error.return_value = dict(_BLIP)
    body = await pim.auth_status()
    assert (body["state"], body["authenticated"]) == ("unknown", False)
