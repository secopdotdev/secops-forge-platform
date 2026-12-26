"""T9: one eager first PIM refresh, only when a user token is already cached or on sign-in."""
from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import msal
import pytest
from fastapi import HTTPException

import api.pim as pim
import shared.auth as auth
from shared import probe_gate
from shared.log_ring import RingBufferHandler
from shared.probe_gate import ProbeGate

_ACCOUNT = {"home_account_id": "uid.utid", "environment": "login.microsoftonline.com", "realm": "utid",
            "local_account_id": "uid", "username": "u@x", "authority_type": "MSSTS"}
_RAW = ("invalid_grant: AADSTS70043: The refresh token has expired. Trace ID: 0a1b2c3d-aaaa "
        "Correlation ID: 0a1b2c3d-bbbb Timestamp: 2026-10-22 16:36:01Z")


def _cache_with(*accounts):
    cache = msal.SerializableTokenCache()
    for a in accounts:
        cache.modify(msal.TokenCache.CredentialType.ACCOUNT, a, a)
    return cache


@pytest.fixture
def warm_env(monkeypatch):
    gate = ProbeGate(clock=lambda: 0.0)
    st = SimpleNamespace(gate=gate, eligible=[], active=0, cached=True)
    monkeypatch.setattr(pim, "GATE", gate)
    monkeypatch.setattr(probe_gate, "_ring", lambda: MagicMock())
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-1")
    monkeypatch.setattr(pim, "has_cached_account", lambda: st.cached)

    async def eligible(_bg, fresh=False, planes=None):
        st.eligible.append(planes)
        await gate.call(f"pim:enum:{planes}", AsyncMock(return_value=1))
        return {}

    async def active(fresh=False):
        st.active += 1
        await gate.call("pim:active", AsyncMock(return_value=1))
        return {}

    monkeypatch.setattr(pim, "list_eligible", eligible)
    monkeypatch.setattr(pim, "list_active", active)
    pim._WARM_TASKS.clear()
    return st


async def test_empty_cache_start_makes_no_network_and_no_gate_call(warm_env, monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("network/gate touched with no cached account")
    monkeypatch.setattr(pim, "make_client", boom)
    monkeypatch.setattr(pim, "get_public_app", boom)
    monkeypatch.setattr(pim.GATE, "call", boom)
    warm_env.cached = False
    assert await pim.warm_pim("server-start") is False
    warm_env.cached = True
    monkeypatch.setenv("AZURE_CLIENT_ID", "")  # no client id: also nothing
    assert await pim.warm_pim("server-start") is False
    assert warm_env.eligible == [] and warm_env.active == 0


def test_has_cached_account_true_and_false_on_in_memory_cache(monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("an MSAL app or network call was made")
    monkeypatch.setattr(auth, "get_public_app", boom)
    monkeypatch.setattr(auth, "get_confidential_app", boom)
    monkeypatch.setattr(msal, "PublicClientApplication", boom)
    monkeypatch.setattr(auth, "_get_token_cache", lambda: _cache_with())
    assert auth.has_cached_account() is False
    monkeypatch.setattr(auth, "_get_token_cache", lambda: _cache_with(_ACCOUNT))
    assert auth.has_cached_account() is True


def test_has_cached_account_is_false_when_the_cache_read_raises(monkeypatch):
    def bad():
        raise OSError("corrupt cache or DPAPI unavailable")
    monkeypatch.setattr(auth, "_get_token_cache", bad)
    assert auth.has_cached_account() is False


async def test_cached_account_start_runs_session_once_through_the_gate(warm_env):
    assert await pim.warm_pim("server-start") is True
    assert warm_env.eligible == ["entra", "arm"] and warm_env.active == 1
    assert warm_env.gate.state("pim:active")["known"] is True


async def test_warm_shares_one_probe_with_a_racing_browser_request(monkeypatch):
    gate = ProbeGate(clock=lambda: 0.0)
    monkeypatch.setattr(pim, "GATE", gate)
    monkeypatch.setattr(pim, "has_cached_account", lambda: True)
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-1")
    release, runs = asyncio.Event(), []

    async def probe():
        runs.append(1)
        await release.wait()
        return 1

    async def active(fresh=False):
        return await gate.call("pim:active", probe)

    monkeypatch.setattr(pim, "list_active", active)
    monkeypatch.setattr(pim, "list_eligible", AsyncMock(return_value={}))
    warm = asyncio.create_task(pim.warm_pim("server-start"))
    await asyncio.sleep(0.05)
    browser = asyncio.create_task(active())  # the browser's /active arrives while the warm is in flight
    await asyncio.sleep(0.05)
    release.set()
    await asyncio.gather(warm, browser)
    assert len(runs) == 1


async def test_sign_in_schedules_a_warm_and_invalidates_first(monkeypatch):
    order = []
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-1")
    app = MagicMock()
    app.get_accounts.return_value = [{"username": "u@x"}]
    app.acquire_token_silent.return_value = {"access_token": "t"}
    monkeypatch.setattr(pim, "_build_app", lambda: app)
    monkeypatch.setattr(pim, "_ensure_arm_token", lambda _a: True)
    monkeypatch.setattr(pim, "reset_pim_probe_state", lambda: order.append("reset"))
    monkeypatch.setattr(pim, "schedule_warm", lambda reason: order.append(f"warm:{reason}"))
    monkeypatch.setattr(pim, "_activator", AsyncMock(side_effect=RuntimeError("no network in test")))
    monkeypatch.setattr(pim, "log_pim_failure", lambda *a, **k: True)
    body = await pim.auth_login()
    assert body["authenticated"] is True
    assert order == ["reset", "warm:sign-in"]


async def test_schedule_warm_keeps_a_reference_until_done(warm_env):
    pim.schedule_warm("server-start")
    assert len(pim._WARM_TASKS) == 1
    await asyncio.gather(*list(pim._WARM_TASKS))
    await asyncio.sleep(0)
    assert not pim._WARM_TASKS and warm_env.active == 1


def test_schedule_warm_outside_a_loop_does_not_raise():
    pim._WARM_TASKS.clear()
    pim.schedule_warm("no-loop")  # sync caller, no running loop: swallowed
    assert not pim._WARM_TASKS


async def test_lifespan_with_empty_cache_starts_cleanly(monkeypatch):
    import server
    calls = []
    monkeypatch.setattr(pim, "has_cached_account", lambda: False)
    monkeypatch.setattr(pim, "make_client", lambda *a, **k: calls.append("net"))
    async with server._lifespan(server.app):
        await asyncio.sleep(0.05)
    assert calls == []


async def test_lifespan_survives_schedule_warm_raising(monkeypatch):
    import server
    monkeypatch.setattr(pim, "schedule_warm", MagicMock(side_effect=RuntimeError("x")))
    async with server._lifespan(server.app):
        pass


async def test_warm_failure_is_one_friendly_line_and_never_blocks_startup(warm_env, monkeypatch, caplog):
    async def stale(*_a, **_k):
        raise RuntimeError(_RAW)

    async def http_fail(*_a, **_k):
        raise HTTPException(status_code=401, detail={"message": _RAW})

    ring = RingBufferHandler()
    logging.getLogger().addHandler(ring)
    try:
        monkeypatch.setattr(pim, "list_eligible", stale)
        with caplog.at_level(logging.DEBUG):
            assert await pim.warm_pim("server-start") is False  # a raw engine failure: friendly line only
            monkeypatch.setattr(pim, "list_eligible", AsyncMock(return_value={}))
            monkeypatch.setattr(pim, "list_active", http_fail)
            assert await pim.warm_pim("server-start") is True  # HTTPException swallowed, disk-only
            pim.schedule_warm("server-start")
            await asyncio.gather(*list(pim._WARM_TASKS))  # the task never raises
    finally:
        logging.getLogger().removeHandler(ring)
    for e in ring.since(0):
        assert not any(i in e["message"] for i in ("Trace ID", "Correlation ID", "Timestamp:", "AADSTS")), e["message"]
    assert len(ring.since(0)) <= 1


# --- more cases -------------------------------------------------------------------------------------

async def test_stale_disk_cache_is_refreshed_by_the_warm_and_the_key_is_not_wedged(monkeypatch):
    from contextlib import asynccontextmanager
    from datetime import datetime, timezone
    key, enum_runs = "u@x:t1:entra", []
    roles = [{"plane": "entra", "role_definition_id": "r1", "display_name": "R1"}]
    old = datetime(2020, 1, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(pim, "has_cached_account", lambda: True)
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-1")
    monkeypatch.setattr(pim, "GATE", ProbeGate(clock=lambda: 0.0))
    monkeypatch.setattr(probe_gate, "_ring", lambda: MagicMock())
    pim._ELIGIBLE_CACHE.clear()
    pim._REFRESH_IN_PROGRESS.clear()
    pim._ELIGIBLE_CACHE[key] = (old, [dict(r) for r in roles], None, None, [])  # what a disk load restores
    monkeypatch.setattr(pim, "_load_disk_cache", lambda _k: None)
    monkeypatch.setattr(pim, "_save_disk_cache", lambda *a, **k: None)

    @asynccontextmanager
    async def client(*_a, **_k):
        yield object()

    async def session(_c, force=False):
        return (MagicMock(), "u@x", None, ["t1"], {}, False)

    async def enum(cache_key, *_a, **_k):
        enum_runs.append(cache_key)
        return (roles, None, None, []), True

    monkeypatch.setattr(pim, "make_client", client)
    monkeypatch.setattr(pim, "_resolve_session", session)
    monkeypatch.setattr(pim, "_gated_enumerate", enum)
    monkeypatch.setattr(pim, "list_active", AsyncMock(return_value={}))
    try:
        assert await pim.warm_pim("server-start") is True
        assert key in enum_runs and not pim._REFRESH_IN_PROGRESS  # the queued refresh ran and freed its key
        before = len(enum_runs)
        body = await pim.list_eligible(pim.BackgroundTasks(), planes="entra")  # the next browser request
        assert body["stale"] is False and len(enum_runs) == before
    finally:
        pim._ELIGIBLE_CACHE.clear()
        pim._REFRESH_IN_PROGRESS.clear()


async def test_warm_returns_false_when_every_call_raised_http_exception(warm_env, monkeypatch):
    async def http_fail(*_a, **_k):
        raise HTTPException(status_code=401, detail="x")
    monkeypatch.setattr(pim, "list_eligible", http_fail)
    monkeypatch.setattr(pim, "list_active", http_fail)
    assert await pim.warm_pim("server-start") is False


def test_conftest_keeps_tests_off_the_real_token_cache():
    assert pim.has_cached_account is not auth.has_cached_account  # the autouse fixture replaced the name in api.pim
    assert pim.has_cached_account() is False


async def test_lifespan_with_a_cached_account_schedules_the_warm_once_before_yield(monkeypatch):
    import server
    seen = []
    monkeypatch.setattr(pim, "has_cached_account", lambda: True)
    monkeypatch.setattr(pim, "schedule_warm", lambda reason: seen.append(reason))
    async with server._lifespan(server.app):
        assert seen == ["server-start"]
    assert seen == ["server-start"]
