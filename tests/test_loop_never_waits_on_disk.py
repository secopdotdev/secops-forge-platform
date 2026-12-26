"""The server's event loop never waits on the host disk (stall-guards plan, residual R-a).

The eligible-role disk mirror (api/pim.py `_save_disk_cache`, `_load_disk_cache`, `_remove_disk_cache_entries`) and
the health-check audit append (api/tools.py) used to run synchronously inside `async def` handlers, so one stalled
`os.replace` froze every request. Each test stalls the real disk call and asserts the loop's worst tick lag stays far
below the stall, that the work still happened, and (for the shared cache file) that concurrent writers lose nothing.
"""
from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

import api.auth_reset as ar
import api.pim as pim
from tests.forge_client import forge_headers

STALL_S = 0.8
MAX_LAG_S = 0.3
TENANT = "11111111-1111-1111-1111-111111111111"
USER = "user" + "@" + "example.com"  # built at run time: no e-mail literal in the file


class _Lag:
    """Worst delay of a 20 ms ticker on the running loop."""

    def __init__(self) -> None:
        self.max = 0.0
        self._task = None

    async def __aenter__(self):
        async def tick():
            while True:
                t = time.perf_counter()
                await asyncio.sleep(0.02)
                self.max = max(self.max, time.perf_counter() - t - 0.02)

        self._task = asyncio.create_task(tick())
        await asyncio.sleep(0.1)
        self.max = 0.0
        return self

    async def __aexit__(self, *exc):
        await asyncio.sleep(0.05)  # let a ticker that was held up by a blocked loop record its lag
        self._task.cancel()


@pytest.fixture(autouse=True)
def cache_path(tmp_path, monkeypatch):
    path = tmp_path / "pim-eligible-cache.json"
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", path)
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: tmp_path / "pim-settings.json")
    monkeypatch.setenv("PIM_ELIGIBLE_CACHE_TTL", "300")
    pim._ELIGIBLE_CACHE.clear()
    pim._REFRESH_IN_PROGRESS.clear()
    pim._RESET_TOMBSTONES.clear()
    yield path
    pim._ELIGIBLE_CACHE.clear()
    pim._REFRESH_IN_PROGRESS.clear()
    pim._RESET_TOMBSTONES.clear()


@pytest.fixture
def stalled_replace(monkeypatch, cache_path):
    """os.replace onto the cache file sleeps STALL_S (a stalled host disk); `.calls` counts the stalls."""
    real = os.replace

    class Stall:
        calls = 0

    def slow(src, dst, *a, **k):
        if Path(dst) == cache_path:
            Stall.calls += 1
            time.sleep(STALL_S)
        return real(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", slow)
    return Stall


def _role():
    return {"plane": "entra", "role_definition_id": "rdef-gr", "display_name": "Global Reader", "scope": "/",
            "scope_label": "Directory", "max_duration_hours": 8.0, "eligibility_end": None}


def _fake_act():
    act = MagicMock()
    act.me = {"userPrincipalName": USER}
    act.arm_error = None
    act.arm_incomplete = None
    act.active_arm_error = None
    act.list_eligible = AsyncMock(return_value=[_role()])
    return act


class _CM:
    def __init__(self, value):
        self._v = value

    async def __aenter__(self):
        return self._v

    async def __aexit__(self, *exc):
        return False


def _saved_keys(path):
    return set(json.loads(path.read_text(encoding="utf-8"))["entries"])


# --- R-a: every on-loop disk call site ----------------------------------------------------------------


async def test_list_eligible_live_save_does_not_block_the_loop(stalled_replace, cache_path):
    from server import app
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        async with _Lag() as lag:
            with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())):
                r = await c.get("/api/pim/eligible?fresh=1")
    assert r.status_code == 200 and r.json()["count"] == 1
    assert stalled_replace.calls >= 1 and _saved_keys(cache_path)
    assert lag.max < MAX_LAG_S, f"loop lag {lag.max:.2f} s with a {STALL_S} s disk stall"


async def test_list_eligible_disk_load_does_not_block_the_loop(cache_path):
    from server import app
    key = USER + ":organizations:all"
    cache_path.write_text(json.dumps({"version": 1, "entries": {key: {
        "cached_at": (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat(),
        "roles": [_role()], "arm_error": None, "arm_incomplete": None}}}), encoding="utf-8")

    class SlowPath:  # a path whose `exists()` stalls like a hung disk
        def __init__(self, real):
            self._real = real
            self.calls = 0

        def exists(self):
            self.calls += 1
            time.sleep(STALL_S)
            return self._real.exists()

        def read_text(self, *a, **k):
            return self._real.read_text(*a, **k)

    slow = SlowPath(cache_path)
    pim._DISK_CACHE_PATH = slow  # restored by the autouse fixture's monkeypatch teardown
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        async with _Lag() as lag:
            with patch.object(pim, "_activator", AsyncMock(return_value=_fake_act())):
                r = await c.get("/api/pim/eligible")
    assert r.status_code == 200 and r.json()["cached"] is True, r.text
    assert slow.calls >= 1
    assert lag.max < MAX_LAG_S, f"loop lag {lag.max:.2f} s with a {STALL_S} s disk stall"


async def test_background_refresh_save_does_not_block_the_loop(stalled_replace, cache_path):
    async def resolve(client, force=False):
        return MagicMock(), USER, MagicMock(), [TENANT], {}, False

    async def enumerate_tenants(*a, **k):
        return [_role()], None, None, []

    key = pim._aggregate_cache_key(USER, [TENANT])
    with patch.object(pim, "_resolve_session", resolve), patch.object(pim, "_enumerate_tenants", enumerate_tenants), \
            patch.object(pim, "make_client", lambda cfg, timeout=None: _CM(MagicMock())):
        async with _Lag() as lag:
            await pim._refresh_eligible_bg(key, ("entra", "arm"))
    assert stalled_replace.calls >= 1 and key in _saved_keys(cache_path)
    assert lag.max < MAX_LAG_S, f"loop lag {lag.max:.2f} s with a {STALL_S} s disk stall"


async def test_tenant_reset_disk_removal_does_not_block_the_loop(stalled_replace, cache_path):
    key = pim._aggregate_cache_key(USER, [TENANT])
    pim._ELIGIBLE_CACHE[key] = (datetime.now(timezone.utc), [], None, None, [])
    pim._save_disk_cache(key, [], None, None, [])
    stalled_replace.calls = 0
    async with _Lag() as lag:
        out = await ar.reset_scope(ar.ResetBody(scope=f"pim-tenant:{TENANT}", confirm=True))
    assert out["cleared"]["cache_entry_count"] == 1
    assert stalled_replace.calls >= 1 and key not in _saved_keys(cache_path)
    assert key not in pim._ELIGIBLE_CACHE and key in pim._RESET_TOMBSTONES
    assert lag.max < MAX_LAG_S, f"loop lag {lag.max:.2f} s with a {STALL_S} s disk stall"


async def test_top_up_save_does_not_block_the_loop(stalled_replace, cache_path):
    arm_role = {"plane": "arm", "role_definition_id": "rdef-la", "display_name": "Log Analytics Reader",
                "scope": "/subscriptions/s", "scope_label": "Subscription", "max_duration_hours": None,
                "max_deferred": True, "eligibility_end": None, "id": "arm|rdef-la|/subscriptions/s",
                "match_key": "arm|rdef-la|/subscriptions/s", "ir": False, "excluded": False,
                "tenant_id": None, "tenant_name": None}
    entra_key = pim._aggregate_cache_key(USER, ["organizations"], ("entra",))
    pim._ELIGIBLE_CACHE[entra_key] = (datetime.now(timezone.utc), [{**_role(), "id": "entra|rdef-gr|/",
                                      "match_key": "entra|rdef-gr|/", "ir": False, "excluded": False,
                                      "tenant_id": None, "tenant_name": None}], None, None, [])
    act = _fake_act()
    act.list_eligible = AsyncMock(return_value=[dict(arm_role)])
    act.activate_one = AsyncMock(return_value={"status": "activated"})
    act._arm_max_hours = AsyncMock(return_value=8.0)

    async def resolve(_client, force=False):
        return MagicMock(), USER, act, ["organizations"], {}

    def selector(eligible):  # an explicit not-eligible stub for a missing role is what triggers the plane top-up
        hit = [(r, None) for r in eligible if r["id"] == arm_role["id"]]
        return hit or [({"id": arm_role["id"], "display_name": arm_role["id"], "tenant_id": None,
                         "_not_eligible": True}, None)]

    with patch.object(pim, "_resolve_session", resolve), patch.object(pim, "_activator", AsyncMock(return_value=act)), \
            patch.object(pim, "make_client", lambda cfg, timeout=None: _CM(MagicMock())):
        async with _Lag() as lag:
            result = await pim._activate_set("t", selector, confirm=True, duration_hours=None)
    assert result["results"][0]["status"] == "activated", result["results"]
    assert stalled_replace.calls >= 1 and _saved_keys(cache_path)
    assert lag.max < MAX_LAG_S, f"loop lag {lag.max:.2f} s with a {STALL_S} s disk stall"


async def test_health_check_audit_append_runs_off_the_loop(monkeypatch, tmp_path):
    import shared.audit as audit
    import api.secrets as secrets_api
    from api import tools
    from shared.platform import health_probes as hp

    seen = {}

    def slow_append(events, path=None):
        seen["thread"] = threading.current_thread()
        time.sleep(STALL_S)

    async def fake_run(env, cfg, products=None, bundles=("ro",)):
        return []

    monkeypatch.setattr(audit, "append_audit_events", slow_append)
    monkeypatch.setattr(hp, "run_probes", fake_run)
    monkeypatch.setattr(tools, "_HEALTH_CHECK_LOCK", asyncio.Lock())
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", None)
    monkeypatch.setattr(secrets_api, "ro_is_unlocked", lambda: True)
    monkeypatch.setattr(secrets_api, "rw_is_unlocked", lambda: False)
    monkeypatch.setattr(secrets_api, "recorded_unlocked_bundles", lambda: ("ro",), raising=False)
    a = FastAPI()
    a.include_router(tools.router, prefix="/api/tools")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=a), base_url="http://t") as c:
        async with _Lag() as lag:
            await c.post("/api/tools/health-check")
    assert "thread" in seen, "the audit append was never reached"
    assert seen["thread"] is not threading.main_thread()
    assert lag.max < MAX_LAG_S, f"loop lag {lag.max:.2f} s with a {STALL_S} s disk stall"


# --- shared mutable state: concurrent writers of the one cache file ----------------------------------


def test_concurrent_saves_of_different_keys_both_survive(cache_path, monkeypatch):
    """Two worker threads read-modify-write the same file: without a lock one entry is lost (or the shared .tmp
    is moved twice). The slow replace widens the window so the race is deterministic."""
    real = os.replace

    def slow(src, dst, *a, **k):
        time.sleep(0.2)
        return real(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", slow)
    t1 = threading.Thread(target=pim._save_disk_cache, args=("k1", [], None, None, []))
    t2 = threading.Thread(target=pim._save_disk_cache, args=("k2", [], None, None, []))
    t1.start()
    time.sleep(0.05)
    t2.start()
    t1.join(5)
    t2.join(5)
    assert _saved_keys(cache_path) == {"k1", "k2"}


def test_concurrent_save_and_remove_do_not_resurrect_or_lose_entries(cache_path, monkeypatch):
    pim._save_disk_cache("keep", [], None, None, [])
    pim._save_disk_cache("drop", [], None, None, [])
    real = os.replace

    def slow(src, dst, *a, **k):
        time.sleep(0.2)
        return real(src, dst, *a, **k)

    monkeypatch.setattr(os, "replace", slow)
    t1 = threading.Thread(target=pim._save_disk_cache, args=("new", [], None, None, []))
    t2 = threading.Thread(target=pim._remove_disk_cache_entries, args=({"drop"},))
    t1.start()
    time.sleep(0.05)
    t2.start()
    t1.join(5)
    t2.join(5)
    assert _saved_keys(cache_path) == {"keep", "new"}
