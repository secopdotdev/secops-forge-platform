"""Regression tests for gap-035: POST /api/pim/activate times out client-side on
large live activations even though the server-side writes succeed.

A ``confirm=true`` SUBMIT for a large role set can take minutes
server-side (roleAssignmentScheduleRequests writes are non-idempotent and run
strictly sequentially -- several seconds each, by design, never parallelized). That
exceeds the FORGE client's 300000ms AbortSignal in
``docs/app-prototype.html``'s ``pimStageThenSubmit`` ``onConfirm`` -- the
server completes with 200/50-of-50, but the browser aborts at 300s and shows
"PIM: SUBMIT request failed" on a SUCCESSFUL privileged activation, and
``loadPimData()`` never refreshes.

Fix (Option A, async job): ``POST /activate`` with ``confirm=true`` now
dispatches the existing sequential ``_activate_set()`` core as a FastAPI
BackgroundTask and returns 202 + ``{job_id, status, total, done}``
immediately. ``GET /activate/status/{job_id}`` is the poll target. STAGE /
dry-run (``confirm=false``) is unchanged -- still synchronous 200.

Hermetic: mocks ``_activator`` exactly like ``tests/test_api_pim.py`` (no
network, no auth, no real DPAPI cache). Two test styles are used deliberately:

- ``AsyncClient`` over ``ASGITransport`` for the on-the-wire contract (status
  codes, JSON shape, 404 on an unknown job_id). NOTE: Starlette runs
  ``BackgroundTasks`` to completion as part of the same ASGI call before the
  response is handed back to the test client, so by the time
  ``await client.post(...)`` returns, the job is ALREADY "complete" over this
  transport -- this transport therefore cannot observe the "running" state and
  is used only to verify the final/poll contract.
- Direct calls to ``pim_mod.activate(req, BackgroundTasks())`` (NOT awaiting
  the returned ``BackgroundTasks`` until explicitly done) to observe the
  job in its "running" state BEFORE the background write loop executes --
  this is what actually proves the request returns before the writes finish.
"""
from __future__ import annotations

import asyncio

import pytest
from httpx import ASGITransport, AsyncClient
from fastapi import BackgroundTasks

import api.pim as pim_mod
from server import app
from tests.forge_client import forge_headers

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def _tmp_pim_state(tmp_path, monkeypatch):
    """Redirect PIM settings/disk cache to tmp paths; clear in-memory caches +
    activation jobs around each test (mirrors test_pim_gap023_activate_timeout.py)."""
    path = tmp_path / "pim-settings.json"
    monkeypatch.setattr("shared.config.pim_settings_path", lambda: path)
    monkeypatch.setattr(pim_mod, "_DISK_CACHE_PATH", tmp_path / "pim-eligible-cache.json")
    for var in ("PIM_IR_ROLES", "PIM_EXCLUDED_ROLES",
                "PIM_DEFAULT_DURATION_HOURS", "PIM_IR_DURATION_HOURS",
                "PIM_REQUEST_ENTRA", "PIM_REQUEST_ARM"):
        monkeypatch.delenv(var, raising=False)
    pim_mod._ELIGIBLE_CACHE.clear()
    pim_mod._ACTIVATE_JOBS.clear()
    yield
    pim_mod._ELIGIBLE_CACHE.clear()
    pim_mod._ACTIVATE_JOBS.clear()


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


def _fake_eligible(n: int = 1):
    return [
        {"plane": "entra", "role_definition_id": f"rdef-{i}", "display_name": f"Role {i}",
         "scope": "/", "scope_label": "Directory", "max_duration_hours": 8.0,
         "eligibility_end": None}
        for i in range(n)
    ]


def _fake_act(eligible=None, activate_one=None):
    from unittest.mock import AsyncMock, MagicMock
    act = MagicMock()
    act.me = {"userPrincipalName": "user@example.com"}
    act.arm_error = None
    act.arm_incomplete = None
    act.list_eligible = AsyncMock(return_value=eligible if eligible is not None else _fake_eligible())
    act.activate_one = activate_one or AsyncMock(return_value={"status": "activated"})
    return act


# --- on-the-wire contract (final state, via AsyncClient) --------------------

async def test_confirm_true_returns_202_with_job_id(client):
    from unittest.mock import AsyncMock
    fake = _fake_act(eligible=_fake_eligible(1))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(pim_mod, "_activator", AsyncMock(return_value=fake))
        r = await client.post("/api/pim/activate", json={
            "justification": "test", "roles": [{"id": "entra|rdef-0|/"}],
            "confirm": True})
    assert r.status_code == 202
    body = r.json()
    assert "job_id" in body and body["status"] in ("running", "complete")
    assert body["total"] == 1


async def test_status_endpoint_reports_complete_with_results(client):
    from unittest.mock import AsyncMock
    fake = _fake_act(eligible=_fake_eligible(1))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(pim_mod, "_activator", AsyncMock(return_value=fake))
        r = await client.post("/api/pim/activate", json={
            "justification": "test", "roles": [{"id": "entra|rdef-0|/"}],
            "confirm": True})
        job_id = r.json()["job_id"]
        status = await client.get(f"/api/pim/activate/status/{job_id}")
    assert status.status_code == 200
    body = status.json()
    assert body["status"] == "complete"
    assert body["done"] == body["total"] == 1
    assert body["dry_run"] is False
    assert len(body["results"]) == 1
    fake.activate_one.assert_awaited_once()


async def test_status_unknown_job_id_returns_404(client):
    r = await client.get("/api/pim/activate/status/does-not-exist")
    assert r.status_code == 404


async def test_dry_run_stays_synchronous_200(client):
    """confirm=false (STAGE) is unaffected by the async-job change."""
    from unittest.mock import AsyncMock
    fake = _fake_act(eligible=_fake_eligible(1))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(pim_mod, "_activator", AsyncMock(return_value=fake))
        r = await client.post("/api/pim/activate", json={
            "justification": "test", "roles": [{"id": "entra|rdef-0|/"}],
            "confirm": False})
    assert r.status_code == 200
    body = r.json()
    assert body["dry_run"] is True
    # dry_run gates the engine's own live-write behavior (dry_run=True is passed
    # to _activator); activate_one is still called here, same as the existing
    # test_activate_dry_run_does_not_submit in tests/test_api_pim.py.


async def test_seen_pairs_dedup_guard_survives_async_path(client):
    """gap-030's dedup guard (one activate_one call per (selection, tenant_id)
    pair) must still hold when the activation runs through the async job path,
    not just through the old synchronous call."""
    from unittest.mock import AsyncMock
    role = _fake_eligible(1)[0]
    role["tenant_id"] = "tenant-a"
    fake = _fake_act(eligible=[dict(role), dict(role)])  # duplicate entry, same pair
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(pim_mod, "_activator", AsyncMock(return_value=fake))
        r = await client.post("/api/pim/activate", json={
            "justification": "test", "roles": [{"id": "entra|rdef-0|/"}],
            "confirm": True})
        job_id = r.json()["job_id"]
        status = await client.get(f"/api/pim/activate/status/{job_id}")
    assert status.json()["done"] == 1  # one selection, deduped to one activation
    fake.activate_one.assert_awaited_once()


# --- state-machine proof: request returns BEFORE the background writes finish

async def test_activate_returns_before_background_writes_complete(monkeypatch):
    """Directly exercises pim_mod.activate() without executing the returned
    BackgroundTasks -- proves the 202 response (and job="running", done=0) is
    produced before a single write has run, which the ASGITransport tests
    above cannot observe (Starlette runs background tasks to completion inside
    the same request/response cycle over that transport).
    """
    release = asyncio.Event()
    call_count = 0

    async def _slow_activate_one(*_a, **_kw):
        nonlocal call_count
        call_count += 1
        await release.wait()
        return {"status": "activated"}

    fake = _fake_act(eligible=_fake_eligible(2), activate_one=_slow_activate_one)
    from unittest.mock import AsyncMock
    monkeypatch.setattr(pim_mod, "_activator", AsyncMock(return_value=fake))

    req = pim_mod.ActivateRequest(
        justification="test",
        roles=[pim_mod._RoleSel(id="entra|rdef-0|/"), pim_mod._RoleSel(id="entra|rdef-1|/")],
        confirm=True,
    )
    bg = BackgroundTasks()
    resp = await pim_mod.activate(req, bg)

    assert resp.status_code == 202
    import json as _json
    body = _json.loads(bytes(resp.body))
    job_id = body["job_id"]
    job = pim_mod._ACTIVATE_JOBS[job_id]
    assert job["status"] == "running"
    assert job["done"] == 0
    assert call_count == 0  # not one write has happened yet

    release.set()
    await bg()  # now actually run the background job to completion

    assert job["status"] == "complete"
    assert job["done"] == job["total"] == 2
    assert call_count == 2
