"""Fail-back for probes the gate used to replay as healthy while half of their calls failed.

A probe could be stored as ``ok=True`` while the ARM listing or tenant discovery behind it failed.
Both now count as gate failures (15/30/60 min backoff).
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from api import pim
from shared import pim_engine
from shared.pim_engine import WebPIMActivator
from shared.probe_gate import ProbeGate


@pytest.fixture
def clk(monkeypatch):
    c = [0.0]
    monkeypatch.setattr(pim, "GATE", ProbeGate(clock=lambda: c[0]))
    monkeypatch.setenv("AZURE_CLIENT_ID", "cid-1")
    monkeypatch.setattr(pim, "_build_app", lambda: MagicMock())
    return c


def _session_runs(monkeypatch, degraded: bool):
    discover = AsyncMock(return_value=(["t"], {}, degraded))
    monkeypatch.setattr(pim, "_activator", AsyncMock(return_value=SimpleNamespace(me={"id": "x"})))
    monkeypatch.setattr(pim, "_discover_tenants", discover)
    return discover


async def _session_count_at(clk, discover, times):
    out = []
    for t in times:
        clk[0] = float(t)
        await pim._resolve_session(MagicMock())
        out.append(discover.await_count)
    return out


async def test_session_probe_with_degraded_discovery_backs_off(clk, monkeypatch):
    discover = _session_runs(monkeypatch, True)
    counts = await _session_count_at(clk, discover, [0, 899, 900, 2699, 2700])
    assert counts == [1, 1, 2, 2, 3]


async def test_session_probe_healthy_keeps_the_15_min_interval(clk, monkeypatch):
    discover = _session_runs(monkeypatch, False)
    counts = await _session_count_at(clk, discover, [0, 899, 900, 1799, 1800])
    assert counts == [1, 1, 2, 2, 3]


def _web_activator(arm_exc=None):
    act = WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True)
    act._list_active_entra_jit_roles = AsyncMock(return_value=[])
    act._ensure_scope_names = AsyncMock(return_value=None)
    act._arm_all = AsyncMock(side_effect=arm_exc) if arm_exc else AsyncMock(return_value=[])
    return act


def _status_error(code: int) -> httpx.HTTPStatusError:
    req = httpx.Request("GET", "https://example.invalid/x")
    return httpx.HTTPStatusError("bad", request=req, response=httpx.Response(code, request=req))


def test_arm_signin_note_wording():
    assert pim_engine._arm_signin_note(_status_error(400)) == (
        "ARM (Azure Resource Manager) sign-in unavailable — "
        "re-authenticate to include Azure resource roles (HTTP 400).")
    assert pim_engine._arm_signin_note(RuntimeError("x")).endswith("(RuntimeError).")


async def test_active_arm_failure_sets_the_note():
    act = _web_activator(_status_error(400))
    assert await act.list_active() == []
    assert act.active_arm_error == pim_engine._arm_signin_note(_status_error(400))


async def test_active_arm_success_has_no_note_and_keeps_interval(clk, monkeypatch):
    act = _web_activator()
    assert await act.list_active() == []
    assert act.active_arm_error is None
    monkeypatch.setattr(pim, "_activator", AsyncMock(return_value=act))
    runs = AsyncMock(wraps=pim._list_active_all_tenants)
    monkeypatch.setattr(pim, "_list_active_all_tenants", runs)
    monkeypatch.setattr(pim, "_resolve_session",
                        AsyncMock(return_value=(None, "u", None, ["t"], {}, False)))
    for t in (0, 899, 900):
        clk[0] = float(t)
        await pim.list_active()
    assert runs.await_count == 2


async def test_active_arm_failure_backs_off_pim_active(clk, monkeypatch):
    act = _web_activator(_status_error(400))
    monkeypatch.setattr(pim, "_activator", AsyncMock(return_value=act))
    runs = AsyncMock(wraps=pim._list_active_all_tenants)
    monkeypatch.setattr(pim, "_list_active_all_tenants", runs)
    monkeypatch.setattr(pim, "_resolve_session",
                        AsyncMock(return_value=(None, "u", None, ["t"], {}, False)))
    seen = []
    for t in (0, 899, 900, 2699, 2700):
        clk[0] = float(t)
        body = await pim.list_active()
        seen.append(runs.await_count)
    assert seen == [1, 1, 2, 2, 3]
    assert body["tenant_notes"]


async def test_cancel_arm_roles_still_gets_an_empty_list_on_failure():
    act = _web_activator(_status_error(400))
    assert await act._list_active_arm_jit_roles() == []
