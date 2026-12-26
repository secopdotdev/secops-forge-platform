"""Tests for the falcon-rtr-run AddonSpec (AF-13, OD-1 auto-pick tests).

Replaces the previous stub test file.
"""
from __future__ import annotations

import sys

import pytest

from shared.addons.context import AddonContext
from shared.addons.dispatch import call_addon
from shared.addons.registry import discover_addon_tree
from shared.result import RtrResultRow

DEV = "f" * 32


def _addon(i="falcon-rtr-run"):
    return {a.id: a for a in discover_addon_tree()}[i]


def _m(i="falcon-rtr-run"):
    return sys.modules[_addon(i).run.__module__]


def _ctx(**kw):
    return AddonContext(env={"FALCON_RW_CLIENT_ID": "i", "FALCON_RW_CLIENT_SECRET": "s",
                             "FALCON_CLOUD": "us-1"}, **kw)


def test_falcon_rtr_run_addon_registered():
    addons = {a.id: a for a in discover_addon_tree()}
    assert "falcon-rtr-run" in addons
    spec = addons["falcon-rtr-run"]
    assert spec.category == "response"
    assert spec.tier == "rw"
    assert spec.requires_admin_ack  # AF-13
    assert spec.input is not None
    assert spec.emits_per_target_progress


@pytest.mark.asyncio
async def test_rtr_run_ambiguous_hostname_auto_picks_latest_at_stage(monkeypatch):  # OD-1
    lm = _m()._rtr

    async def resolve(hosts):
        return ["new" + "0" * 29], [RtrResultRow(device_id="new" + "0" * 29, command="", status="ok",
                                                 detail="host-a: 2 candidates; auto-selected newest last_seen")]
    monkeypatch.setattr(lm, "_resolve_hostnames_for_script", resolve)
    monkeypatch.setattr(lm, "_resolve_hostnames_via_shared", lambda h: pytest.fail("strict resolver used"))
    rows = await call_addon(_addon("falcon-rtr-run"), _ctx(),
                            params={"command": "ls", "tier": "read"},
                            dry_run=True, input_text="hostname\nhost-a\n")
    assert rows[-1]["target_id"] == "host-a" and rows[-1]["status"] == "dry-run"
    assert rows[-1]["device_id"].startswith("new") and "auto-selected" in rows[-1]["detail"]


@pytest.mark.asyncio
async def test_rtr_run_unresolvable_hostname_still_refused(monkeypatch):
    lm = _m()._rtr

    async def resolve(hosts):
        return [], [RtrResultRow.error(device_id=hosts[0], detail="0 matches")]
    monkeypatch.setattr(lm, "_resolve_hostnames_for_script", resolve)
    rows = await call_addon(_addon("falcon-rtr-run"), _ctx(),
                            params={"command": "ls", "tier": "read"},
                            dry_run=True, input_text="hostname\nhost-a\n")
    assert rows[0]["target_id"] == "host-a" and rows[0]["status"] == "error"


@pytest.mark.asyncio
async def test_rtr_run_submit_credentialed_real_execute_rtr_chain(monkeypatch):
    """CREDENTIALED-branch test (global-constraints rule): does NOT patch execute_rtr
    itself. Builds an autospec'd FalconClient (returned by a patched
    FalconClient.from_credentials construction seam -- ONE FALCON PATH:
    ctx.client("falcon", write=True) resolves a real (client_id, secret, base_url)
    triple from _ctx()'s env via AddonContext._build_write, and FalconClient.
    from_credentials is the network boundary) and lets the real
    execute_for_targets -> execute_rtr -> _run_batch_read chain run, proving
    ctx.client("falcon", write=True)'s FalconClient and execute_rtr's
    (falcon, device_ids, commands, tier, ...) signature actually interoperate -- the
    exact gap a lambda *a, **k stub on execute_rtr would mask.

    R-14 seam rename: previously patched lm._build_rtr (retired dead code); now
    patches lm.FalconClient.from_credentials, the construction seam ctx.client(
    "falcon", write=True) actually calls (lm.FalconClient IS the same
    shared.platform.falcon.FalconClient class the registry loads).
    """
    from unittest.mock import AsyncMock, create_autospec

    lm = _m()._rtr
    falcon = create_autospec(lm.FalconClient, instance=True)

    def _call_raw(service_class, method, **kw):
        if method == "batch_init_sessions":
            return {"batch_id": "b1", "combined": {"resources": {DEV: {"session_id": "s1"}}}}
        assert method == "batch_command"
        return {"combined": {"resources": {DEV: {"complete": True, "stdout": "ok-out"}}}}

    falcon.call_raw = AsyncMock(side_effect=_call_raw)
    falcon.call = AsyncMock(return_value=[])  # delete_session teardown
    build_calls = []

    def _fake_from_credentials(**kw):
        build_calls.append((kw["client_id"], kw["client_secret"], kw.get("base_url")))
        return falcon

    monkeypatch.setattr(lm.FalconClient, "from_credentials", _fake_from_credentials)

    seen = []
    rows = await call_addon(
        _addon("falcon-rtr-run"),
        _ctx(progress=lambda t, s, d="", **e: seen.append((t, s))),
        params={"command": "ps", "tier": "read"},
        dry_run=False, input_text=f"device_id\n{DEV}\n",
    )
    assert build_calls == [("i", "s", "https://api.crowdstrike.com")]
    assert [(r["target_id"], r["status"]) for r in rows] == [(DEV, "ok")]
    assert seen == [(DEV, "ok")]
