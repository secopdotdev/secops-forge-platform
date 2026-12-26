"""Tests for falcon-rtr-script and falcon-rtr-run addons (AF-01, AF-03, AF-13, OD-1).

Replaces the previous stub test file — all tests here target the in-process
execute_rtr wiring and the OD-1 auto-pick resolution behaviour.
"""
from __future__ import annotations

import sys

import pytest

from shared.addons.context import AddonContext
from shared.addons.dispatch import call_addon
from shared.addons.registry import discover_addon_tree
from shared.result import RtrResultRow

DEV = "f" * 32


def _addon(i="falcon-rtr-script"):
    return {a.id: a for a in discover_addon_tree()}[i]


def _m(i="falcon-rtr-script"):
    return sys.modules[_addon(i).run.__module__]


def _ctx(**kw):
    return AddonContext(env={"FALCON_RW_CLIENT_ID": "i", "FALCON_RW_CLIENT_SECRET": "s",
                             "FALCON_CLOUD": "us-1"}, **kw)


def test_spec_has_input_script_and_admin_ack():
    a = _addon()
    assert a.requires_admin_ack and a.input.kind == "csv" and a.script is not None
    assert _addon("falcon-rtr-run").requires_admin_ack  # AF-13


@pytest.mark.asyncio
async def test_script_submit_uploads_runs_and_cleans_up(monkeypatch):
    """Seam rename (ONE FALCON PATH): the construction seam was
    lm._build_rtr (retired dead code); execute_for_targets now builds its write-scope
    client via ctx.client("falcon", write=True), which resolves through
    AddonContext._build_write -> lm.FalconClient.from_credentials for the "falcon"
    platform kind."""
    lm = _m()._rtr
    calls = []

    def _fake_from_credentials(**kw):
        calls.append(("build", (kw["client_id"], kw["client_secret"], kw.get("base_url"))))
        return "falcon-client"

    monkeypatch.setattr(lm.FalconClient, "from_credentials", _fake_from_credentials)

    async def execute(falcon, ids, commands, tier, **kw):
        calls.append(("exec", ids, commands[0].startswith("runscript -CloudFile="), tier,
                      kw["script_body"]))
        rows = [RtrResultRow(device_id=d, command=commands[0], status="ok", detail="") for d in ids]
        for d in ids:
            kw["on_host_done"](d, [r for r in rows if r.device_id == d])
        return rows
    monkeypatch.setattr(lm, "execute_rtr", execute)
    seen = []
    rows = await call_addon(_addon(), _ctx(progress=lambda t, s, d="", **e: seen.append((t, s))),
                            params={}, dry_run=False, input_text=f"device_id\n{DEV}\n",
                            script_text="Get-Date")
    assert ("build", ("i", "s", "https://api.crowdstrike.com")) in calls
    assert ("exec", [DEV], True, "admin", "Get-Date") in calls
    assert [(r["target_id"], r["status"]) for r in rows] == [(DEV, "ok")]
    assert seen == [(DEV, "ok")]


@pytest.mark.asyncio
async def test_script_submit_credentialed_real_execute_rtr_chain(monkeypatch):
    """CREDENTIALED-branch test (global-constraints rule): does NOT patch execute_rtr
    itself, only _rtr's FalconPy service classes via an autospec'd FalconClient --
    proves ctx.client("falcon", write=True)'s FalconClient and execute_rtr's new
    (falcon, device_ids, commands, tier, ...) signature actually interoperate through
    the real chain (execute_for_targets -> execute_rtr ->
    _upload_script/_run_on_host/_cleanup_script), the exact gap a lambda *a, **k stub
    on execute_rtr would mask.

    Seam rename (ONE FALCON PATH): previously patched
    lm._build_rtr (retired dead code); now patches lm.FalconClient.from_credentials,
    the construction seam ctx.client("falcon", write=True) actually calls.
    """
    from unittest.mock import AsyncMock, create_autospec

    lm = _m()._rtr
    falcon = create_autospec(lm.FalconClient, instance=True)

    def _call(service_class, method, **kw):
        if method == "create_scripts_v2":
            return [{"id": "uploaded-script-id"}]
        if method == "delete_scripts":
            assert kw == {"ids": "uploaded-script-id"}
            return []
        if method == "init_session":
            return [{"session_id": "sess-1"}]
        if method in ("execute_admin_command",):
            return [{"cloud_request_id": "req-1", "sequence_id": 1}]
        if method == "check_admin_command_status":
            return [{"complete": True, "stdout": "done"}]
        if method == "delete_session":
            return []
        raise AssertionError(f"unexpected falcon.call({service_class}, {method!r})")

    falcon.call = AsyncMock(side_effect=_call)
    monkeypatch.setattr(lm.FalconClient, "from_credentials", lambda **kw: falcon)

    seen = []
    rows = await call_addon(
        _addon(), _ctx(progress=lambda t, s, d="", **e: seen.append((t, s))),
        params={}, dry_run=False, input_text=f"device_id\n{DEV}\n",
        script_text="Get-Date",
    )
    assert [(r["target_id"], r["status"]) for r in rows] == [(DEV, "ok")]
    assert seen == [(DEV, "ok")]


@pytest.mark.asyncio
async def test_script_required_and_never_fabricates_success():
    from shared.addons.inputs import AddonInputError
    with pytest.raises(AddonInputError, match="script"):
        await call_addon(_addon(), _ctx(), params={}, dry_run=False,
                         input_text=f"device_id\n{DEV}\n", script_text="  ")


@pytest.mark.asyncio
async def test_ambiguous_hostname_auto_picks_latest_at_stage(monkeypatch):  # OD-1
    lm = _m()._rtr

    async def resolve(hosts):
        return ["new" + "0" * 29], [RtrResultRow(device_id="new" + "0" * 29, command="", status="ok",
                                                 detail="host-a: 2 candidates; auto-selected newest last_seen")]
    monkeypatch.setattr(lm, "_resolve_hostnames_for_script", resolve)
    monkeypatch.setattr(lm, "_resolve_hostnames_via_shared", lambda h: pytest.fail("strict resolver used"))
    rows = await call_addon(_addon(), _ctx(), params={}, dry_run=True,
                            input_text="hostname\nhost-a\n", script_text="Get-Date")
    assert rows[-1]["target_id"] == "host-a" and rows[-1]["status"] == "dry-run"
    assert rows[-1]["device_id"].startswith("new") and "auto-selected" in rows[-1]["detail"]


@pytest.mark.asyncio
async def test_unresolvable_hostname_still_refused(monkeypatch):
    lm = _m()._rtr

    async def resolve(hosts):
        return [], [RtrResultRow.error(device_id=hosts[0], detail="0 matches")]
    monkeypatch.setattr(lm, "_resolve_hostnames_for_script", resolve)
    rows = await call_addon(_addon(), _ctx(), params={}, dry_run=True,
                            input_text="hostname\nhost-a\n", script_text="Get-Date")
    assert rows[0]["target_id"] == "host-a" and rows[0]["status"] == "error"


@pytest.mark.asyncio
async def test_rtr_run_tier_must_match_command():
    from shared.addons.inputs import AddonInputError
    with pytest.raises(AddonInputError, match="tier"):
        await call_addon(_addon("falcon-rtr-run"), _ctx(),
                         params={"command": "runscript -Raw=x", "tier": "read"},
                         dry_run=True, input_text=f"device_id\n{DEV}\n")
