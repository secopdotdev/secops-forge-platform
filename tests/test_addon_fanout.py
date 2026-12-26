"""Workspace fan-out in the shared addon framework (spec.fan_out == "workspace").

Fakes only, no network: a recording stand-in for the MSAL confidential app (so each run's
token authority is observable) and plain async addon bodies. Covers AddonSpec.fan_out,
AddonContext.derive_for_workspace / client_for(workspace_id=) / warnings, call_addon's
fan-out + merge + partial-failure behaviour, and the route-level `warnings` key.
"""
from __future__ import annotations

import asyncio
import re

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.actions as act
from shared.addons.context import AddonContext, MissingCredentialsError
from shared.addons.dispatch import AddonExecutionError, call_addon
from shared.addons.spec import AddonSpec, ParamSpec
from shared.config import AppConfig
from shared.platform import tenancy

TA = "aaaaaaaa-0000-4000-8000-000000000001"
TB = "bbbbbbbb-0000-4000-8000-000000000002"
WA = "a1a1a1a1-0000-4000-8000-0000000000a1"
WB = "b2b2b2b2-0000-4000-8000-0000000000b2"
WA2 = "a3a3a3a3-0000-4000-8000-0000000000a3"

LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")


class _App:
    """Stand-in MSAL app that records which authority it was built for."""

    def __init__(self, tenant, cid, secret):
        self.tenant, self.cid, self.secret = tenant, cid, secret


@pytest.fixture
def conf_calls(monkeypatch):
    calls: list[tuple] = []

    def fake(tenant, cid, secret, cfg=None):
        calls.append((tenant, cid, secret))
        return _App(tenant, cid, secret)

    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake)
    return calls


def _env(workspaces: str = "", **extra) -> dict:
    env = {
        "SENTINEL_RO_CLIENT_ID": "sid", "SENTINEL_RO_CLIENT_SECRET": "ssecret",
        "DEFENDER_TENANT_ID": TA, "AZURE_TENANT_IDS": f"{TA},{TB}",
    }
    if workspaces:
        env["SENTINEL_WORKSPACES"] = workspaces
    env.update(extra)
    return env


TWO = f"{TA}={WA};{TB}={WB}"


async def _ctx(env: dict, **kw) -> AddonContext:
    return await AddonContext.from_env(AppConfig(), env=env, platforms=("sentinel",), **kw)


def _spec(run, **kw) -> AddonSpec:
    kw.setdefault("fan_out", "workspace")
    return AddonSpec(id="t-fan", title="T", category="hunt", run=run, summary="s", **kw)


def _rows_run(seen: list):
    async def run(ctx):
        seen.append(ctx)
        ws = ctx.workspace
        return [{"Name": f"row-{ws.workspace_id[:2] if ws else 'none'}", "N": 1}]
    return run


def _http_403(wid: str) -> httpx.HTTPStatusError:
    url = f"https://api.loganalytics.io/v1/workspaces/{wid}/query?access_token=SECRETQS"
    req = httpx.Request("POST", url)
    resp = httpx.Response(403, request=req, text="{}")
    return httpx.HTTPStatusError("403", request=req, response=resp)


# --- spec ---------------------------------------------------------------------

def test_fan_out_defaults_to_empty_and_is_validated():
    async def run(ctx):
        return []
    assert AddonSpec(id="x", title="T", category="hunt", run=run, summary="s").fan_out == ""
    with pytest.raises(ValueError, match="fan_out"):
        AddonSpec(id="x", title="T", category="hunt", run=run, summary="s", fan_out="tenant")


def test_fan_out_refused_on_write_tier():
    async def run(ctx, *, dry_run):
        return []
    for tier in ("rw", "auto_rw"):
        with pytest.raises(ValueError, match="fan_out"):
            AddonSpec(id="x", title="T", category="response", run=run, summary="s",
                      tier=tier, fan_out="workspace")


# --- no fan_out / 0 / 1 workspace: identical to today -----------------------------

@pytest.mark.asyncio
async def test_without_fan_out_runs_exactly_as_before(conf_calls):
    seen: list = []
    ctx = await _ctx(_env(TWO))
    out = await call_addon(_spec(_rows_run(seen), fan_out=""), ctx, params=None)
    assert seen == [ctx] and ctx.workspace is None and ctx.warnings == []
    assert out == [{"Name": "row-none", "N": 1}]
    assert conf_calls == [(TA, "sid", "ssecret")]  # only the prebuilt client; no per-tenant build


@pytest.mark.asyncio
async def test_fan_out_with_zero_workspaces_runs_once_on_the_unmodified_ctx(conf_calls):
    seen: list = []
    ctx = await _ctx(_env())
    out = await call_addon(_spec(_rows_run(seen)), ctx, params=None)
    assert seen == [ctx] and ctx.workspace is None
    assert out == [{"Name": "row-none", "N": 1}]


@pytest.mark.asyncio
async def test_fan_out_with_one_legacy_workspace_is_byte_identical(conf_calls):
    seen: list = []
    ctx = await _ctx(_env(SENTINEL_WORKSPACE_ID=WA))
    out = await call_addon(_spec(_rows_run(seen)), ctx, params=None)
    assert seen == [ctx] and ctx.workspace is None and ctx.sentinel._workspace_id == WA
    assert out == [{"Name": "row-none", "N": 1}]  # no Tenant/Workspace columns
    assert conf_calls == [(TA, "sid", "ssecret")]


@pytest.mark.asyncio
async def test_fan_out_with_one_explicit_workspace_runs_once_derived_without_columns(conf_calls):
    seen: list = []
    ctx = await _ctx(_env(f"{TB}={WB}"))
    out = await call_addon(_spec(_rows_run(seen)), ctx, params=None)
    assert len(seen) == 1 and seen[0] is not ctx
    assert seen[0].workspace.workspace_id == WB and seen[0].sentinel.app.tenant == TB
    assert out == [{"Name": "row-b2", "N": 1}]
    assert ctx.warnings == []


# --- 2 workspaces on 2 tenants ------------------------------------------------------

@pytest.mark.asyncio
async def test_two_workspaces_run_per_workspace_with_own_authority_and_merge(conf_calls):
    seen: list = []
    ctx = await _ctx(_env(TWO))
    out = await call_addon(_spec(_rows_run(seen)), ctx, params=None)
    by_ws = {c.workspace.workspace_id: c for c in seen}
    assert set(by_ws) == {WA, WB}
    for wid, tid in ((WA, TA), (WB, TB)):
        assert by_ws[wid].sentinel.app.tenant == tid  # token_tenant per run
        assert by_ws[wid].sentinel._workspace_id == wid
        assert by_ws[wid].workspace.tenant_id == tid
    assert out == [
        {"Tenant": TA, "Workspace": WA, "Name": "row-a1", "N": 1},
        {"Tenant": TB, "Workspace": WB, "Name": "row-b2", "N": 1},
    ]
    assert list(out[0])[:2] == ["Tenant", "Workspace"]
    assert ctx.warnings == []


@pytest.mark.asyncio
async def test_two_workspaces_on_one_tenant_each_bind_their_own_workspace(conf_calls):
    seen: list = []
    ctx = await _ctx(_env(f"{TA}={WA};{TA}={WA2}"))
    out = await call_addon(_spec(_rows_run(seen)), ctx, params=None)
    assert sorted(c.sentinel._workspace_id for c in seen) == sorted([WA, WA2])
    assert [r["Workspace"] for r in out] == [WA, WA2]


@pytest.mark.asyncio
async def test_column_name_clash_is_suffixed_never_overwritten(conf_calls):
    async def run(ctx):
        return [{"Tenant": "mine", "Workspace": "w", "X": 1}]
    ctx = await _ctx(_env(TWO))
    out = await call_addon(_spec(run), ctx, params=None)
    assert out[0] == {"Tenant_2": TA, "Workspace_2": WA, "Tenant": "mine", "Workspace": "w", "X": 1}
    assert out[1]["Tenant"] == "mine" and out[1]["Tenant_2"] == TB


# --- failures -----------------------------------------------------------------------

@pytest.mark.asyncio
async def test_one_workspace_403_keeps_the_other_rows_and_one_clear_warning(conf_calls):
    async def run(ctx):
        if ctx.workspace.workspace_id == WA:
            raise _http_403(WA)
        return [{"Name": "ok"}]
    ctx = await _ctx(_env(TWO))
    out = await call_addon(_spec(run), ctx, params=None)
    assert out == [{"Tenant": TB, "Workspace": WB, "Name": "ok"}]
    assert len(ctx.warnings) == 1
    w = ctx.warnings[0]
    assert LINE.match(w) and len(w) <= 200
    assert "HTTP 403 from api.loganalytics.io" in w and "Fix:" in w
    assert w.startswith("one tenant workspace failed: ")           # unnamed: a neutral label, never an id or a prefix
    assert not any(x[:8] in w for x in (WA, TA, WB, TB))
    assert "SECRETQS" not in w and "access_token" not in w


@pytest.mark.asyncio
async def test_all_workspaces_failing_raises_first_warning_plus_more(conf_calls):
    async def run(ctx):
        raise _http_403(ctx.workspace.workspace_id)
    ctx = await _ctx(_env(f"{TWO};{TB}={WA2}"))
    with pytest.raises(AddonExecutionError) as ei:
        await call_addon(_spec(run), ctx, params=None)
    msg = str(ei.value)
    assert msg.endswith(" (+2 more)") and "HTTP 403 from api.loganalytics.io" in msg
    assert msg.startswith("one tenant workspace failed: ") and not any(x[:8] in msg for x in (WA, TA, WB, TB))


@pytest.mark.asyncio
async def test_lighthouse_workspace_under_app_only_is_not_called_and_warns(conf_calls):
    seen: list = []
    ctx = await _ctx(_env(TWO, TENANT_ACCESS=f"{TB}=lighthouse@{TA}"))
    out = await call_addon(_spec(_rows_run(seen)), ctx, params=None)
    assert [c.workspace.workspace_id for c in seen] == [WA]  # addon never ran for the lighthouse workspace
    assert out == [{"Tenant": TA, "Workspace": WA, "Name": "row-a1", "N": 1}]
    assert ctx.warnings == [str(tenancy.LighthouseAppOnlyError(TB))]
    assert ctx.warnings[0] == (
        "one tenant is reachable only via Azure Lighthouse (signed-in user). "
        "Fix: use direct access for app-only runs, or run from a signed-in PIM session."
    )


@pytest.mark.asyncio
async def test_single_lighthouse_workspace_under_app_only_is_a_clear_error(conf_calls):
    seen: list = []
    ctx = await _ctx(_env(f"{TB}={WB}", TENANT_ACCESS=f"{TB}=lighthouse@{TA}"))
    with pytest.raises(AddonExecutionError, match="reachable only via Azure Lighthouse"):
        await call_addon(_spec(_rows_run(seen)), ctx, params=None)
    assert seen == []


@pytest.mark.parametrize("bad", ["csv,text\n1,2\n", {"a": 1}, [1, 2], [{"a": 1}, "x"]])
@pytest.mark.asyncio
async def test_non_row_output_is_a_loud_error(conf_calls, bad):
    async def run(ctx):
        return bad
    ctx = await _ctx(_env(TWO))
    with pytest.raises(AddonExecutionError) as ei:
        await call_addon(_spec(run), ctx, params=None)
    assert str(ei.value) == (
        "t-fan: output cannot be merged across workspaces. "
        "Fix: set fan_out only on row-returning addons."
    )


@pytest.mark.asyncio
async def test_system_exit_in_one_workspace_is_a_warning_not_a_crash(conf_calls):
    async def run(ctx):
        if ctx.workspace.workspace_id == WB:
            raise SystemExit("missing FOO")
        return [{"v": 1}]
    ctx = await _ctx(_env(TWO))
    out = await call_addon(_spec(run), ctx, params=None)
    assert [r["Workspace"] for r in out] == [WA]
    assert len(ctx.warnings) == 1 and "missing FOO" in ctx.warnings[0]
    assert ctx.warnings[0].startswith("one tenant workspace failed: ") and not any(x[:8] in ctx.warnings[0] for x in (WB, TB))


@pytest.mark.asyncio
async def test_malformed_workspace_config_is_a_clear_error(conf_calls):
    ctx = await _ctx(_env("not-a-pair"))
    with pytest.raises(AddonExecutionError, match="SENTINEL_WORKSPACES"):
        await call_addon(_spec(_rows_run([])), ctx, params=None)


@pytest.mark.asyncio
async def test_missing_credentials_path_is_unchanged(conf_calls):
    ran: list = []

    async def run(ctx):
        ran.append(1)
        return []
    ctx = await AddonContext.from_env(AppConfig(), env={}, platforms=("sentinel",))
    with pytest.raises(MissingCredentialsError):
        await call_addon(_spec(run, requires=("sentinel",)), ctx, params=None)
    assert ran == []


# --- tenant_ids (only when the addon already declares the param) ----------------------

@pytest.mark.asyncio
async def test_tenant_ids_param_filters_workspaces_when_declared(conf_calls):
    seen: list = []
    got: dict = {}

    async def run(ctx, tenant_ids=None):
        got["tenant_ids"] = tenant_ids
        return await _rows_run(seen)(ctx)
    spec = _spec(run, params=(ParamSpec("tenant_ids", "str", "Tenants"),))
    ctx = await _ctx(_env(TWO))
    out = await call_addon(spec, ctx, params={"tenant_ids": TB})
    assert [c.workspace.workspace_id for c in seen] == [WB]
    assert out == [{"Name": "row-b2", "N": 1}]  # single selected workspace: no extra columns
    assert got["tenant_ids"] == TB  # the addon still receives its own param


@pytest.mark.asyncio
async def test_tenant_ids_matching_nothing_is_a_clear_error(conf_calls):
    async def run(ctx, tenant_ids=None):
        return []
    spec = _spec(run, params=(ParamSpec("tenant_ids", "str", "Tenants"),))
    ctx = await _ctx(_env(TWO))
    other = "cccccccc-0000-4000-8000-000000000003"
    with pytest.raises(AddonExecutionError, match="no workspace is configured for the selected tenants"):
        await call_addon(spec, ctx, params={"tenant_ids": other})


# --- concurrency + ownership -----------------------------------------------------------

@pytest.mark.asyncio
async def test_concurrency_is_capped_at_four(conf_calls):
    live = peak = 0

    async def run(ctx):
        nonlocal live, peak
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0.02)
        live -= 1
        return [{"v": 1}]
    ws = ";".join(f"{TA}={i:08x}-0000-4000-8000-{i:012x}" for i in range(1, 8))
    ctx = await _ctx(_env(ws))
    out = await call_addon(_spec(run), ctx, params=None)
    assert len(out) == 7 and peak == 4


@pytest.mark.asyncio
async def test_aclose_closes_each_client_exactly_once(conf_calls):
    closed: list[str] = []
    seen: list = []

    async def run(ctx):
        seen.append(ctx)
        for name, c in (("sentinel", ctx.sentinel),):
            async def _close(_n=ctx.workspace.workspace_id):
                closed.append(_n)
            c.aclose = _close
        return [{"v": 1}]
    ctx = await _ctx(_env(TWO))
    prebuilt_closed: list[int] = []

    async def pre_close():
        prebuilt_closed.append(1)
    ctx.sentinel.aclose = pre_close
    await call_addon(_spec(run), ctx, params=None)
    assert sorted(closed) == sorted([WA, WB])
    assert prebuilt_closed == [1]
    # a derived context never closes anything itself
    await seen[0].aclose()
    assert sorted(closed) == sorted([WA, WB]) and prebuilt_closed == [1]


# --- ctx API ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_derive_for_workspace_shares_state_and_binds_sentinel(conf_calls):
    ctx = await _ctx(_env(TWO), tier="ro")
    ctx.job_id = "j1"
    ws = ctx.workspaces()[1]
    d = ctx.derive_for_workspace(ws)
    assert d.workspace is ws and d.job_id == "j1" and d.log is ctx.log and d.env is ctx.env
    assert d.progress is ctx.progress and d.warnings is ctx.warnings
    assert d.sentinel is ctx.client_for("sentinel", TB, workspace_id=WB)
    assert d.sentinel._workspace_id == WB and d.sentinel.app.tenant == TB
    assert ctx.sentinel is not d.sentinel  # the parent's prebuilt client is untouched
    assert "AddonContext(" in repr(d) and "ssecret" not in repr(d)


@pytest.mark.asyncio
async def test_client_for_cache_key_includes_the_workspace(conf_calls):
    ctx = await _ctx(_env(f"{TA}={WA};{TA}={WA2}"))
    a = ctx.client_for("sentinel", TA, workspace_id=WA)
    b = ctx.client_for("sentinel", TA, workspace_id=WA2)
    assert a is not b and a._workspace_id == WA and b._workspace_id == WA2
    assert ctx.client_for("sentinel", TA, workspace_id=WA) is a
    first = ctx.client_for("sentinel", TA)  # unchanged: best-effort first workspace
    assert first._workspace_id == WA and first is not a


@pytest.mark.asyncio
async def test_for_each_workspace_binds_each_workspace_of_a_shared_tenant(conf_calls):
    ctx = await _ctx(_env(f"{TA}={WA};{TA}={WA2}"))

    async def fn(ws, client):
        return client._workspace_id
    res = await ctx.for_each_workspace(fn)
    assert [r.value for r in res if r.ok] == [WA, WA2]


# --- route level -------------------------------------------------------------------------

def _route_client(monkeypatch, spec, env):
    orig = AddonContext.from_env

    async def fake(cfg, **kw):
        return await orig(AppConfig(), env=env, platforms=("sentinel",), tier=kw.get("tier", "ro"))

    monkeypatch.setattr(act.AddonContext, "from_env", fake)
    monkeypatch.setitem(act._ADDONS_BY_ID, spec.id, spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, spec.id, spec)
    app = FastAPI()
    app.include_router(act.router, prefix="/api/actions")
    return TestClient(app, raise_server_exceptions=False)


def test_route_includes_warnings_only_when_non_empty(monkeypatch, conf_calls):
    async def run(ctx):
        if ctx.workspace.workspace_id == WA:
            raise _http_403(WA)
        return [{"Name": "ok"}]
    resp = _route_client(monkeypatch, _spec(run), _env(TWO)).post("/api/actions/t-fan/run", json={})
    assert resp.status_code == 200
    body = resp.json()
    assert body["rows"] == [{"Tenant": TB, "Workspace": WB, "Name": "ok"}]
    assert body["columns"][:2] == ["Tenant", "Workspace"]
    assert len(body["warnings"]) == 1 and "HTTP 403 from api.loganalytics.io" in body["warnings"][0]


def test_route_omits_warnings_key_when_none(monkeypatch, conf_calls):
    async def run(ctx):
        return [{"Name": "ok"}]
    resp = _route_client(monkeypatch, _spec(run), _env(TWO)).post("/api/actions/t-fan/run", json={})
    assert resp.status_code == 200 and "warnings" not in resp.json()
    assert len(resp.json()["rows"]) == 2


def test_route_without_fan_out_is_byte_identical(monkeypatch, conf_calls):
    async def run(ctx):
        return [{"Name": "ok"}]
    resp = _route_client(monkeypatch, _spec(run, fan_out=""), _env(TWO)).post("/api/actions/t-fan/run", json={})
    assert resp.status_code == 200
    assert resp.json() == {
        "status": "ok", "output": "csv", "columns": ["Name"], "rows": [{"Name": "ok"}],
        "row_count": 1, "truncated": False, "csv_text": "Name\r\nok\r\n",
    }


def test_route_all_fail_is_422_with_the_first_warning(monkeypatch, conf_calls):
    async def run(ctx):
        raise _http_403(ctx.workspace.workspace_id)
    resp = _route_client(monkeypatch, _spec(run), _env(TWO)).post("/api/actions/t-fan/run", json={})
    assert resp.status_code == 422
    d = resp.json()["detail"]
    assert "HTTP 403 from api.loganalytics.io" in d and d.endswith("(+1 more)")


def test_route_non_row_output_is_422(monkeypatch, conf_calls):
    async def run(ctx):
        return {"a": 1}
    resp = _route_client(monkeypatch, _spec(run), _env(TWO)).post("/api/actions/t-fan/run", json={})
    assert resp.status_code == 422 and "cannot be merged across workspaces" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_job_result_stores_warnings_only_when_non_empty(monkeypatch, tmp_jobs_dir):
    """Fan-out is read-tier, so a write job never fans out; a warning an rw addon records
    on ctx.warnings is still stored with the job result (and absent when there is none)."""
    import json as _json
    import api.secrets as sec

    async def noisy(ctx, *, dry_run=False):
        ctx.warnings.append("x failed: y. Fix: z")
        return [{"device_id": "x", "status": "ok"}]

    async def quiet(ctx, *, dry_run=False):
        return [{"device_id": "x", "status": "ok"}]
    monkeypatch.setattr(sec, "rw_is_unlocked", lambda: True)
    monkeypatch.setattr(sec, "touch_rw_activity", lambda: None)
    monkeypatch.setattr("shared.audit.append_audit_event", lambda ev: None)
    results = {}
    for sid, fn in (("job-noisy", noisy), ("job-quiet", quiet)):
        spec = AddonSpec(id=sid, title="T", category="response", tier="rw", run=fn, summary="s")
        monkeypatch.setitem(act._ADDONS_BY_ID, sid, spec)
        monkeypatch.setitem(act._ALL_SPECS_BY_ID, sid, spec)
        resp = await act.submit_action(sid, act.RunBody(confirm=True))
        job_id = _json.loads(resp.body)["job_id"]
        await act._JOBS[job_id]
        results[sid] = (await act.get_job(sid, job_id))["result"]
    assert results["job-noisy"]["warnings"] == ["x failed: y. Fix: z"]
    assert "warnings" not in results["job-quiet"]


# --- ARM-based addons: sentinel_arm is rebound per tenant ---------------------------------

async def _arm_ctx(env: dict, platforms=("sentinel", "sentinel_arm")) -> AddonContext:
    return await AddonContext.from_env(AppConfig(), env=env, platforms=platforms)


@pytest.mark.asyncio
async def test_derive_for_workspace_binds_sentinel_arm_on_each_tenants_own_authority(conf_calls):
    ctx = await _arm_ctx(_env(TWO))
    da, db = (ctx.derive_for_workspace(w) for w in ctx.workspaces())
    assert da.sentinel_arm._app.tenant == TA and db.sentinel_arm._app.tenant == TB
    assert da.sentinel_arm is not db.sentinel_arm and da.sentinel_arm is not ctx.sentinel_arm
    assert da.sentinel_arm is ctx.client_for("sentinel_arm", TA)  # from the parent's read cache
    assert {(t, c, s) for t, c, s in conf_calls} >= {(TA, "sid", "ssecret"), (TB, "sid", "ssecret")}
    assert all((c, s) == ("sid", "ssecret") for _, c, s in conf_calls)  # one credential pair, N authorities


@pytest.mark.asyncio
async def test_derive_for_workspace_leaves_sentinel_arm_none_when_the_parent_has_none(conf_calls):
    ctx = await _arm_ctx(_env(TWO), platforms=("sentinel",))
    assert ctx.sentinel_arm is None
    assert all(ctx.derive_for_workspace(w).sentinel_arm is None for w in ctx.workspaces())
    assert not any(k[0] == "sentinel_arm" for k in ctx._read_clients)  # never built on demand


@pytest.mark.asyncio
async def test_derived_sentinel_arm_clients_are_closed_exactly_once_by_the_parent(conf_calls):
    closed: list[str] = []
    ctx = await _arm_ctx(_env(TWO))
    derived = [ctx.derive_for_workspace(w) for w in ctx.workspaces()]

    def hook(label, client):
        async def _close():
            closed.append(label)
        client.aclose = _close
    hook("parent", ctx.sentinel_arm)
    hook("A", derived[0].sentinel_arm)
    hook("B", derived[1].sentinel_arm)
    for d in derived:
        await d.aclose()  # derived: no-op
    assert closed == []
    await ctx.aclose()
    assert sorted(closed) == ["A", "B", "parent"]


@pytest.mark.asyncio
async def test_fan_out_workspace_list_does_not_need_the_prebuilt_sentinel_platform(conf_calls):
    """An addon that requires only sentinel_arm still fans out: the workspace list comes from
    SENTINEL_WORKSPACES (tenancy), not from any prebuilt sentinel client."""
    seen: list = []

    async def run(ctx):
        seen.append(ctx)
        return [{"Tenant_Arm": ctx.sentinel_arm._app.tenant}]
    ctx = await _arm_ctx(_env(TWO), platforms=("sentinel_arm",))
    assert ctx.sentinel is None
    out = await call_addon(_spec(run, requires=("sentinel_arm",)), ctx, params=None)
    assert out == [
        {"Tenant": TA, "Workspace": WA, "Tenant_Arm": TA},
        {"Tenant": TB, "Workspace": WB, "Tenant_Arm": TB},
    ]
    assert ctx.warnings == []
