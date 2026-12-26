"""AddonSpec.requires preflight: missing platforms raise MissingCredentialsError."""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.actions import router
from shared.addons.context import AddonContext, MissingCredentialsError
from shared.addons.dispatch import call_addon
from shared.addons.spec import AddonSpec


def _ctx(**kw):
    return AddonContext(env={}, missing={"falcon": "F missing", "defender": "D missing",
                                          "sentinel": "S missing", "graph": "graph missing"}, **kw)


def test_single_missing_raises_registry_text():
    with pytest.raises(MissingCredentialsError, match="graph missing") as e:
        _ctx().require(("graph",))
    assert e.value.platform == "graph"


def test_anyof_none_available_names_all_members():
    with pytest.raises(MissingCredentialsError) as e:
        _ctx().require(("falcon|defender|sentinel",))
    msg = str(e.value)
    assert "none of falcon|defender|sentinel configured" in msg
    assert all(t in msg for t in ("F missing", "D missing", "S missing"))


def test_unknown_name_is_value_error():
    with pytest.raises(ValueError):
        _ctx().require(("nope",))


@pytest.mark.asyncio
async def test_anyof_one_available_runs_body():
    ran = []

    async def run(ctx):
        ran.append(1)
        return []
    spec = AddonSpec(id="t-any", title="T", category="utility", run=run, summary="s",
                     requires=("falcon|defender",))
    await call_addon(spec, _ctx(defender=object()), params={})
    assert ran == [1]


@pytest.mark.asyncio
async def test_call_addon_missing_requires_skips_run_and_closes():
    ran, closed = [], []

    async def run(ctx):
        ran.append(1)
        return []

    class Ctx(AddonContext):
        async def aclose(self):
            closed.append(1)
    spec = AddonSpec(id="t-req", title="T", category="utility", run=run, summary="s",
                     requires=("graph",))
    with pytest.raises(MissingCredentialsError):
        await call_addon(spec, Ctx(env={}, missing={"graph": "graph missing"}), params={})
    assert ran == [] and closed == [1]


def test_route_risky_user_check_without_graph_creds_is_503(monkeypatch):
    import os
    for k in list(os.environ):
        if k.startswith(("DEFENDER", "AZURE", "SENTINEL")):
            monkeypatch.delenv(k)
    app = FastAPI()
    app.include_router(router, prefix="/api/actions")
    resp = TestClient(app).post("/api/actions/risky-user-check/run", json={"params": {"all_risky": True}})
    assert resp.status_code == 503
    # existing text stays the first sentence; a one-line "Fix:" hint is appended
    assert resp.json()["detail"].startswith("DEFENDER_RO/RW CLIENT_ID+CLIENT_SECRET pair not set. Fix: ")


@pytest.mark.asyncio
@pytest.mark.parametrize("addon_id", ["sentinel-analytics-bridge", "sentinel-analytics-export"])
async def test_sentinel_analytics_addons_require_sentinel_arm(addon_id):
    from shared.addons.registry import discover_addon_tree
    spec = next(a for a in discover_addon_tree(strict=True) if a.id == addon_id)
    assert spec.requires == ("sentinel_arm",)
    with pytest.raises(MissingCredentialsError, match="arm missing") as e:
        await call_addon(spec, AddonContext(env={}, missing={"sentinel_arm": "arm missing"}),
                         params={})
    assert e.value.platform == "sentinel_arm"
    AddonContext(env={}, sentinel_arm=object()).require(spec.requires)


def _bridge_spec():
    from shared.addons.registry import discover_addon_tree
    return next(a for a in discover_addon_tree(strict=True) if a.id == "sentinel-analytics-bridge")


@pytest.mark.asyncio
async def test_bridge_validate_target_without_graph_raises_missing_credentials(monkeypatch):
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "sub")
    monkeypatch.setenv("SENTINEL_RESOURCE_GROUP", "rg")
    monkeypatch.setenv("SENTINEL_WORKSPACE_NAME", "ws")
    ctx = AddonContext(env={}, sentinel_arm=object(), missing={"graph": "graph missing"})
    with pytest.raises(MissingCredentialsError, match="graph missing"):
        await call_addon(_bridge_spec(), ctx, params={"validate_target": True})


@pytest.mark.asyncio
async def test_bridge_without_validate_target_runs_without_graph(monkeypatch):
    import importlib
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "sub")
    monkeypatch.setenv("SENTINEL_RESOURCE_GROUP", "rg")
    monkeypatch.setenv("SENTINEL_WORKSPACE_NAME", "ws")
    spec = _bridge_spec()
    seen = {}

    async def fake_bridge(arm, sub, rg, ws, out, graph=None, target_tenant_id=None):
        seen["graph"] = graph
        return {"rules": [{"name": "r"}]}
    monkeypatch.setitem(spec.run.__globals__, "bridge_rules", fake_bridge)
    rows = await call_addon(spec, AddonContext(env={}, sentinel_arm=object()), params={})
    assert rows[0]["name"] == "r" and seen["graph"] is None
