"""Workspace fan-out enabled on the Sentinel read addons (azure-sentinel-query, signin-analytics,
sentinel-alert-export), driven through call_addon with fakes only (no network): a recording MSAL
app stand-in and a ``SentinelClient.run_kql`` that answers per BOUND workspace, so each row proves
the addon took its workspace from the client (never from SENTINEL_WORKSPACE_ID). Also the golden
for the one-ellipsis per-workspace warning text.
"""
from __future__ import annotations

import dataclasses
import re

import httpx
import pytest

from shared.addons.context import AddonContext
from shared.addons.dispatch import _ws_failure, call_addon
from shared.addons.registry import discover_addon_tree
from shared.config import AppConfig
from shared.platform import tenancy
from shared.platform.sentinel import SentinelClient

TA = "aaaaaaaa-0000-4000-8000-000000000001"
TB = "bbbbbbbb-0000-4000-8000-000000000002"
WA = "a1a1a1a1-0000-4000-8000-0000000000a1"
WB = "b2b2b2b2-0000-4000-8000-0000000000b2"
TWO = f"{TA}={WA};{TB}={WB}"
LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")

ADDONS = {a.id: a for a in discover_addon_tree(strict=True)}
KQL_IDS = ("azure-sentinel-query", "signin-analytics")
ALL_IDS = KQL_IDS + ("sentinel-alert-export",)


class _App:
    def __init__(self, tenant, cid, secret):
        self.tenant, self.cid, self.secret = tenant, cid, secret


@pytest.fixture(autouse=True)
def _fakes(monkeypatch):
    monkeypatch.setattr(
        "shared.addons.context.get_confidential_app",
        lambda tenant, cid, secret, cfg=None: _App(tenant, cid, secret),
    )
    calls: list[tuple[str, str]] = []

    async def run_kql(self, kql, *a, **kw):
        wid = self._workspace_id
        calls.append((wid, kql))
        if wid in FAILING:
            raise _http_403(wid)
        table = "SecurityIncident" if "SecurityIncident" in kql else "SecurityAlert" if "SecurityAlert" in kql else "Q"
        return [{"Name": f"{table}-{wid[:2]}", "N": 1}]

    FAILING.clear()
    monkeypatch.setattr(SentinelClient, "run_kql", run_kql)
    return calls


FAILING: set[str] = set()


def _http_403(wid: str) -> httpx.HTTPStatusError:
    req = httpx.Request("POST", f"https://api.loganalytics.io/v1/workspaces/{wid}/query?access_token=SECRETQS")
    return httpx.HTTPStatusError("403", request=req, response=httpx.Response(403, request=req, text="{}"))


def _env(workspaces: str = "", **extra) -> dict:
    env = {
        "SENTINEL_RO_CLIENT_ID": "sid", "SENTINEL_RO_CLIENT_SECRET": "ssecret",
        "DEFENDER_TENANT_ID": TA, "AZURE_TENANT_IDS": f"{TA},{TB}",
    }
    if workspaces:
        env["SENTINEL_WORKSPACES"] = workspaces
    env.update(extra)
    return env


async def _ctx(env: dict) -> AddonContext:
    return await AddonContext.from_env(AppConfig(), env=env, platforms=("sentinel",))


def _params(addon_id: str) -> dict:
    return {"query": "Heartbeat | take 1"} if addon_id in KQL_IDS else {"table": "SecurityAlert"}


# --- spec wiring -----------------------------------------------------------------------------

@pytest.mark.parametrize("addon_id", ALL_IDS)
def test_addon_declares_workspace_fan_out_and_sentinel_requirement(addon_id):
    spec = ADDONS[addon_id]
    assert spec.fan_out == "workspace" and spec.tier == "ro"
    assert "sentinel" in spec.requires


# --- two workspaces on two tenants -------------------------------------------------------------

@pytest.mark.parametrize("addon_id", ALL_IDS)
@pytest.mark.asyncio
async def test_two_workspaces_merge_with_tenant_and_workspace_first(addon_id):
    ctx = await _ctx(_env(TWO))
    out = await call_addon(ADDONS[addon_id], ctx, params=_params(addon_id))
    assert [(r["Tenant"], r["Workspace"]) for r in out] == [(TA, WA), (TB, WB)]
    assert all(list(r)[:2] == ["Tenant", "Workspace"] for r in out)
    assert [r["Name"][-2:] for r in out] == ["a1", "b2"]  # each row came from ITS workspace's client
    assert ctx.warnings == []


@pytest.mark.parametrize("addon_id", ALL_IDS)
@pytest.mark.asyncio
async def test_one_failing_workspace_keeps_the_other_rows_and_one_warning(addon_id):
    FAILING.add(WA)
    ctx = await _ctx(_env(TWO))
    out = await call_addon(ADDONS[addon_id], ctx, params=_params(addon_id))
    name = "SecurityAlert-b2" if addon_id == "sentinel-alert-export" else "Q-b2"
    assert out == [{"Tenant": TB, "Workspace": WB, "Name": name, "N": 1}]
    assert len(ctx.warnings) == 1
    w = ctx.warnings[0]
    assert LINE.match(w) and len(w) <= 200 and not any(x[:8] in w for x in (WA, TA, WB, TB))   # no id, no prefix
    if addon_id == "sentinel-alert-export":
        # the script tolerates a per-table failure (logs + omits it); the wrapper turns the gap into one warning
        assert w.startswith("one tenant workspace failed: SecurityAlert query errored. Fix: ")
    else:
        assert "HTTP 403 from api.loganalytics.io" in w and "SECRETQS" not in w
        # the framework's own describe() states the refusal and the whole Fix: nothing is clipped
        assert "access refused. Fix: assign Log Analytics Reader" in w and w.endswith("on the workspace") and "…." not in w


# --- single workspace: identical to a run without fan_out ----------------------------------------

@pytest.mark.parametrize("env_kw", [
    {"SENTINEL_WORKSPACE_ID": WA},          # legacy single
    {"SENTINEL_WORKSPACES": f"{TB}={WB}"},  # one explicit workspace
], ids=["legacy", "explicit"])
@pytest.mark.parametrize("addon_id", ALL_IDS)
@pytest.mark.asyncio
async def test_single_workspace_output_is_identical_to_no_fan_out(addon_id, env_kw):
    spec = ADDONS[addon_id]
    base = {k: v for k, v in _env().items()}
    base.update(env_kw)
    fanned = await call_addon(spec, await _ctx(base), params=_params(addon_id))
    plain = await call_addon(dataclasses.replace(spec, fan_out=""), await _ctx(base), params=_params(addon_id))
    assert fanned == plain and fanned
    assert all("Tenant" not in r and "Workspace" not in r for r in fanned)


# --- warning text golden --------------------------------------------------------------------------

def _ref(tenant=TA, ws=WA):
    return tenancy.WorkspaceRef(ws, tenant, tenancy.AccessPath(tenant, "direct", tenant, None))


def test_workspace_403_warning_states_the_refusal_and_the_whole_fix_unclipped():
    assert _ws_failure(_ref(), _http_403(WA)) == (
        "one tenant workspace failed: HTTP 403 from api.loganalytics.io, "
        "access refused. Fix: assign Log Analytics Reader or Log Analytics Data Reader on the workspace"
    )
    named = tenancy.WorkspaceRef(WA, TA, tenancy.AccessPath(TA, "direct", TA, None), name="law-a")
    assert _ws_failure(named, _http_403(WA), {TA.lower(): "Contoso Ltd"}) == (
        "tenant Contoso Ltd workspace law-a failed: HTTP 403 from api.loganalytics.io, "
        "access refused in tenant Contoso Ltd. Fix: assign Log Analytics Reader or Log Analytics Data Reader on the workspace"
    )


def test_ws_failure_is_exactly_describe_with_no_post_processing():
    exc = _http_403(WA)
    assert _ws_failure(_ref(), exc) == tenancy.describe("one tenant workspace", error=exc, tenant_id=TA)


def test_unclipped_causes_keep_the_period_and_fix_is_never_shortened():
    req = httpx.Request("POST", "https://api.loganalytics.io/v1/workspaces/x/query")
    err = httpx.HTTPStatusError("429", request=req, response=httpx.Response(429, request=req, text="{}"))
    assert _ws_failure(_ref(), err) == (
        "one tenant workspace failed: HTTP 429 from api.loganalytics.io, rate limited. "
        "Fix: wait a minute and retry, or lower the concurrency"
    )


def test_generic_long_cause_is_clipped_with_one_ellipsis():
    line = _ws_failure(_ref(), RuntimeError("boom " * 60))
    assert len(line) <= 200 and "…." not in line and "… Fix: see the Activity Log" in line
    assert line.count("…") == 1  # the one cause ellipsis (no id tags)


# =============================================================================================
# ARM-based Sentinel addons (sentinel-analytics-export / sentinel-analytics-bridge): each workspace
# runs on its own tenant's ARM client and targets the subscription / resource group / name of its
# SENTINEL_WORKSPACES entry. Fakes replace the module-level functions the wrappers call.
# =============================================================================================

import logging  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from shared.platform.arm import ArmClient  # noqa: E402

ARM_IDS = ("sentinel-analytics-export", "sentinel-analytics-bridge")
SUBA = "5a5a5a5a-0000-4000-8000-0000000000a5"
SUBB = "5b5b5b5b-0000-4000-8000-0000000000b5"
ARM_TWO = f"{TA}={WA},{SUBA},rg-a,law-a;{TB}={WB},{SUBB},rg-b,law-b"
_ENV_ARM = {"AZURE_SUBSCRIPTION_ID": "env-sub", "SENTINEL_RESOURCE_GROUP": "env-rg",
            "SENTINEL_WORKSPACE_NAME": "env-law"}
_MISSING_WARN = (
    "{where} failed: no {m} for this workspace. "
    "Fix: use tenant=workspaceGuid,subscriptionId,resourceGroup,name in SENTINEL_WORKSPACES"
)


async def _arm_ctx(env: dict) -> AddonContext:
    ctx = await AddonContext.from_env(AppConfig(), env=env, platforms=("sentinel_arm", "graph"))
    ctx.log = logging.getLogger("test-arm")
    return ctx


def _arm_params(addon_id: str) -> dict:
    return {}


@pytest.fixture
def arm_calls(monkeypatch):
    """Fake fetch_rules / bridge_rules: record (arm tenant, sub, rg, name) per call; fail on demand."""
    for k in _ENV_ARM:
        monkeypatch.delenv(k, raising=False)
    calls: list[tuple] = []
    failing: set[str] = set()

    async def fetch_rules(arm, sub, rg, ws):
        calls.append((arm._app.tenant, sub, rg, ws))
        if arm._app.tenant in failing:
            raise _arm_403()
        return [{"name": f"rule-{ws}", "kind": "Scheduled",
                 "properties": {"alertRuleTemplateName": None, "displayName": ws, "query": "SigninLogs"}}]

    async def bridge_rules(arm, sub, rg, ws, out_dir, *, graph=None, target_tenant_id=None):
        calls.append((arm._app.tenant, sub, rg, ws))
        if arm._app.tenant in failing:
            raise _arm_403()
        calls.append(("validate", getattr(getattr(graph, "_app", None), "tenant", None), target_tenant_id))
        return {"rules": [{"name": f"rule-{ws}", "status": "translated"}]}

    monkeypatch.setattr("utilities.sentinel_analytics_export_addon.fetch_rules", fetch_rules)
    monkeypatch.setattr("utilities.sentinel_analytics_bridge_addon.bridge_rules", bridge_rules)
    calls_view = SimpleNamespace(calls=calls, failing=failing)
    return calls_view


def _arm_403() -> httpx.HTTPStatusError:
    req = httpx.Request("GET", "https://management.azure.com/subscriptions/s/providers/x?sig=SECRETQS")
    return httpx.HTTPStatusError("403", request=req, response=httpx.Response(403, request=req, text="{}"))


def _fetches(rec) -> list[tuple]:
    return sorted(c for c in rec.calls if c[0] != "validate")


@pytest.mark.parametrize("addon_id", ARM_IDS)
def test_arm_addon_declares_workspace_fan_out_and_sentinel_arm_requirement(addon_id):
    spec = ADDONS[addon_id]
    assert spec.fan_out == "workspace" and spec.tier == "ro" and "sentinel_arm" in spec.requires


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_two_workspaces_use_their_own_target_and_tenant_and_merge(addon_id, arm_calls, monkeypatch):
    for k, v in _ENV_ARM.items():
        monkeypatch.setenv(k, v)  # the env values must NOT win over the workspace's own fields
    ctx = await _arm_ctx(_env(ARM_TWO))
    out = await call_addon(ADDONS[addon_id], ctx, params=_arm_params(addon_id))
    assert _fetches(arm_calls) == [(TA, SUBA, "rg-a", "law-a"), (TB, SUBB, "rg-b", "law-b")]
    assert [(r["Tenant"], r["Workspace"]) for r in out] == [(TA, WA), (TB, WB)]
    assert all(list(r)[:2] == ["Tenant", "Workspace"] for r in out)
    assert [r["name"] for r in out] == ["rule-law-a", "rule-law-b"]
    assert ctx.warnings == []


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_one_failing_workspace_keeps_the_other_rows_and_one_warning(addon_id, arm_calls):
    arm_calls.failing.add(TA)
    ctx = await _arm_ctx(_env(ARM_TWO))
    out = await call_addon(ADDONS[addon_id], ctx, params=_arm_params(addon_id))
    assert [(r["Tenant"], r["name"]) for r in out] == [(TB, "rule-law-b")]
    assert len(ctx.warnings) == 1
    w = ctx.warnings[0]
    assert LINE.match(w) and len(w) <= 200 and not any(x[:8] in w for x in (WA, TA, WB, TB))
    assert w.startswith("one tenant workspace law-a failed: HTTP 403 from management.azure.com")
    assert "SECRETQS" not in w and "…." not in w


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_workspace_without_target_fields_warns_instead_of_a_silent_empty(addon_id, arm_calls):
    ws = f"{TA}={WA},{SUBA},rg-a,law-a;{TB}={WB}"  # B has no subscription/resource group/name, env is empty
    ctx = await _arm_ctx(_env(ws))
    out = await call_addon(ADDONS[addon_id], ctx, params=_arm_params(addon_id))
    assert [(r["Tenant"], r["name"]) for r in out] == [(TA, "rule-law-a")]
    assert ctx.warnings == [_MISSING_WARN.format(where="one tenant workspace", m="subscriptionId, resourceGroup, name")]
    assert len(ctx.warnings[0]) <= 200 and LINE.match(ctx.warnings[0])
    assert _fetches(arm_calls) == [(TA, SUBA, "rg-a", "law-a")]  # B never queried


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_all_workspaces_without_target_fields_warn_each_and_return_no_rows(addon_id, arm_calls):
    ctx = await _arm_ctx(_env(f"{TA}={WA};{TB}={WB}"))
    out = await call_addon(ADDONS[addon_id], ctx, params=_arm_params(addon_id))
    assert out == [] and len(ctx.warnings) == 2
    assert all(" no subscriptionId, resourceGroup, name for this workspace. Fix: " in w for w in ctx.warnings)
    assert arm_calls.calls == []


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_multi_workspace_run_never_borrows_the_env_workspace(addon_id, arm_calls, monkeypatch):
    for k, v in _ENV_ARM.items():
        monkeypatch.setenv(k, v)
    ctx = await _arm_ctx(_env(f"{TA}={WA};{TB}={WB}"))  # two workspaces, no ARM fields, env triple set
    out = await call_addon(ADDONS[addon_id], ctx, params=_arm_params(addon_id))
    assert out == [] and arm_calls.calls == []  # no fetch at all, no duplicated rows
    assert ctx.warnings == [
        _MISSING_WARN.format(where="one tenant workspace", m="subscriptionId, resourceGroup, name"),
        _MISSING_WARN.format(where="one tenant workspace", m="subscriptionId, resourceGroup, name"),
    ]


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_multi_workspace_only_the_complete_entry_runs_the_other_warns(addon_id, arm_calls, monkeypatch):
    for k, v in _ENV_ARM.items():
        monkeypatch.setenv(k, v)
    ctx = await _arm_ctx(_env(f"{TA}={WA},{SUBA},rg-a,law-a;{TB}={WB}"))
    out = await call_addon(ADDONS[addon_id], ctx, params=_arm_params(addon_id))
    assert _fetches(arm_calls) == [(TA, SUBA, "rg-a", "law-a")]
    assert [(r["Tenant"], r["name"]) for r in out] == [(TA, "rule-law-a")]
    assert ctx.warnings == [_MISSING_WARN.format(where="one tenant workspace", m="subscriptionId, resourceGroup, name")]


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_multi_workspace_partial_entry_names_only_its_empty_fields(addon_id, arm_calls, monkeypatch):
    for k, v in _ENV_ARM.items():
        monkeypatch.setenv(k, v)
    ctx = await _arm_ctx(_env(f"{TA}={WA},{SUBA};{TB}={WB},{SUBB},rg-b,law-b"))
    out = await call_addon(ADDONS[addon_id], ctx, params=_arm_params(addon_id))
    assert _fetches(arm_calls) == [(TB, SUBB, "rg-b", "law-b")] and [r["Tenant"] for r in out] == [TB]
    assert ctx.warnings == [_MISSING_WARN.format(where="one tenant workspace", m="resourceGroup, name")]


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_legacy_env_only_run_uses_the_env_triple(addon_id, arm_calls, monkeypatch):
    for k, v in _ENV_ARM.items():
        monkeypatch.setenv(k, v)
    ctx = await _arm_ctx(_env(SENTINEL_WORKSPACE_ID=WA))
    out = await call_addon(ADDONS[addon_id], ctx, params=_arm_params(addon_id))
    assert _fetches(arm_calls) == [(TA, "env-sub", "env-rg", "env-law")]
    assert len(out) == 1 and "Tenant" not in out[0] and ctx.warnings == []


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_single_workspace_without_fields_falls_back_to_env_like_today(addon_id, arm_calls, monkeypatch):
    for k, v in _ENV_ARM.items():
        monkeypatch.setenv(k, v)
    ctx = await _arm_ctx(_env(f"{TB}={WB}"))
    out = await call_addon(ADDONS[addon_id], ctx, params=_arm_params(addon_id))
    assert _fetches(arm_calls) == [(TB, "env-sub", "env-rg", "env-law")]
    assert [r["name"] for r in out] == ["rule-env-law"] and "Tenant" not in out[0] and ctx.warnings == []


@pytest.mark.parametrize("env_kw", [
    {"SENTINEL_WORKSPACE_ID": WA},          # legacy single
    {"SENTINEL_WORKSPACES": f"{TB}={WB}"},  # one explicit workspace without ARM fields
], ids=["legacy", "explicit"])
@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_single_workspace_output_is_identical_to_no_fan_out(addon_id, env_kw, arm_calls, monkeypatch):
    for k, v in _ENV_ARM.items():
        monkeypatch.setenv(k, v)
    spec = ADDONS[addon_id]
    env = _env(**env_kw)
    fanned = await call_addon(spec, await _arm_ctx(env), params=_arm_params(addon_id))
    plain = await call_addon(dataclasses.replace(spec, fan_out=""), await _arm_ctx(env), params=_arm_params(addon_id))
    strip = lambda rows: [{k: v for k, v in r.items() if k != "run_id"} for r in rows]  # noqa: E731
    assert strip(fanned) == strip(plain) and fanned  # run_id is a fresh random id per run
    assert all("Tenant" not in r and "Workspace" not in r for r in fanned)


@pytest.mark.parametrize("addon_id", ARM_IDS)
@pytest.mark.asyncio
async def test_arm_without_fan_out_a_missing_env_target_still_returns_empty_without_warnings(addon_id, arm_calls):
    spec = dataclasses.replace(ADDONS[addon_id], fan_out="")
    ctx = await _arm_ctx(_env(SENTINEL_WORKSPACE_ID=WA))
    assert await call_addon(spec, ctx, params=_arm_params(addon_id)) == []
    assert ctx.warnings == [] and arm_calls.calls == []


@pytest.mark.asyncio
async def test_arm_export_outside_fan_out_still_swallows_errors_into_the_log(arm_calls, monkeypatch, caplog):
    from utilities.sentinel_analytics_export_addon import run
    for k, v in _ENV_ARM.items():
        monkeypatch.setenv(k, v)
    arm_calls.failing.add("t0")
    ctx = SimpleNamespace(sentinel_arm=SimpleNamespace(_app=SimpleNamespace(tenant="t0")),
                          log=logging.getLogger("test-arm"))  # no workspace / warnings attributes
    with caplog.at_level(logging.ERROR, logger="test-arm"):
        assert await run(ctx) == []
    assert "export failed" in caplog.text


@pytest.mark.asyncio
async def test_arm_export_error_under_fan_out_is_one_warning_and_never_raises(arm_calls):
    arm_calls.failing.update({TA, TB})
    ctx = await _arm_ctx(_env(ARM_TWO))
    out = await call_addon(ADDONS["sentinel-analytics-export"], ctx, params={})
    assert out == [] and len(ctx.warnings) == 2  # the wrapper's own warnings; call_addon adds none on top


@pytest.mark.asyncio
async def test_bridge_validate_target_uses_each_workspaces_tenant(arm_calls):
    ctx = await _arm_ctx(_env(ARM_TWO, DEFENDER_RO_CLIENT_ID="did", DEFENDER_RO_CLIENT_SECRET="dsecret"))
    await call_addon(ADDONS["sentinel-analytics-bridge"], ctx, params={"validate_target": True})
    checks = sorted(c for c in arm_calls.calls if c[0] == "validate")
    assert checks == [("validate", TA, TA), ("validate", TB, TB)]  # graph authority == target tenant


@pytest.mark.asyncio
async def test_arm_addons_fan_out_with_only_sentinel_workspaces_and_sentinel_arm_creds(arm_calls):
    """No SENTINEL_WORKSPACE_ID, no prebuilt sentinel platform: the workspace list is tenancy-resolved."""
    ctx = await AddonContext.from_env(AppConfig(), env=_env(ARM_TWO), platforms=("sentinel_arm",))
    assert ctx.sentinel is None and "SENTINEL_WORKSPACE_ID" not in ctx.env
    out = await call_addon(ADDONS["sentinel-analytics-export"], ctx, params={})
    assert [r["Tenant"] for r in out] == [TA, TB] and ctx.warnings == []
