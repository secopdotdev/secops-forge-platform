"""Tests for api.tools routes. The health-probe tests assert the UNIFIED API (/api/tools/health-check and
shared/platform/health_probes) with the old test's intent; each keeps its old name with a ``_unified`` suffix, so the
mapping stays traceable.
The five reset-token tests are unchanged: the reset route is kept."""
from __future__ import annotations

import pytest
from httpx import AsyncClient, ASGITransport

from server import app
from shared.platform import defender, graph, tenancy
from shared.platform import health_probes as hp
from shared.platform import scope_manifest as sm
from tests.test_health_parity import (C_RO, LINE, T1, W1, _call, _clean, _env, _no_marker, _set_env, _without, falcon,
                                      net, routes)
from tests.forge_client import forge_headers

DEFENDER_AUD = "https://api.security.microsoft.com"


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers=forge_headers()) as c:
        yield c


async def test_test_unknown_tool_returns_error_unified(routes, net):
    """Old: POST /api/tools/test with an unknown tool -> 200 status error. Unified: 404 that lists the valid platforms."""
    app_, state = routes
    state["ro"] = True
    r = await _call(app_, "post", "/api/tools/health-check/unknown")
    assert r.status_code == 404
    assert "unknown platform 'unknown'" in r.json()["detail"] and "Fix: use one of " in r.json()["detail"]
    assert "graph" in r.json()["detail"] and "sentinel" in r.json()["detail"]
    assert net["calls"] == []


async def test_test_sentinel_unconfigured_unified(routes, net, monkeypatch):
    """Old: no Sentinel -> status unconfigured. Unified: no Sentinel pair -> one unavailable row, one line."""
    app_, state = routes
    state["ro"] = True
    _set_env(monkeypatch, {})
    rows = (await _call(app_, "post", "/api/tools/health-check/sentinel")).json()["results"]
    assert len(rows) == 1 and rows[0]["status"] == "unavailable" and rows[0]["credential"] == "SENTINEL_RO"
    assert "\n" not in rows[0]["detail"] and "SENTINEL_RO_CLIENT_ID" in rows[0]["detail"]


async def test_test_all_returns_four_tool_keys_unified(routes, net, monkeypatch):
    """Old: test-all keys are the four tools. Unified: the run-all summary has a key for each of them."""
    app_, state = routes
    state["ro"] = True
    _set_env(monkeypatch, {})
    body = (await _call(app_, "post", "/api/tools/health-check")).json()
    assert {"sentinel", "crowdstrike", "defender", "graph"} <= set(body["summary"])


async def test_reset_token_returns_tool_name(client, monkeypatch):
    # No creds configured → honest noop (was a false "reset" before F2 fix).
    for k in ("SENTINEL_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_ID", "DEFENDER_RW_CLIENT_ID"):
        monkeypatch.delenv(k, raising=False)
    r = await client.post("/api/tools/reset-token/sentinel")
    assert r.status_code == 200
    data = r.json()
    assert data["tool"] == "sentinel"
    assert data["status"] == "noop"


async def test_reset_token_unknown_tool_returns_404(client):
    r = await client.post("/api/tools/reset-token/bogus")
    assert r.status_code == 404


async def test_reset_token_crowdstrike_is_honest_noop(client):
    r = await client.post("/api/tools/reset-token/crowdstrike")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "noop"
    assert "FalconPy" in body["detail"]


async def test_reset_token_no_creds_is_honest_noop(client, monkeypatch):
    for k in ("DEFENDER_RO_CLIENT_ID", "DEFENDER_RW_CLIENT_ID", "SENTINEL_RO_CLIENT_ID"):
        monkeypatch.delenv(k, raising=False)
    r = await client.post("/api/tools/reset-token/defender")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "noop"
    assert "no cached credentials" in body["detail"]


async def test_reset_token_evicts_with_resolved_client_id(client, monkeypatch):
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "CID-DEF")
    seen = {}

    def _fake_remove(cid):
        seen["cid"] = cid
        return 2

    monkeypatch.setattr("api.tools.remove_confidential_tokens", _fake_remove)
    r = await client.post("/api/tools/reset-token/defender")
    assert r.status_code == 200
    body = r.json()
    assert seen["cid"] == "CID-DEF", "must evict the resolved tool client_id"
    assert body["status"] == "reset"
    assert "2 cached token" in body["detail"]


# ── boost-032: multi-tenant health probes (the unified per-tenant rows) ────────────────────────────────────────────

def _tenant_rows(body, credential="DEFENDER_RO") -> list:
    return [r for r in body["results"] if r["credential"] == credential]


async def test_probe_tenant_ids_uses_azure_tenant_ids_when_set_unified(routes, net, monkeypatch):
    """Old: AZURE_TENANT_IDS 't1, t2 ,t1' -> ['t1', 't2']. Unified: a defender run has one row per listed tenant."""
    app_, state = routes
    state["ro"] = True
    _set_env(monkeypatch, _env(AZURE_TENANT_IDS="t1, t2 ,t1"))
    body = (await _call(app_, "post", "/api/tools/health-check/defender")).json()
    assert sorted({r["tenant_id"] for r in _tenant_rows(body)}) == ["t1", "t2"]


async def test_probe_tenant_ids_falls_back_to_azure_tenant_id_unified(routes, net, monkeypatch):
    """Old: only AZURE_TENANT_ID -> that one tenant. Unified: one row, for that tenant."""
    app_, state = routes
    state["ro"] = True
    _set_env(monkeypatch, {**_without(_env(), "AZURE_TENANT_IDS", "SENTINEL_WORKSPACES"), "AZURE_TENANT_ID": "solo-tenant"})
    body = (await _call(app_, "post", "/api/tools/health-check/defender")).json()
    assert [r["tenant_id"] for r in _tenant_rows(body)] == ["solo-tenant"]


async def test_probe_tenant_ids_empty_when_nothing_configured_unified(routes, net, monkeypatch):
    """Old: no tenant -> 'AZURE_TENANT_ID (or DEFENDER_TENANT_ID) not set'. Unified: one unavailable row, Fix names the key."""
    app_, state = routes
    state["ro"] = True
    _set_env(monkeypatch, _without(_env(), "AZURE_TENANT_IDS", "SENTINEL_WORKSPACES"))
    rows = _tenant_rows((await _call(app_, "post", "/api/tools/health-check/defender")).json())
    assert len(rows) == 1 and rows[0]["status"] == "unavailable" and rows[0]["tenant_id"] is None
    assert "Fix: set AZURE_TENANT_IDS" in rows[0]["detail"]


async def test_probe_multi_tenant_two_tenants_returns_two_entries_unified(routes, net, monkeypatch):
    """Two configured tenants produce a per-tenant row each, not one aggregate."""
    app_, state = routes
    state["ro"] = True
    _set_env(monkeypatch, _env(AZURE_TENANT_IDS="tenant-a,tenant-b"))
    rows = _tenant_rows((await _call(app_, "post", "/api/tools/health-check/defender")).json())
    assert len(rows) == 2 and {r["tenant_id"] for r in rows} == {"tenant-a", "tenant-b"}
    assert all(r["status"] == "ok" for r in rows)


async def test_probe_multi_tenant_no_tenant_ids_matches_today_shape_unified(routes, net, monkeypatch):
    """No tenant configured -> the documented single-row shape (one row, no tenant id, the Fix names AZURE_TENANT_IDS)."""
    app_, state = routes
    state["ro"] = True
    _set_env(monkeypatch, _without(_env(), "AZURE_TENANT_IDS", "SENTINEL_WORKSPACES"))
    rows = _tenant_rows((await _call(app_, "post", "/api/tools/health-check/defender")).json())
    assert len(rows) == 1 and rows[0]["tenant_id"] is None and rows[0]["status"] == "unavailable"


async def test_probe_multi_tenant_one_tenant_fails_other_still_reports_unified(routes, net, monkeypatch):
    """One bad tenant does not sink the tile: the failing tenant is transient, the healthy one still reports ok."""
    app_, state = routes
    state["ro"] = True
    net["answers"]["tenant-a"] = 503
    _set_env(monkeypatch, _env(AZURE_TENANT_IDS="tenant-a,tenant-b"))
    by_tenant = {r["tenant_id"]: r for r in _tenant_rows((await _call(app_, "post", "/api/tools/health-check/defender")).json())}
    assert by_tenant["tenant-a"]["status"] == "transient"
    assert by_tenant["tenant-b"]["status"] == "ok"


async def test_test_all_response_keys_unchanged_with_tenants_detail_added_unified(routes, net, monkeypatch):
    """The pre-existing top-level keys are still there. Parity row P3 adds credentials and tiers, and nothing else."""
    app_, state = routes
    state["ro"] = True
    _set_env(monkeypatch, _env())
    body = (await _call(app_, "post", "/api/tools/health-check")).json()
    keys = set(body)
    assert {"ran", "trigger", "at", "products", "results", "summary"} <= keys
    assert keys - {"ran", "trigger", "at", "products", "results", "summary"} == {"credentials", "tiers"}
    for row in body["summary"].values():
        assert {"status", "latency_ms", "detail"} <= set(row)


async def test_cc_token_routes_through_acquire_token_async_unified(net, monkeypatch):
    """Probe tokens come from shared.auth.acquire_token_async (the one canonical path): a spy on it sees the scopes."""
    seen = []
    fake = hp.acquire_token_async

    async def spy(app_, scopes):
        seen.append(list(scopes))
        return await fake(app_, scopes)

    monkeypatch.setattr(hp, "acquire_token_async", spy)
    await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
    assert [defender.SCOPE] in seen


async def test_cc_token_uses_explicit_tenant_id_over_env_fallback_unified(net, monkeypatch):
    """Each row's app is built on that row's own tenant. AZURE_TENANT_ID is listed as a tenant of its own (it is
    not a fallback for the explicit list), so the two tenants get their own apps and nothing is built on the other."""
    rs = await hp.run_probes(_env(AZURE_TENANT_ID="env-tenant", AZURE_TENANT_IDS="explicit-tenant"), cfg=None,
                             products=["defender"])
    assert {r.tenant_id for r in rs if r.credential == "DEFENDER_RO"} == {"explicit-tenant", "env-tenant"}
    assert {a for a in net["apps"] if a[0] == "explicit-tenant"} == {("explicit-tenant", C_RO)}
    assert {a[0] for a in net["apps"]} == {"explicit-tenant", "env-tenant"}


async def test_graph_probe_requests_platform_graph_scope_unified(net, monkeypatch):
    seen = []
    fake = hp.acquire_token_async

    async def spy(app_, scopes):
        seen.append(list(scopes))
        return await fake(app_, scopes)

    monkeypatch.setattr(hp, "acquire_token_async", spy)
    await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["graph"])
    assert [graph.SCOPE] in seen and "https://graph.microsoft.com/.default" == graph.SCOPE


async def test_defender_probe_requests_platform_defender_scope_unified(net, monkeypatch):
    seen = []
    fake = hp.acquire_token_async

    async def spy(app_, scopes):
        seen.append(list(scopes))
        return await fake(app_, scopes)

    monkeypatch.setattr(hp, "acquire_token_async", spy)
    await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
    assert [defender.SCOPE] in seen and "https://api.security.microsoft.com/.default" == defender.SCOPE


async def test_probe_scopes_match_real_client_objects_unified(net, monkeypatch):
    """Drift guard (A13): the scopes the unified probes request equal the REAL platform clients' own _scope values."""
    from shared.config import load as load_config
    from shared.platform.defender import DefenderClient
    from shared.platform.graph import GraphClient
    from shared.platform.sentinel import SentinelClient
    cfg = load_config()
    seen = []
    fake = hp.acquire_token_async

    async def spy(app_, scopes):
        seen.append(list(scopes))
        return await fake(app_, scopes)

    monkeypatch.setattr(hp, "acquire_token_async", spy)
    await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["graph"])
    assert [GraphClient(cfg)._scope] in seen and [GraphClient._scope] in seen
    await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
    assert [DefenderClient(cfg)._scope] in seen and [DefenderClient._scope] in seen
    await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["sentinel"])
    assert [SentinelClient(cfg)._scope] in seen and [SentinelClient._scope] in seen


# -- clear one-line probe errors: 'what failed: cause. Fix: action' ---------------------------

_AADSTS500011 = (
    "AADSTS500011: The resource principal named https://api.loganalytics.io was not found in "
    "the tenant named Contoso. This can happen if the application has not been installed by the "
    "administrator of the tenant or consented to by any user in the tenant. Trace ID: abc "
    "Correlation ID: def Timestamp: 2026-10-14 10:00:00Z"
)


async def test_graph_probe_http_403_is_a_clear_host_only_message_unified(routes, net, monkeypatch):
    """Graph 403 -> missing-access (old: error), one line, no query string or $select in it."""
    net["answers"][T1] = 403
    rows = [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["graph"])
            if r.credential == "DEFENDER_RO"]
    assert rows and all(r.status == "missing-access" for r in rows)
    for r in rows:
        assert LINE.match(r.detail) and "?" not in r.detail and "$select" not in r.detail
    _clean(rows)


async def test_sentinel_probe_http_403_is_a_clear_host_only_message_unified(routes, net, monkeypatch):
    """Sentinel workspace 403 -> not-checkable (refused), one line, no query string in it."""
    net["answers"][W1] = 403
    (r,) = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                               products=["sentinel"])
    assert r.status == "not-checkable" and LINE.match(r.detail) and "?" not in r.detail


async def test_defender_probe_403_stays_limited_with_a_clear_message_unified(routes, net, monkeypatch):
    """Defender 403 -> missing-access (old: limited, OD-22b), one clear line, and the required names it needs."""
    monkeypatch.setattr(sm, "MANIFEST", (sm.ScopeRequirement("defender", DEFENDER_AUD, "Machine.Read.All", "rbac", "",
                                                            True, "/x", ("DEFENDER_RO",), ()),))
    net["answers"][T1] = 403
    (r,) = [x for x in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
            if x.credential == "DEFENDER_RO"]
    assert r.status == "missing-access" and LINE.match(r.detail)
    assert ("Machine.Read.All", "rbac", True) in r.required and "Machine.Read.All" in r.detail


async def test_defender_probe_other_http_status_names_status_and_host_unified(routes, net, monkeypatch):
    """Defender 418 -> error (old: 500 error), the line names the status and the host, and carries a Fix."""
    net["answers"][T1] = 418
    (r,) = [x for x in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
            if x.credential == "DEFENDER_RO"]
    assert r.status == "error" and "HTTP 418 from api.security.microsoft.com" in r.detail and "Fix:" in r.detail


@pytest.mark.parametrize("platform", ["graph", "defender", "sentinel"])
async def test_aadsts500011_maps_to_the_probe_table_not_a_cut_string_unified(net, monkeypatch, platform):
    from shared.auth import AuthError

    async def fail(app_, scopes):
        raise AuthError(_AADSTS500011)

    monkeypatch.setattr(hp, "acquire_token_async", fail)
    rows = [r for r in await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                                           products=[platform])
            if r.product == platform and r.credential in ("DEFENDER_RO", "SENTINEL_RO")]
    cause, fix = hp._AADSTS_CAUSE[500011]
    assert rows and all(r.status == "missing-access" for r in rows)
    for r in rows:
        assert f"failed: {cause}. Fix: {fix}" in _no_marker(r.detail)
        assert "Trace ID" not in r.detail and "Correlation ID" not in r.detail
    _clean(rows)


async def test_cc_token_does_not_cut_the_aadsts_text_unified(net, monkeypatch):
    """The AADSTS code, at the end of a long message, survives in the detail: it is never cut away."""
    from shared.auth import AuthError

    async def fail(app_, scopes):
        raise AuthError("x " * 120 + "AADSTS50126: invalid credentials")

    monkeypatch.setattr(hp, "acquire_token_async", fail)
    (r,) = [x for x in await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                                           products=["sentinel"]) if x.credential == "SENTINEL_RO"]
    assert r.status == "auth_error" and "AADSTS50126" in r.detail


_LONG_UNKNOWN = ("The upstream service answered with an unexpected and rather verbose diagnostic "
                 "message that keeps going well past any sensible tile width ") * 4


@pytest.mark.parametrize("platform", ["graph", "defender", "sentinel"])
async def test_unrecognised_errors_trim_at_a_word_boundary_with_ellipsis_unified(net, monkeypatch, platform):
    """A long unknown error: the line stays one line of at most 200 characters, and the text is never echoed (C1).
    The shared line builder (tenancy.describe) cuts a long line at a word boundary with an ellipsis."""
    from shared.auth import AuthError

    async def fail(app_, scopes):
        raise AuthError(_LONG_UNKNOWN)

    monkeypatch.setattr(hp, "acquire_token_async", fail)
    rows = [r for r in await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                                           products=[platform]) if r.product == platform]
    assert rows
    for r in rows:
        assert len(r.detail) <= 200 and LINE.match(r.detail) and _LONG_UNKNOWN[:40] not in r.detail
    d = tenancy.describe("Probe", error=RuntimeError(_LONG_UNKNOWN))
    head = "Probe failed: unexpected RuntimeError: "
    body = d.split("…", 1)[0]
    assert len(d) <= 200 and "…" in d and body.startswith(head)
    assert _LONG_UNKNOWN[len(body) - len(head)] == " "


def test_short_unrecognised_errors_pass_through_unchanged_unified():
    """A short unknown error text is kept, scrubbed, in the shared line; the probes themselves never echo exception text."""
    assert "unexpected RuntimeError: boom" in tenancy.describe("Probe", error=RuntimeError("boom"))


async def test_falcon_probe_errors_are_not_cut_mid_word_unified(falcon):
    """CrowdStrike: a long unknown error is one line of at most 200 characters, with the type name and no echoed text."""
    falcon.outcome = ValueError(_LONG_UNKNOWN)
    (r,) = await hp.run_probes({"FALCON_RO_CLIENT_ID": "id", "FALCON_RO_CLIENT_SECRET": "secret"}, cfg=None,
                               products=["crowdstrike"])
    assert r.status == "error" and "unexpected ValueError" in r.detail and LINE.match(r.detail)
    assert len(r.detail) <= 200 and _LONG_UNKNOWN[:40] not in r.detail


# -- slice 1b: Sentinel probe per workspace (N tenants, tenancy resolver) ---------------------

_TA = "11110000-1111-4111-8111-111111111111"
_TB = "22220000-2222-4222-8222-222222222222"
_TM = "aaaaaaaa-4444-4444-8444-444444444444"
_WA = "66660000-5555-4555-8555-555555555555"
_WB = "77770000-6666-4666-8666-666666666666"


def _posts(net) -> list:
    """(authority tenant, workspace) of every Log Analytics read, sorted."""
    return sorted((c[2], c[1].split("/workspaces/")[1].split("/")[0]) for c in net["calls"] if c[0] == "POST")


def _sentinel_rows(body) -> dict:
    return {(r["tenant_id"], r["workspace_id"]): r for r in body["results"] if r["credential"] == "SENTINEL_RO"}


async def _sentinel_run(routes, monkeypatch, env) -> dict:
    app_, state = routes
    state["ro"] = True
    _set_env(monkeypatch, env)
    return (await _call(app_, "post", "/api/tools/health-check/sentinel")).json()


async def test_sentinel_probe_two_direct_workspaces_one_row_each_with_own_authority_unified(routes, net, monkeypatch):
    body = await _sentinel_run(routes, monkeypatch, _env(SENTINEL_WORKSPACES=f"{_TA}={_WA};{_TB}={_WB}",
                                                         AZURE_TENANT_IDS=f"{_TA},{_TB}"))
    rows = _sentinel_rows(body)
    assert set(rows) == {(_TA, _WA), (_TB, _WB)} and all(v["status"] == "ok" for v in rows.values())
    assert _posts(net) == sorted([(_TA, _WA), (_TB, _WB)])  # each workspace, its own authority
    assert body["summary"]["sentinel"]["status"] == "ok"


async def test_sentinel_probe_lighthouse_tenant_is_unconfigured_with_app_only_message_unified(routes, net, monkeypatch):
    body = await _sentinel_run(routes, monkeypatch, _env(SENTINEL_WORKSPACES=f"{_TA}={_WA};{_TB}={_WB}",
                                                         AZURE_TENANT_IDS=f"{_TA},{_TB}",
                                                         TENANT_ACCESS=f"{_TB}=lighthouse@{_TM}"))
    assert _posts(net) == [(_TA, _WA)]  # no request for the lighthouse tenant
    lighthouse = [r for r in body["results"] if r["tenant_id"] == _TB and r["credential"] == "SENTINEL_RO"]
    assert [r["status"] for r in lighthouse] == ["skipped"]
    assert "reached through Lighthouse, so no app-only sign-in is made" in lighthouse[0]["detail"]


async def test_sentinel_probe_tenant_without_workspace_is_unconfigured_naming_the_key_unified(routes, net, monkeypatch):
    body = await _sentinel_run(routes, monkeypatch, _env(SENTINEL_WORKSPACES=f"{_TA}={_WA}",
                                                         AZURE_TENANT_IDS=f"{_TA},{_TB}"))
    row = _sentinel_rows(body)[(_TB, None)]
    assert row["status"] == "skipped"
    assert "no workspace is configured for this tenant" in row["detail"] and "SENTINEL_WORKSPACES" in row["detail"]
    assert _posts(net) == [(_TA, _WA)]


async def test_sentinel_probe_legacy_id_binds_to_default_tenant_and_others_are_unconfigured_unified(routes, net,
                                                                                                   monkeypatch):
    """The triggering bug: 1 legacy workspace + 2 tenants must NOT probe the cross product."""
    net["answers"][_WA] = 403
    body = await _sentinel_run(routes, monkeypatch, _without(_env(DEFENDER_TENANT_ID=_TA, SENTINEL_WORKSPACE_ID=_WA,
                                                                  AZURE_TENANT_IDS=f"{_TA},{_TB}"),
                                                             "SENTINEL_WORKSPACES"))
    assert _posts(net) == [(_TA, _WA)]  # exactly one request, to the default tenant's authority
    rows = _sentinel_rows(body)
    assert rows[(_TA, _WA)]["status"] == "not-checkable"
    assert rows[(_TB, None)]["status"] == "skipped" and "SENTINEL_WORKSPACES" in rows[(_TB, None)]["detail"]
    assert len(rows) == 2


async def test_sentinel_probe_ambiguous_legacy_binding_is_one_error_row_unified(routes, net, monkeypatch):
    body = await _sentinel_run(routes, monkeypatch, _without(_env(SENTINEL_WORKSPACE_ID=_WA, AZURE_TENANT_IDS=f"{_TA},{_TB}"),
                                                             "SENTINEL_WORKSPACES"))
    errors = [r for r in body["results"] if r["status"] == "error"]
    assert len(errors) == 1 and "workspace configuration could not be read (TenancyConfigError)" in errors[0]["detail"]
    assert _posts(net) == []


async def test_sentinel_probe_nothing_configured_is_one_unconfigured_row_unified(routes, net, monkeypatch):
    body = await _sentinel_run(routes, monkeypatch, {})
    rows = [r for r in body["results"] if r["credential"] == "SENTINEL_RO"]
    assert len(rows) == 1 and rows[0]["status"] == "unavailable" and "Fix:" in rows[0]["detail"]


async def test_sentinel_probe_one_workspace_failing_does_not_hide_the_other_unified(routes, net, monkeypatch):
    net["answers"][_WA] = 403
    body = await _sentinel_run(routes, monkeypatch, _env(SENTINEL_WORKSPACES=f"{_TA}={_WA};{_TB}={_WB}",
                                                         AZURE_TENANT_IDS=f"{_TA},{_TB}"))
    rows = _sentinel_rows(body)
    assert rows[(_TA, _WA)]["status"] == "not-checkable" and rows[(_TB, _WB)]["status"] == "ok"
    assert body["summary"]["sentinel"]["status"] == "not-checkable"  # the worst row, not the first


async def test_sentinel_probe_single_tenant_legacy_keeps_todays_shape_unified(routes, net, monkeypatch):
    body = await _sentinel_run(routes, monkeypatch, _without(_env(AZURE_TENANT_ID=_TA, SENTINEL_WORKSPACE_ID=_WA),
                                                             "SENTINEL_WORKSPACES", "AZURE_TENANT_IDS"))
    assert _posts(net) == [(_TA, _WA)]
    rows = _sentinel_rows(body)
    assert list(rows) == [(_TA, _WA)]
    assert rows[(_TA, _WA)]["status"] == "ok"
    assert rows[(_TA, _WA)]["detail"] == "read succeeded via the workspace query; token Data.Read: no, access likely from the Azure RBAC role (probe UNVERIFIED)."


# -- host-aware 401/403 text (shared tenancy.describe, the one describe() the unified probes build on) --------------

@pytest.mark.parametrize("host,cause,fix", [
    ("api.loganalytics.io", "access refused",
     "assign Log Analytics Reader or Log Analytics Data Reader on the workspace"),
    ("management.azure.com", "access refused",
     "assign Log Analytics Reader or Log Analytics Data Reader on the workspace"),
    ("graph.microsoft.com", "the app registration lacks a required Graph API permission",
     "grant admin consent for the permission this call needs"),
    ("api.security.microsoft.com", "the app registration lacks a Defender API permission",
     "grant the Defender API permission and admin consent"),
])
def test_http_detail_403_is_host_aware_unified(host, cause, fix):
    assert tenancy.describe("Probe", status=403, url=f"https://{host}") == f"Probe failed: HTTP 403 from {host}, {cause}. Fix: {fix}"


def test_http_detail_403_unknown_host_is_neutral_unified():
    d = tenancy.describe("Probe", status=403, url="https://example.test")
    assert d.startswith("Probe failed: HTTP 403 from example.test, ") and "workspace" not in d and "Graph" not in d
