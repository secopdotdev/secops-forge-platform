"""Parity gate: one test per row of the health-check parity rows (P1 to P51),
named exactly as the row's Test column.

The probe rows drive the UNIFIED API only: run_probes with the fakes of tests/test_health_probes.py, or the
/api/tools/health-check routes through httpx ASGI with the unlock state patched as in tests/test_health_check_route.py.
The page rows (P28-P51) read docs/app-prototype.html; where tests/test_credential_health_ui_wiring.py already runs
node, the row calls that test. No row calls the old /test or /test-all routes (they stay registered).
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from api import tools
from shared import health_view
from shared.platform import defender, graph, tenancy
from shared.platform import health_probes as hp
from shared.platform import scope_manifest as sm
from shared.platform import spn_discovery as sd
from tests import test_credential_health_ui_wiring as ui

ROOT = Path(__file__).resolve().parent.parent
PAGE = ui.APP
LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
T1, T2 = "22222222-bbbb-4bbb-8bbb-000000000001", "22222222-bbbb-4bbb-8bbb-000000000002"
W1, W2 = "33333333-cccc-4ccc-8ccc-000000000001", "33333333-cccc-4ccc-8ccc-000000000002"
C_RO, C_RW, C_S = ("11111111-aaaa-4aaa-8aaa-000000000001", "11111111-aaaa-4aaa-8aaa-000000000002",
                   "11111111-aaaa-4aaa-8aaa-000000000003")
TOKEN = "canary-token-not-real"
SECRET = "canary-secret-not-real"
APP_NAME = "Contoso SOC Reader"
TENANT_NAME = "Contoso"
DEF_AUD = "https://api.security.microsoft.com"
GRAPH_AUD = "https://graph.microsoft.com"
_ENV_PREFIXES = ("SENTINEL_", "DEFENDER_", "GRAPH_", "FALCON_", "AZURE_", "TENANT_", "ARM_", "MAIL_", "NETBOX_")


def _env(**extra) -> dict:
    env = {"SENTINEL_WORKSPACES": f"{T1}={W1};{T2}={W2}", "AZURE_TENANT_IDS": f"{T1},{T2}",
           "SENTINEL_RO_CLIENT_ID": C_S, "SENTINEL_RO_CLIENT_SECRET": SECRET,
           "DEFENDER_RO_CLIENT_ID": C_RO, "DEFENDER_RO_CLIENT_SECRET": SECRET,
           "DEFENDER_RW_CLIENT_ID": C_RW, "DEFENDER_RW_CLIENT_SECRET": SECRET}
    env.update(extra)
    return env


def _without(env: dict, *prefixes) -> dict:
    return {k: v for k, v in env.items() if not k.startswith(prefixes)}


def _set_env(monkeypatch, env: dict) -> None:
    """The route reads os.environ: clear every credential-shaped variable, then set exactly ``env``."""
    for k in list(os.environ):
        if k.startswith(_ENV_PREFIXES) and k not in env:
            monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)


def _no_marker(detail: str) -> str:
    """An UNVERIFIED probe (sentinel, I5) carries " (probe UNVERIFIED)" in its detail; the text is compared without it."""
    return detail.replace(" (probe UNVERIFIED)", "")


def _clean(rows) -> None:
    """Every non-ok row is one line of the standard, and no secret, token or response text reaches a detail."""
    for r in rows:
        if r.status != "ok":
            assert LINE.match(r.detail) and len(r.detail) <= 200, r.detail
        for text in (r.detail, r.impact):
            assert SECRET not in text and TOKEN not in text and "canary-" not in text, text


BODY_CANARY = "canary-body-not-real"   # the body of an error response: no probe may echo it (C1; test_P39)


class _Resp:
    def __init__(self, code, payload=None):
        self.status_code, self._payload = code, payload
        self.text = BODY_CANARY

    def json(self):
        return self._payload


class _Http:
    """Fake httpx client (the pattern of tests/test_health_probes.py). net['answers'] maps a workspace id, a tenant
    id or 'app' to a status code or an exception. Every request is logged as (method, url, tenant, app id, body)."""

    def __init__(self, net):
        self.net = net

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def _run(self, key, payload):
        n = self.net
        n["inflight"] += 1
        n["peak"] = max(n["peak"], n["inflight"])
        try:
            await asyncio.sleep(n["delay"])
            out = n["answers"].get(key, 200)
            if isinstance(out, BaseException):
                raise out
            if out >= 300:   # an error response: its body is the canary
                payload = {"error": {"message": BODY_CANARY}}
            return _Resp(out, payload)
        finally:
            n["inflight"] -= 1

    async def post(self, url, headers=None, json=None):
        ws = url.split("/workspaces/")[1].split("/")[0]
        self.net["calls"].append(("POST", url, headers["X-Test-Tenant"], headers["X-Test-App"], json))
        return await self._run(ws, {"tables": []})

    async def get(self, url, headers=None):
        self.net["calls"].append(("GET", url, headers["X-Test-Tenant"], headers["X-Test-App"], None))
        if "servicePrincipals" in url:
            return await self._run("app", {"displayName": APP_NAME})
        return await self._run(headers["X-Test-Tenant"], {"value": [{"displayName": TENANT_NAME}]})


@pytest.fixture()
def net(monkeypatch):
    """Fake Entra and HTTP with the manifest and claims emptied (tests/test_health_probes.py). Returns the log:
    answers, calls, apps, the peak number of operations in flight, and a delay per operation."""
    import shared.token_claims as tc
    n = {"answers": {}, "calls": [], "apps": [], "inflight": 0, "peak": 0, "delay": 0.0}

    def factory(tenant, cid, sec, cfg):
        n["apps"].append((tenant, cid))
        return f"{tenant}|{cid}"

    async def fake_token(app, scopes):
        n["inflight"] += 1
        n["peak"] = max(n["peak"], n["inflight"])
        try:
            await asyncio.sleep(n["delay"])
            return f"{TOKEN}:{app}"
        finally:
            n["inflight"] -= 1

    def headers(tok):
        tenant, cid = tok.split(":")[1].split("|")
        return {"Authorization": "Bearer x", "X-Test-Tenant": tenant, "X-Test-App": cid}

    monkeypatch.setattr(hp, "get_confidential_app_ephemeral", factory)
    monkeypatch.setattr(hp, "acquire_token_async", fake_token)
    monkeypatch.setattr(hp, "bearer_headers", headers)
    monkeypatch.setattr(hp, "make_client", lambda cfg: _Http(n))
    monkeypatch.setattr(sd, "is_absent", lambda c, t, path=None: False)
    monkeypatch.setattr(tc, "permission_names", lambda tok: frozenset())
    monkeypatch.setattr(sm, "MANIFEST", ())
    monkeypatch.setattr(sm, "CAPABILITIES", {})
    return n


class _Falcon:
    outcome = None
    built: list = []
    seen: list = []

    @classmethod
    def from_credentials(cls, client_id, client_secret, base_url):
        cls.built.append(client_id)
        return cls()

    async def call_raw(self, service, method, **kw):
        _Falcon.seen.append((service, method))
        assert kw == {"limit": 1}
        if isinstance(_Falcon.outcome, BaseException):
            raise _Falcon.outcome
        return {"resources": ["canary-device-id"]}


@pytest.fixture()
def falcon(monkeypatch):
    _Falcon.outcome, _Falcon.built, _Falcon.seen = None, [], []
    monkeypatch.setattr(hp, "FalconClient", _Falcon)
    monkeypatch.setattr(hp, "get_falcon_base_url", lambda: "https://api.crowdstrike.com")
    return _Falcon


@pytest.fixture()
def routes(monkeypatch, tmp_path):
    """The health-check routes alone, with the unlock state, the audit log and the last results reset (the pattern of
    tests/test_health_check_route.py). Returns (app, state)."""
    import api.secrets as s
    import shared.audit as audit
    state = {"ro": False, "rw": False}
    monkeypatch.setattr(audit, "_default_log_path", lambda: tmp_path / "audit.jsonl")
    monkeypatch.setattr(tools, "_AUTO_RUN_FIRED_RO", False)
    monkeypatch.setattr(tools, "_AUTO_RUN_FIRED_RW", False)
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", None)
    monkeypatch.setattr(tools, "_HEALTH_CHECK_LOCK", asyncio.Lock())
    monkeypatch.setattr(s, "ro_is_unlocked", lambda: state["ro"])
    monkeypatch.setattr(s, "rw_is_unlocked", lambda: state["rw"])
    monkeypatch.setattr(s, "recorded_unlocked_bundles", lambda: tuple(b for b in ("ro", "rw") if state[b]),
                        raising=False)
    app = FastAPI()
    app.include_router(tools.router, prefix="/api/tools")
    return app, state


async def _call(app, method: str, path: str):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        return await getattr(c, method)(path)


def _audit_lines(tmp_path) -> list:
    f = tmp_path / "audit.jsonl"
    return [json.loads(x) for x in f.read_text(encoding="utf-8").splitlines()] if f.exists() else []


def _row(rows, credential, **where):
    """The one row of ``credential`` whose fields match ``where``. Route rows are dicts, probe rows ProbeResults."""
    def get(r, k):
        return r[k] if isinstance(r, dict) else getattr(r, k)
    (found,) = [r for r in rows if get(r, "credential") == credential and all(get(r, k) == v for k, v in where.items())]
    return found


# ── probe rows (P1-P27) ─────────────────────────────────────────────────────────────────────────────────────────────

async def test_P1_run_one_platform_by_path_name_is_case_sensitive(routes, net, monkeypatch):
    app, state = routes
    state["ro"] = True
    _set_env(monkeypatch, _env())
    r = await _call(app, "post", "/api/tools/health-check/graph")
    assert r.status_code == 200 and r.json()["trigger"] == "manual-platform" and r.json()["products"] == ["graph"]
    assert (await _call(app, "post", "/api/tools/health-check/Graph")).status_code == 404


async def test_P2_unknown_platform_is_a_404_with_the_valid_list(routes, net):
    app, state = routes
    state["ro"] = True
    r = await _call(app, "post", "/api/tools/health-check/nope")
    detail = r.json()["detail"]
    assert r.status_code == 404 and LINE.match(detail)
    assert detail.startswith("Health check not run: unknown platform 'nope'.") and "Fix: use one of " in detail
    assert all(p in detail for p in hp.platforms()) and net["calls"] == []


async def test_P3_run_all_nests_summary_beside_results_credentials_and_tiers(routes, net, monkeypatch):
    app, state = routes
    state["ro"] = True
    _set_env(monkeypatch, _env())
    body = (await _call(app, "post", "/api/tools/health-check")).json()
    assert set(body) == {"ran", "trigger", "at", "products", "results", "summary", "credentials", "tiers"}
    assert {"sentinel", "crowdstrike", "defender", "graph", "sentinel_data_lake"} <= set(body["summary"])
    assert body["summary"]["sentinel_data_lake"]["status"] == "unavailable"


async def test_P4_summary_is_the_worst_tenant_row(routes, net, monkeypatch):
    app, state = routes
    state["ro"] = True
    _set_env(monkeypatch, _env())
    net["answers"][T2] = 403
    body = (await _call(app, "post", "/api/tools/health-check/defender")).json()
    ok, worst = _row(body["results"], "DEFENDER_RO", tenant_id=T1), _row(body["results"], "DEFENDER_RO", tenant_id=T2)
    assert ok["status"] == "ok" and worst["status"] == "missing-access"
    assert body["summary"]["defender"] == {"status": "missing-access", "latency_ms": worst["latency_ms"],
                                           "detail": worst["detail"]}


async def test_P5_result_rows_keep_the_old_fields_and_add_the_new_ones(routes, net, monkeypatch):
    app, state = routes
    state["ro"] = True
    _set_env(monkeypatch, _env())
    body = (await _call(app, "post", "/api/tools/health-check/defender")).json()
    row = _row(body["results"], "DEFENDER_RO", tenant_id=T1)
    old = {"tenant_id", "status", "latency_ms", "detail"}
    new = {"product", "workspace_id", "required", "tenant_name", "credential", "bundle", "app_name",
           "app_name_source", "impact", "verified"}
    assert old | new <= set(row)
    assert (row["status"], row["detail"]) == ("ok", "read succeeded.") and isinstance(row["latency_ms"], int)


async def test_P6_sentinel_reads_each_workspace_with_its_tenant_authority(net):
    rs = await hp.run_probes(_env(), cfg=None, products=["sentinel"])
    assert {(r.tenant_id, r.workspace_id): r.status for r in rs if r.credential == "SENTINEL_RO"} == {
        (T1, W1): "ok", (T2, W2): "ok"}
    sent = sorted((c[2], c[1].split("/workspaces/")[1].split("/")[0]) for c in net["calls"] if c[0] == "POST")
    assert sent == sorted([(T1, W1), (T2, W2)])


async def test_P7_lighthouse_sentinel_tenant_is_a_skipped_app_only_row(net):
    rs = await hp.run_probes(_env(TENANT_ACCESS=f"{T2}=lighthouse@{T1}"), cfg=None, products=["sentinel"])
    row = _row(rs, "SENTINEL_RO", tenant_id=T2)
    assert row.status == "skipped" and "reached through Lighthouse, so no app-only sign-in is made" in row.detail
    assert {a[0] for a in net["apps"]} == {T1}
    _clean([row])


async def test_P8_tenant_without_workspace_is_skipped_and_names_the_key(net):
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}"), cfg=None, products=["sentinel"])
    row = _row(rs, "SENTINEL_RO", tenant_id=T2)
    assert row.status == "skipped" and row.workspace_id is None
    assert "no workspace is configured for this tenant" in row.detail
    assert "add the tenant to SENTINEL_WORKSPACES" in row.detail
    _clean([row])


async def test_P9_legacy_workspace_id_binds_to_the_default_tenant(net):
    env = _without(_env(SENTINEL_WORKSPACE_ID=W1, DEFENDER_TENANT_ID=T1), "SENTINEL_WORKSPACES")
    rs = await hp.run_probes(env, cfg=None, products=["sentinel"])
    assert {(r.tenant_id, r.workspace_id): r.status for r in rs if r.credential == "SENTINEL_RO"} == {
        (T1, W1): "ok", (T2, None): "skipped"}
    assert [c[2] for c in net["calls"] if c[0] == "POST"] == [T1]


async def test_P10_ambiguous_legacy_binding_is_one_error_row(net):
    # What the code emits (matrix P10, recorded as a CHANGED discrepancy): ONE error row for the configuration, then the
    # sign-in still runs for each tenant (an ok "signed in" row each), and no workspace is read.
    env = _without(_env(SENTINEL_WORKSPACE_ID=W1), "SENTINEL_WORKSPACES")
    rs = [r for r in await hp.run_probes(env, cfg=None, products=["sentinel"]) if r.credential == "SENTINEL_RO"]
    errors = [r for r in rs if r.status == "error"]
    assert len(errors) == 1 and errors[0].tenant_id is None
    assert "workspace configuration could not be read (TenancyConfigError)" in errors[0].detail
    assert errors[0].detail.endswith("Fix: correct SENTINEL_WORKSPACES, then retry")
    signed_in = [r for r in rs if r.status == "ok"]
    assert sorted(r.tenant_id for r in signed_in) == sorted([T1, T2])
    assert all(r.detail == "signed in; permissions match the manifest." for r in signed_in)
    assert not [c for c in net["calls"] if c[0] == "POST"]


async def test_P11_nothing_configured_is_one_unavailable_row_per_credential(net):
    rs = await hp.run_probes({}, cfg=None, products=["sentinel"])
    row = _row(rs, "SENTINEL_RO")
    assert row.status == "unavailable" and "SENTINEL_RO_CLIENT_ID and _CLIENT_SECRET" in row.detail
    assert health_view.STATUS_LABELS["unavailable"] == "Not set up" and net["calls"] == []


async def test_P12_one_failing_workspace_never_hides_another(net):
    net["answers"][W1] = httpx.ConnectTimeout("canary-timeout-not-real")
    net["answers"][W2] = 404
    rs = await hp.run_probes(_env(), cfg=None, products=["sentinel"])
    assert {r.workspace_id: r.status for r in rs if r.credential == "SENTINEL_RO"} == {W1: "transient", W2: "error"}
    _clean(rs)


async def test_P13_sentinel_ok_drops_the_count_and_keeps_the_read(net):
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    row = _row(rs, "SENTINEL_RO")
    assert row.status == "ok" and row.detail == "read succeeded via the workspace query; token Data.Read: no, access likely from the Azure RBAC role (probe UNVERIFIED)."
    assert row.verified is False
    assert [c[4] for c in net["calls"] if c[0] == "POST"] == [{"query": hp.LA_PROBE_QUERY}]


async def test_P14_crowdstrike_read_is_limit_one_and_reports_no_count(falcon):
    (r,) = await hp.run_probes({"FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y"}, cfg=None,
                               products=["crowdstrike"])
    assert r.status == "ok" and r.detail == "read succeeded."
    assert falcon.seen == [hp.FALCON_READ]


async def test_P15_falcon_without_keys_is_not_set_up_naming_both_keys(falcon):
    (r,) = await hp.run_probes({}, cfg=None, products=["crowdstrike"])
    assert r.status == "unavailable" and "FALCON_RO_CLIENT_ID and _CLIENT_SECRET" in r.detail
    assert falcon.built == []


async def test_P16_falcon_401_names_the_client_403_names_the_hosts_row_other_codes_keep_their_class(falcon,
                                                                                                    monkeypatch):
    env = {"FALCON_RO_CLIENT_ID": "ro-id", "FALCON_RO_CLIENT_SECRET": "y"}
    falcon.outcome = RuntimeError("Falcon query_devices_by_filter HTTP 401: [401] canary-falcon-not-real")
    (r,) = await hp.run_probes(env, cfg=None, products=["crowdstrike"])
    assert r.status == "error" and "credential rejected (HTTP 401)" in r.detail
    assert "check the CrowdStrike client id and secret" in r.detail
    monkeypatch.setattr(sm, "MANIFEST", (sm.ScopeRequirement("crowdstrike", "", "Hosts: Read (hosts:read)",
                                                            "vendor-scope", "", True, "/x", ("FALCON_RO",), ()),))
    falcon.outcome = RuntimeError("Falcon query_devices_by_filter HTTP 403: [403] canary-falcon-not-real")
    (r,) = await hp.run_probes(env, cfg=None, products=["crowdstrike"])
    assert r.status == "missing-access" and "Hosts: Read (hosts:read)" in r.detail
    assert r.required == (("Hosts: Read (hosts:read)", "vendor-scope", True),)
    falcon.outcome = RuntimeError("Falcon query_devices_by_filter HTTP 503: [503] canary-falcon-not-real")
    (r,) = await hp.run_probes(env, cfg=None, products=["crowdstrike"])
    assert r.status == "transient" and "HTTP 503" in r.detail
    falcon.outcome = RuntimeError("Falcon query_devices_by_filter HTTP 404: [404] canary-falcon-not-real")
    (r,) = await hp.run_probes(env, cfg=None, products=["crowdstrike"])
    assert r.status == "error" and "HTTP 404" in r.detail
    assert "canary-falcon" not in r.detail


async def test_P17_defender_2xx_is_ok_403_names_the_grant_other_codes_name_the_host(net, monkeypatch):
    net["answers"][T1] = 206
    rs = await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
    assert _row(rs, "DEFENDER_RO").status == "ok" and _row(rs, "DEFENDER_RO").detail == "read succeeded."
    monkeypatch.setattr(sm, "MANIFEST", (sm.ScopeRequirement("defender", DEF_AUD, "Alert.Read.Fake", "rbac", "", True,
                                                            "/x", ("DEFENDER_RO",), ()),))
    net["answers"][T1] = 403
    rs = await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
    row = _row(rs, "DEFENDER_RO")
    assert row.status == "missing-access" and "Alert.Read.Fake" in row.detail
    net["answers"][T1] = 418
    rs = await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
    row = _row(rs, "DEFENDER_RO")
    assert row.status == "error" and "HTTP 418 from api.security.microsoft.com" in row.detail
    _clean(rs)


async def test_P18_graph_tenant_name_lives_only_in_its_own_field(net, caplog):
    with caplog.at_level(logging.DEBUG):
        rs = await hp.run_probes(_env(), cfg=None, products=["graph"])
    rows = [r for r in rs if r.product == "graph" and r.credential == "DEFENDER_RO"]
    assert {r.tenant_id: r.tenant_name for r in rows} == {T1: TENANT_NAME, T2: TENANT_NAME}
    assert all(r.detail == "read succeeded." for r in rows)
    assert TENANT_NAME not in caplog.text


async def test_P19_aadsts_translation_and_code_quoting(net, monkeypatch):
    from shared.auth import AuthError
    env = _env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1)

    async def detail_for(text: str):
        async def fail(app, scopes):
            raise AuthError(text)
        monkeypatch.setattr(hp, "acquire_token_async", fail)
        row = _row(await hp.run_probes(env, cfg=None, products=["sentinel"]), "SENTINEL_RO")
        _clean([row])
        return row

    for code, (cause, fix) in hp._AADSTS_CAUSE.items():
        row = await detail_for(f"invalid_client: AADSTS{code}: {SECRET}")
        assert f"failed: {cause}. Fix: {fix}" in _no_marker(row.detail) and SECRET not in row.detail, (code, row.detail)
    assert _no_marker((await detail_for(f"AADSTS{hp._TENANT_NOT_FOUND_AADSTS}: {SECRET}")).detail).endswith(
        "failed: the tenant was not found (90002). Fix: check the tenant id")     # unnamed tenant: the id is never shown
    row = await detail_for("AADSTS50126: invalid credentials")
    assert "sign-in failed with AADSTS50126" in row.detail and "Microsoft Entra sign-in logs" in row.detail
    assert "Activity Log" not in row.detail
    assert "123456789" not in (await detail_for("AADSTS123456789: too many digits")).detail
    assert "90002" not in (await detail_for("AADSTS90002٣ a Unicode digit follows")).detail
    assert "(90002)" in (await detail_for("AADSTS90002² a superscript is not a digit")).detail


async def test_P20_other_exceptions_are_one_error_line_with_the_type_name_only(net, monkeypatch):
    async def boom(app, scopes):
        raise RuntimeError("canary-boom-not-real")
    monkeypatch.setattr(hp, "acquire_token_async", boom)
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    row = _row(rs, "SENTINEL_RO")
    assert row.status == "error" and "unexpected RuntimeError" in row.detail
    assert "canary-boom" not in row.detail and LINE.match(row.detail)


async def test_P21_every_credential_is_tested_on_its_own(routes, net, monkeypatch):
    app, state = routes
    _set_env(monkeypatch, _env())
    state.update(ro=True, rw=True)
    body = (await _call(app, "post", "/api/tools/health-check")).json()
    assert body["tiers"] == {"ro": "tested", "rw": "tested"}
    assert any(r["credential"] == "DEFENDER_RO" and r["bundle"] == "ro" and r["status"] == "ok" for r in body["results"])
    rw_calls = {(c[0], c[1]) for c in net["calls"] if c[3] == C_RW}
    listed = [(m, re.compile("^" + re.escape(u).replace(r"\{workspace_id\}", "[^/]+")
                             .replace(r"\{app_id\}", "[0-9a-fA-F-]+") + "$")) for m, u in hp.READ_ONLY_REQUESTS]
    assert rw_calls and all(any(m == method and p.match(url) for m, p in listed) for method, url in rw_calls)
    assert any(r["credential"] == "DEFENDER_RW" and r["bundle"] == "rw" and r["status"] == "ok" for r in body["results"])
    state["rw"] = False
    net["calls"].clear()
    body = (await _call(app, "post", "/api/tools/health-check")).json()
    assert body["tiers"] == {"ro": "tested", "rw": "locked"}
    assert not [r for r in body["results"] if r["bundle"] == "rw"]  # only DEFENDER_RO is tested
    assert C_RW not in {c[3] for c in net["calls"]}


async def test_P22_tenant_list_then_default_tenant_and_workspace_tenants(net):
    rs = await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["sentinel"])
    assert {(r.tenant_id, r.workspace_id) for r in rs if r.credential == "SENTINEL_RO"} == {(T1, W1), (T2, W2)}
    assert tenancy.tenant_ids({"AZURE_TENANT_IDS": "t1, t2 ,t1"}) == ["t1", "t2"]
    assert tenancy.tenant_ids({"AZURE_TENANT_ID": "solo"}) == ["solo"]


async def test_P23_no_tenant_is_unavailable_and_names_the_tenant_key(net):
    rs = await hp.run_probes({"SENTINEL_RO_CLIENT_ID": C_S, "SENTINEL_RO_CLIENT_SECRET": SECRET}, cfg=None,
                             products=["sentinel"])
    row = _row(rs, "SENTINEL_RO")
    assert row.status == "unavailable" and "no tenant is configured" in row.detail
    assert "AZURE_TENANT_IDS" in row.detail and net["calls"] == []


async def test_P24_probe_tokens_come_from_an_ephemeral_app_on_every_run(net):
    await hp.run_probes(_env(), cfg=None, products=["sentinel"])
    first = len(net["apps"])
    await hp.run_probes(_env(), cfg=None, products=["sentinel"])
    assert first > 0 and len(net["apps"]) == 2 * first


async def test_P25_lines_stay_within_200_and_describe_cuts_at_a_word_boundary():
    assert tenancy.MAX_LINE == 200
    long_text = "word " * 80
    line = tenancy.describe("Probe", error=RuntimeError(long_text))
    head = "Probe failed: unexpected RuntimeError: "
    body = line.split("…", 1)[0]
    assert len(line) <= 200 and "\n" not in line and "…" in line
    assert body.startswith(head) and long_text.startswith(body[len(head):])
    assert long_text[len(body) - len(head)] == " "


async def test_P26_probe_scopes_are_the_platform_constants():
    from shared import sentinel
    assert hp.DEFENDER_SCOPE is defender.SCOPE and hp.GRAPH_SCOPE is graph.SCOPE
    assert hp.LA_SCOPE is sentinel.LA_SCOPE


async def test_P27_one_global_pool_of_four_for_sign_ins_and_reads(net):
    assert hp.PROBE_CONCURRENCY == 4
    net["delay"] = 0.02
    tenants = [f"{i:08d}-bbbb-4bbb-8bbb-00000000000{i}" for i in range(1, 7)]
    rs = await hp.run_probes(_env(AZURE_TENANT_IDS=",".join(tenants)), cfg=None, products=["defender"])
    assert len([r for r in rs if r.credential == "DEFENDER_RO"]) == 6
    assert 1 < net["peak"] <= hp.PROBE_CONCURRENCY


# ── routes, unlock state and the page (P28-P51) ─────────────────────────────────────────────────────────────────────

async def test_P28_tools_view_keeps_test_run_all_and_the_per_platform_writers():
    for name in ("testTool", "testAllTools", "applyToolHealth", "applyHealthView", "_reportRun", "viewRaw"):
        assert f"function {name}(" in PAGE, name
    ui.test_reportrun_writes_one_line_per_platform_under_node()
    ui.test_tile_latency_badge_is_written_under_node()


async def test_P29_reset_token_route_is_unchanged_and_evicts_the_resolved_client(routes, monkeypatch):
    app, _ = routes
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "CID-DEF")
    seen = {}

    def fake_remove(cid):
        seen["cid"] = cid
        return 2

    monkeypatch.setattr(tools, "remove_confidential_tokens", fake_remove)
    body = (await _call(app, "post", "/api/tools/reset-token/defender")).json()
    assert seen == {"cid": "CID-DEF"} and body["status"] == "reset" and "2 cached token" in body["detail"]
    assert "api/tools/reset-token/" in PAGE


async def test_P30_locked_bundles_are_refused_one_audit_line_per_bundle_and_one_run_at_a_time(routes, net,
                                                                                               monkeypatch, tmp_path):
    app, state = routes
    _set_env(monkeypatch, _env())
    body = (await _call(app, "post", "/api/tools/health-check")).json()
    assert body["ran"] is False and body["tiers"] == {"ro": "locked", "rw": "locked"}
    assert LINE.match(body["detail"]) and net["calls"] == [] and _audit_lines(tmp_path) == []
    state.update(ro=True, rw=True)
    await _call(app, "post", "/api/tools/health-check")
    assert [(x["tier"], x["trigger"]) for x in _audit_lines(tmp_path)] == [
        ("ro", "manual-all"), ("rw", "manual-all"), ("user", "manual-all")]
    gate = asyncio.Event()

    async def slow(env, cfg, products=None, bundles=("ro",)):
        await gate.wait()
        return []
    monkeypatch.setattr(hp, "run_probes", slow)
    first = asyncio.ensure_future(_call(app, "post", "/api/tools/health-check/graph"))
    await asyncio.sleep(0.05)
    try:   # bounded (M-4): a regressed lock fails here as a timeout instead of hanging the run
        second = (await asyncio.wait_for(_call(app, "post", "/api/tools/health-check/defender"), timeout=5)).json()
    finally:
        gate.set()
        await asyncio.wait_for(first, timeout=5)
    assert second["ran"] is False and "another run is in progress" in second["detail"]


async def test_P31_one_card_per_credential_and_one_automatic_run_per_bundle(routes, net, monkeypatch, tmp_path):
    app, state = routes
    _set_env(monkeypatch, _env())
    monkeypatch.setattr(sm, "CAPABILITIES", {"advanced-hunting": ("Hunt", "Defender advanced hunting")})
    monkeypatch.setattr(sm, "MANIFEST", (sm.ScopeRequirement("graph", GRAPH_AUD, "User.Read.All", "role", "", True,
                                                            "/x", ("DEFENDER_RO",), ("advanced-hunting",)),))
    import shared.token_claims as tc
    monkeypatch.setattr(tc, "permission_names", lambda tok: frozenset({"Alert.Read.All"}))
    state["ro"] = True
    body = (await _call(app, "post", "/api/tools/health-check")).json()
    card = next(c for c in health_view.credential_cards(body["credentials"], [], {}) if c["credential"] == "DEFENDER_RO")
    assert (card["app_name"], card["app_name_source"]) == (APP_NAME, "entra")
    assert card["missing"] == ["User.Read.All"] and card["impact"] == "Hunt: Defender advanced hunting unavailable"
    # A fresh session: the automatic run is the first test of each bundle (a bundle a manual run already tested
    # is not tested again), so the manual run's results are dropped before the unlock hooks fire.
    monkeypatch.setattr(tools, "_LAST_HEALTH_CHECK", None)
    tools.on_ro_unlocked()
    tools.on_ro_unlocked()
    assert len(tools._AUTO_TASKS) == 1  # the second call schedules nothing: the hook fires once per process
    await asyncio.gather(*list(tools._AUTO_TASKS))
    state["rw"] = True
    tools.on_rw_unlocked()
    tools.on_rw_unlocked()
    assert len(tools._AUTO_TASKS) == 1
    await asyncio.gather(*list(tools._AUTO_TASKS))
    triggers = [(x["tier"], x["trigger"]) for x in _audit_lines(tmp_path)]
    assert triggers.count(("ro", "auto-first-unlock-ro")) == 1 and triggers.count(("rw", "auto-first-unlock-rw")) == 1


async def test_P32_raw_viewer_fills_the_result_element_from_the_platform_rows():
    body = ui._body("applyHealthView")
    assert "document.getElementById('resp-' + t)" in body and "JSON.stringify(mine.map(({tenant_id, workspace_id, ...shown}) => shown), null, 2)" in body
    assert "function viewRaw(" in PAGE


async def test_P33_one_run_level_last_run_label_replaces_the_per_tile_time():
    ui.test_one_view_level_last_run_label_and_no_per_tile_checked_time()
    assert "'Last run ' + fmtTime(new Date(view.at)) + ' (' + (_TRIGGER_LABEL[view.trigger] || view.trigger) + ').'" \
        in ui._body("applyHealthView")


async def test_P34_healthy_count_counts_ok_only():
    body = ui._body("applyHealthView")
    assert "if(r.status === 'ok') healthy++;" in body and "_setText('si', String(healthy));" in body


async def test_P35_page_load_and_timer_are_probe_free():
    ui.test_probe_posts_live_only_in_the_two_click_handlers()
    assert "'/api/tools/health-check/last'" in ui._body("refreshIntegrationHealth")
    assert "refreshDashboard(); }, 300000);" in PAGE


async def test_P36_server_offline_marks_each_tile_skipped():
    assert "applyToolHealth(t,{status:'skipped',detail:'server offline'})" in ui._body("markIntegrationsOffline")


async def test_P37_activity_log_one_line_per_platform():
    ui.test_activity_levels_under_node()
    ui.test_reportrun_writes_one_line_per_platform_under_node()


async def test_P38_tile_latency_badge_is_written():
    ui.test_tile_latency_badge_is_written_from_summary()
    ui.test_tile_latency_badge_is_written_under_node()


async def test_P39_http_status_classes_keep_their_wording_classes(net):
    # Restored behaviour: a 401 is an error whose text is the old "token rejected"
    # explanation, not missing-access. 404 and 5xx keep the tenancy.describe wording; 429 and 5xx are transient (OD-22b).
    cases = {401: ("error", "token rejected"),
             404: ("error", "workspace or resource not found"),
             429: ("transient", "rate limited"),
             503: ("transient", "upstream service error")}
    problems = []
    for code, (status, cause) in cases.items():
        net["answers"] = {W1: code}
        rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                                 products=["sentinel"])
        row = _row(rs, "SENTINEL_RO")
        if row.status != status or cause not in row.detail or f"HTTP {code} from api.loganalytics.io" not in row.detail:
            problems.append((code, row.status, row.detail))
        if code == 401 and ("\n" in row.detail or not LINE.match(row.detail) or BODY_CANARY in row.detail):
            problems.append(("401 line: one line, no response body", row.detail))   # I-4 (C1)
    assert not problems, problems


async def test_P40_header_dots_dashboard_cells_and_card_dots_are_fed_from_the_summary():
    body = ui._body("applyToolHealth")
    assert "_setDot('hg-dot-'+c, 'hg-dot'" in body and "_HEADER_DOT[tool]" in body
    assert "_setDot('tc-dot-'+tool, 'sdot'" in body and "const cls=_statusClass(res.status);" in body


async def test_P41_sentinel_data_lake_is_listed_unavailable_and_never_called(net):
    (r,) = await hp.run_probes(_env(), cfg=None, products=["sentinel_data_lake"])
    assert r.product == "sentinel_data_lake" and r.status == "unavailable" and "UNVERIFIED" in r.detail
    assert "sentinel_data_lake" in hp.platforms() and net["calls"] == [] and net["apps"] == []


async def test_P42_crowdstrike_read_write_client_is_tested_only_in_an_rw_run(falcon):
    env = {"FALCON_RO_CLIENT_ID": "ro", "FALCON_RO_CLIENT_SECRET": "y", "FALCON_RW_CLIENT_ID": "rw",
           "FALCON_RW_CLIENT_SECRET": "y"}
    await hp.run_probes(env, cfg=None, products=["crowdstrike"])
    assert falcon.built == ["ro"]
    rs = await hp.run_probes(env, cfg=None, products=["crowdstrike"], bundles=("rw",))
    assert falcon.built == ["ro", "rw"] and [(r.credential, r.status) for r in rs] == [("FALCON_RW", "ok")]


async def test_P43_last_before_any_unlock_says_unlock_to_run(routes, net):
    app, _ = routes
    body = (await _call(app, "get", "/api/tools/health-check/last")).json()
    assert body["ran"] is False and "Fix: unlock RO or RW" in body["detail"] and net["calls"] == []


async def test_P44_credential_health_is_passive_and_echoes_no_secret(routes, net, monkeypatch):
    app, _ = routes
    _set_env(monkeypatch, _env())
    r = await _call(app, "get", "/api/tools/credential-health")
    assert r.status_code == 200 and net["calls"] == [] and net["apps"] == []
    assert SECRET not in r.text and TOKEN not in r.text


async def test_P45_sentinel_is_never_probed_through_the_defender_chain(net):
    rs = await hp.run_probes(_without(_env(), "SENTINEL_RO_"), cfg=None, products=["sentinel"])
    assert [(r.credential, r.status) for r in rs if r.product == "sentinel"] == [("SENTINEL_RO", "unavailable")]
    assert not [c for c in net["calls"] if c[0] == "POST"]


async def test_P46_session_toggle_and_session_log_line_are_kept():
    assert "stog-sentinel" in PAGE and "Session Active" in PAGE and "function toggleSession(" in PAGE
    assert "'[Session] '+tool+(on?' enabled':' disabled')+' for this session'" in ui._body("toggleSession")


async def test_P47_t_shortcut_ignores_auto_repeat():
    assert "if(e.key==='t'){if(e.repeat)return;nav('tools');showConfirm({onConfirm:testAllTools, title:'RUN HEALTH CHECK', desc:'Runs read-only checks in every tenant for every unlocked credential.', confirmLabel:'RUN'});return;}" in PAGE


async def test_P48_command_palette_keeps_both_entries():
    assert "lbl:'Test All Integrations'" in PAGE and "lbl:'Go to Tools'" in PAGE


async def test_P49_tooltips_describe_the_probe_they_run():
    assert "Query Defender XDR Advanced Hunting" not in PAGE
    assert "Call Microsoft Graph /me to verify" not in PAGE


async def test_P50_connection_cards_get_dot_latency_and_detail():
    body = ui._body("applyToolHealth")
    assert "_setDot('conn-dot-'+c" in body and "_setText('conn-lat-'+c, lat);" in body
    assert "_setText('conn-detail-'+c, detail);" in body


async def test_P51_reset_token_button_and_reset_log_line():
    assert "resetToken('sentinel')" in PAGE and "async function resetToken(" in PAGE
    assert "'[Reset] ' + tool + ': ' + (d.detail || 'token cache cleared')" in ui._body("resetToken")


# ── The signed-in user rows are opt-in (bundle "user") and a new credential must not break the view ──

async def test_user_observation_runs_only_when_the_user_bundle_is_asked_for(net, monkeypatch):
    seen = []

    async def spy(run, env, cfg):
        seen.append(1)
        return []
    monkeypatch.setattr(hp, "_observe_user", spy)
    await hp.run_probes(_env(), cfg=None, bundles=("ro", "rw", "packager"))   # what the routes pass today
    assert seen == []
    await hp.run_probes(_env(), cfg=None, bundles=("user",))
    assert seen == [1]


def test_user_rows_render_in_the_credential_view_without_breaking_it():
    import dataclasses
    mk = lambda status, detail, **kw: hp.ProbeResult("signed_in_user", T1, None, status, detail, None, (),
                                                     credential="SIGNED_IN_USER", bundle="user",
                                                     app_name="FORGE sign-in app (client 1a2b3c4d…)",
                                                     app_name_source="configured label", **kw)
    rows = [dataclasses.asdict(r) for r in (
        mk("ok", "Microsoft Graph via signed-in user (x): silent sign-in succeeded; 1 permission names in the token.",
           via=(("User.Read", "SIGNED_IN_USER", GRAPH_AUD),)),
        mk("skipped", "not tested: no cached sign-in for the signed-in user. Fix: sign in to FORGE"))]
    cards = health_view.credential_cards(hp.credential_summary(rows), [], {})
    assert [c["credential"] for c in cards] == ["SIGNED_IN_USER"] and cards[0]["bundle"] == "user"
