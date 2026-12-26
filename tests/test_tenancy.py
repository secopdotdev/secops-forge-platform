"""N-tenant / workspace resolution core (slice 1a).

Pure model + parsers + describe() in shared/platform/tenancy.py, and the AddonContext
API built on them (tenants / access_path / workspaces / client_for / for_each_workspace).
Everything is offline: the MSAL app builder is a recording fake, nothing touches the
network.
"""
from __future__ import annotations

import asyncio
import logging
import re

import pytest

from shared.addons.context import AddonContext, MissingCredentialsError
from shared.config import AppConfig
from shared.platform import tenancy
from shared.platform.tenancy import (
    AccessPath,
    LighthouseAppOnlyError,
    TenancyConfigError,
    TenantRef,
    TenantResult,
    WorkspaceRef,
    describe,
)

TA = "1a2b3c4d-1111-4111-8111-111111111111"
TB = "22220000-2222-4222-8222-222222222222"
TC = "9a9a9a9a-3333-4333-8333-333333333333"
TM = "aaaaaaaa-4444-4444-8444-444444444444"  # a managing (Lighthouse) tenant
WA = "66660000-5555-4555-8555-555555555555"
WB = "77770000-6666-4666-8666-666666666666"
WC = "88880000-7777-4777-8777-777777777777"
SUB = "11111111-2222-3333-4444-555555555555"
SECRET = "s3cr3t-value-DO-NOT-LEAK"
_CRED = {"SENTINEL_RO_CLIENT_ID": "the-client-id", "SENTINEL_RO_CLIENT_SECRET": SECRET}

LIGHTHOUSE_MSG = (
    "{t} is reachable only via Azure Lighthouse (signed-in user). "
    "Fix: use direct access for app-only runs, or run from a signed-in PIM session."
)


# ---------------------------------------------------------------------------
# model
# ---------------------------------------------------------------------------

def test_model_defaults_and_shapes():
    path = AccessPath(resource_tenant=TA, method="direct", token_tenant=TA, via=None)
    ws = WorkspaceRef(workspace_id=WA, tenant_id=TA, access=path)
    assert ws.transport == "data_plane" and ws.source == "explicit"
    assert ws.resource_id is None and ws.subscription_id is None and ws.name is None
    assert TenantRef(TA).id == TA
    res = TenantResult(tenant_id=TA, ok=True, value=3, error=None, path=path)
    assert res.ok and res.value == 3 and res.error is None and res.path is path


# ---------------------------------------------------------------------------
# SENTINEL_WORKSPACES parser
# ---------------------------------------------------------------------------

def test_workspaces_single_valid_entry():
    (ws,) = tenancy.parse_sentinel_workspaces(f"{TA}={WA}")
    assert (ws.workspace_id, ws.tenant_id, ws.source) == (WA, TA, "explicit")
    assert ws.access == AccessPath(TA, "direct", TA, None)
    assert ws.transport == "data_plane"
    assert ws.resource_id is None


def test_workspaces_optional_fields_build_the_resource_id():
    (ws,) = tenancy.parse_sentinel_workspaces(f"{TA}={WA},{SUB},rg-sec,law-prod")
    assert (ws.subscription_id, ws.resource_group, ws.name) == (SUB, "rg-sec", "law-prod")
    assert ws.resource_id == (
        f"/subscriptions/{SUB}/resourceGroups/rg-sec"
        "/providers/Microsoft.OperationalInsights/workspaces/law-prod"
    )


def test_workspaces_partial_optional_fields_have_no_resource_id():
    (ws,) = tenancy.parse_sentinel_workspaces(f"{TA}={WA},{SUB}")
    assert ws.subscription_id == SUB and ws.resource_id is None
    (ws,) = tenancy.parse_sentinel_workspaces(f"{TA}={WA},,rg-sec,law")  # empty slot skipped
    assert ws.subscription_id is None and ws.resource_group == "rg-sec" and ws.resource_id is None


def test_workspaces_n_entries_keep_order_and_repeated_tenant_is_allowed():
    refs = tenancy.parse_sentinel_workspaces(f"{TA}={WA};{TB}={WB};{TA}={WC}")
    assert [(r.tenant_id, r.workspace_id) for r in refs] == [(TA, WA), (TB, WB), (TA, WC)]


@pytest.mark.parametrize("text", ["", "   ", "\n", ";", " ; ; "])
def test_workspaces_empty_and_blank_are_empty(text):
    assert tenancy.parse_sentinel_workspaces(text) == []
    assert tenancy.parse_sentinel_workspaces(None) == []


def test_workspaces_whitespace_is_tolerated_and_trailing_separator_too():
    refs = tenancy.parse_sentinel_workspaces(f"  {TA} = {WA} , {SUB} , rg , law ;\n {TB}={WB} ; ")
    assert [(r.tenant_id, r.workspace_id) for r in refs] == [(TA, WA), (TB, WB)]
    assert refs[0].name == "law"


def test_workspaces_exact_duplicate_entry_is_deduped():
    refs = tenancy.parse_sentinel_workspaces(f"{TA}={WA};{TA}={WA}")
    assert len(refs) == 1


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (
            "tenantonly",
            "SENTINEL_WORKSPACES: entry 1 has no '='. Fix: use tenant=workspaceGuid.",
        ),
        (
            f"{TA}={WA};{TB}=",
            "SENTINEL_WORKSPACES: entry 2 has no workspace id. Fix: use tenant=workspaceGuid.",
        ),
        (
            f"={WA}",
            "SENTINEL_WORKSPACES: entry 1 has no tenant id. Fix: use tenant=workspaceGuid.",
        ),
        (
            f"{TA}=not-a-guid",
            "SENTINEL_WORKSPACES: entry 1 has a workspace id that is not a GUID. "
            "Fix: use tenant=workspaceGuid.",
        ),
        (
            f"bad tenant={WA}",
            "SENTINEL_WORKSPACES: entry 1 has a tenant id that is not a GUID or domain. "
            "Fix: use tenant=workspaceGuid.",
        ),
        (
            f"{TA}={WA},not-a-sub",
            "SENTINEL_WORKSPACES: entry 1 has a subscription id that is not a GUID. "
            "Fix: use tenant=workspaceGuid[,subscriptionId,resourceGroup,name].",
        ),
        (
            f"{TA}={WA},{SUB},rg,name,extra",
            "SENTINEL_WORKSPACES: entry 1 has too many fields. "
            "Fix: use tenant=workspaceGuid[,subscriptionId,resourceGroup,name].",
        ),
        (
            f"{TA}={WA};{TB}={WA}",
            "SENTINEL_WORKSPACES: entry 2 lists a workspace for a second tenant. "
            "Fix: a workspace belongs to one tenant; correct the tenant or the id.",
        ),
    ],
)
def test_workspaces_malformed_is_one_clear_line(text, message):
    with pytest.raises(TenancyConfigError) as ei:
        tenancy.parse_sentinel_workspaces(text)
    assert str(ei.value) == message
    assert "\n" not in str(ei.value) and len(str(ei.value)) <= 200


def test_workspaces_domain_style_tenant_is_accepted():
    (ws,) = tenancy.parse_sentinel_workspaces(f"contoso.onmicrosoft.com={WA}")
    assert ws.tenant_id == "contoso.onmicrosoft.com"


# ---------------------------------------------------------------------------
# TENANT_ACCESS parser + access_path
# ---------------------------------------------------------------------------

def test_access_valid_matrix_and_default_direct():
    acc = tenancy.parse_tenant_access(f"{TA}=direct; {TB} = lighthouse@{TM}")
    assert acc[TA.lower()] == AccessPath(TA, "direct", TA, None)
    assert acc[TB.lower()] == AccessPath(TB, "lighthouse", TM, TM)
    env = {"TENANT_ACCESS": f"{TB}=lighthouse@{TM}"}
    assert tenancy.access_path(env, TB) == AccessPath(TB, "lighthouse", TM, TM)
    assert tenancy.access_path(env, TA) == AccessPath(TA, "direct", TA, None)  # default
    assert tenancy.access_path({}, TA) == AccessPath(TA, "direct", TA, None)
    assert tenancy.access_path({"TENANT_ACCESS": "  "}, TA).method == "direct"


@pytest.mark.parametrize("text", ["", "  ", ";", None])
def test_access_empty_is_empty(text):
    assert tenancy.parse_tenant_access(text) == {}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (
            "tenantonly",
            "TENANT_ACCESS: entry 1 has no '='. Fix: use tenant=direct or tenant=lighthouse@<managingTenant>.",
        ),
        (
            f"{TA}=weird",
            "TENANT_ACCESS: entry 1 has an unknown access type. "
            "Fix: use tenant=direct or tenant=lighthouse@<managingTenant>.",
        ),
        (
            f"{TA}=direct;{TB}=lighthouse",
            "TENANT_ACCESS: entry 2 lighthouse has no managing tenant. "
            "Fix: use tenant=direct or tenant=lighthouse@<managingTenant>.",
        ),
        (
            f"{TA}=lighthouse@{TA}",
            "TENANT_ACCESS: entry 1 names the tenant as its own manager. Fix: use tenant=direct.",
        ),
        (
            f"{TA}=direct;{TA}=lighthouse@{TM}",
            "TENANT_ACCESS: entry 2 repeats a tenant. Fix: list each tenant once.",
        ),
        (
            f"=direct",
            "TENANT_ACCESS: entry 1 has no tenant id. "
            "Fix: use tenant=direct or tenant=lighthouse@<managingTenant>.",
        ),
        (
            f"{TA}=direct@{TM}",
            "TENANT_ACCESS: entry 1 has an unknown access type. "
            "Fix: use tenant=direct or tenant=lighthouse@<managingTenant>.",
        ),
    ],
)
def test_access_malformed_is_one_clear_line(text, message):
    with pytest.raises(TenancyConfigError) as ei:
        tenancy.parse_tenant_access(text)
    assert str(ei.value) == message
    assert "\n" not in message


def test_lighthouse_workspace_defaults_to_arm_transport_and_carries_the_path():
    env = {"SENTINEL_WORKSPACES": f"{TA}={WA};{TB}={WB}", "TENANT_ACCESS": f"{TB}=lighthouse@{TM}"}
    a, b = tenancy.resolve_workspaces(env)
    assert (a.access.method, a.transport) == ("direct", "data_plane")
    assert (b.access.method, b.transport) == ("lighthouse", "arm")
    assert (b.tenant_id, b.access.token_tenant, b.access.via) == (TB, TM, TM)


# ---------------------------------------------------------------------------
# tenant list + legacy binding
# ---------------------------------------------------------------------------

def test_tenant_ids_explicit_list_only_deduped_in_order():
    env = {
        "AZURE_TENANT_IDS": f"{TA}, {TB};{TA.upper()}",
        "DEFENDER_TENANT_ID": TB,
        "AZURE_TENANT_ID": TC,
        "PIM_DISCOVERED_TENANTS": "x,y",  # not a tenant source
    }
    assert tenancy.tenant_ids(env) == [TA, TB, TC]
    assert tenancy.tenant_ids({}) == []


def test_legacy_binds_to_defender_tenant_first():
    env = {
        "SENTINEL_WORKSPACE_ID": WA, "DEFENDER_TENANT_ID": TA, "AZURE_TENANT_ID": TB,
        "AZURE_TENANT_IDS": f"{TA},{TB}",
    }
    (ws,) = tenancy.resolve_workspaces(env)
    assert (ws.tenant_id, ws.workspace_id, ws.source) == (TA, WA, "legacy")


def test_legacy_binds_to_azure_tenant_id_when_no_defender_tenant():
    env = {"SENTINEL_WORKSPACE_ID": WA, "AZURE_TENANT_ID": TB, "AZURE_TENANT_IDS": f"{TA},{TB}"}
    (ws,) = tenancy.resolve_workspaces(env)
    assert ws.tenant_id == TB


def test_legacy_binds_to_the_sole_known_tenant():
    (ws,) = tenancy.resolve_workspaces({"SENTINEL_WORKSPACE_ID": WA, "AZURE_TENANT_IDS": TA})
    assert ws.tenant_id == TA


def test_legacy_with_many_tenants_and_no_default_is_a_clear_error_naming_the_new_key():
    env = {"SENTINEL_WORKSPACE_ID": WA, "AZURE_TENANT_IDS": f"{TA},{TB}"}
    with pytest.raises(TenancyConfigError) as ei:
        tenancy.resolve_workspaces(env)
    msg = str(ei.value)
    assert "SENTINEL_WORKSPACES" in msg and "SENTINEL_WORKSPACE_ID" in msg and "2 tenants" in msg
    assert msg.endswith("Fix: set SENTINEL_WORKSPACES=tenant=workspaceGuid, or set DEFENDER_TENANT_ID.")
    assert "\n" not in msg and len(msg) <= 200


def test_legacy_with_no_tenant_at_all_is_a_clear_error():
    with pytest.raises(TenancyConfigError, match="no tenant"):
        tenancy.resolve_workspaces({"SENTINEL_WORKSPACE_ID": WA})


def test_no_workspace_config_is_empty():
    assert tenancy.resolve_workspaces({"AZURE_TENANT_IDS": f"{TA},{TB}"}) == []


def test_explicit_and_legacy_together_explicit_wins_and_dedupes():
    env = {
        "SENTINEL_WORKSPACES": f"{TA}={WA};{TB}={WB}",
        "SENTINEL_WORKSPACE_ID": WA,
        "AZURE_TENANT_IDS": f"{TA},{TB}",  # ambiguous, but WA is already listed: no error
    }
    refs = tenancy.resolve_workspaces(env)
    assert [(r.tenant_id, r.workspace_id, r.source) for r in refs] == [
        (TA, WA, "explicit"), (TB, WB, "explicit"),
    ]


def test_explicit_plus_a_different_legacy_id_adds_the_legacy_workspace():
    env = {
        "SENTINEL_WORKSPACES": f"{TB}={WB}", "SENTINEL_WORKSPACE_ID": WA, "DEFENDER_TENANT_ID": TA,
    }
    refs = tenancy.resolve_workspaces(env)
    assert [(r.tenant_id, r.workspace_id, r.source) for r in refs] == [
        (TB, WB, "explicit"), (TA, WA, "legacy"),
    ]


def test_resolve_workspaces_filters_by_tenant_case_insensitively():
    env = {"SENTINEL_WORKSPACES": f"{TA}={WA};{TB}={WB};{TA}={WC}"}
    assert [r.workspace_id for r in tenancy.resolve_workspaces(env, TA.upper())] == [WA, WC]
    assert tenancy.resolve_workspaces(env, TM) == []


def test_resolve_workspaces_does_not_read_os_environ(monkeypatch):
    monkeypatch.setenv("SENTINEL_WORKSPACES", f"{TA}={WA}")
    assert tenancy.resolve_workspaces({}) == []


# ---------------------------------------------------------------------------
# describe(): golden strings
# ---------------------------------------------------------------------------

_URL = "https://api.loganalytics.io/v1/workspaces/abc/query?sig=SUPERSECRET&x=1"
_WHAT = "Sentinel query"


def test_describe_goldens():
    d = lambda **kw: describe(_WHAT, **kw)  # noqa: E731
    assert d(status=401, url=_URL) == (
        "Sentinel query failed: HTTP 401 from api.loganalytics.io, the token was rejected or "
        "expired. Fix: sign in again or clear the token cache, then retry"
    )
    # the tenant is kept only while the line fits in 200 chars uncut; here it would not
    assert d(status=403, url=_URL, tenant_id=TA, tenant_name="Contoso Ltd") == (
        "Sentinel query failed: HTTP 403 from api.loganalytics.io, access refused in tenant Contoso Ltd. "
        "Fix: assign Log Analytics Reader or Log Analytics Data Reader on the workspace"
    )
    assert d(status=403, url=_URL) == (
        "Sentinel query failed: HTTP 403 from api.loganalytics.io, access refused. "
        "Fix: assign Log Analytics Reader or Log Analytics Data Reader on the workspace"
    )
    assert d(status=404, url=_URL) == (
        "Sentinel query failed: HTTP 404 from api.loganalytics.io, workspace or resource not "
        "found. Fix: check the workspace id and tenant in SENTINEL_WORKSPACES"
    )
    assert d(status=429, url=_URL) == (
        "Sentinel query failed: HTTP 429 from api.loganalytics.io, rate limited. "
        "Fix: wait a minute and retry, or lower the concurrency"
    )
    assert d(status=500, url=_URL) == (
        "Sentinel query failed: HTTP 500 from api.loganalytics.io, upstream service error. "
        "Fix: retry later; check Azure service health if it persists"
    )
    assert d(status=503, url=_URL).startswith("Sentinel query failed: HTTP 503 from api.loganalytics.io")


def test_describe_403_is_host_aware():
    d = lambda url, **kw: describe("Query", status=403, url=url, **kw)  # noqa: E731
    ws_fix = "assign Log Analytics Reader or Log Analytics Data Reader on the workspace"
    assert d("https://management.azure.com/subscriptions/x?sig=S") == (
        f"Query failed: HTTP 403 from management.azure.com, access refused. Fix: {ws_fix}"
    )
    assert d("https://graph.microsoft.com/v1.0/organization?$select=id") == (
        "Query failed: HTTP 403 from graph.microsoft.com, the app registration lacks a required "
        "Graph API permission. Fix: grant admin consent for the permission this call needs"
    )
    assert d("https://graph.microsoft.com/v1.0/organization", tenant_id=TA, tenant_name="Contoso Ltd") == (
        "Query failed: HTTP 403 from graph.microsoft.com, the app registration lacks a required "
        "Graph API permission in tenant Contoso Ltd. Fix: grant admin consent for the permission "
        "this call needs"
    )
    assert d("https://api.security.microsoft.com/api/alerts") == (
        "Query failed: HTTP 403 from api.security.microsoft.com, the app registration lacks a "
        "Defender API permission. Fix: grant the Defender API permission and admin consent"
    )
    for out in (d("https://example.test/x"), describe("Query", status=403)):
        assert "workspace" not in out and "Graph" not in out and "Defender" not in out
        assert out.startswith("Query failed: HTTP 403") and ". Fix: " in out


def test_describe_aadsts500011_golden():
    body = (
        "AADSTS500011: The resource principal named https://api.loganalytics.io was not found "
        "in the tenant named 22220000. Trace ID: 1234 Correlation ID: abcd Timestamp: 2026"
    )
    assert describe(_WHAT, text=body, tenant_id=TB, tenant_name="Contoso Ltd") == (
        "Sentinel query failed: the resource's service principal is missing in tenant Contoso Ltd "
        "(AADSTS500011). Fix: request the API's /.default scope, or ask an admin to add the "
        "service principal"
    )


def test_describe_aadsts_from_msal_result_dict():
    res = {"error": "invalid_client", "error_description": "AADSTS700016: Application not found in the directory"}
    assert describe("Token request", msal_result=res, tenant_id=TB, tenant_name="Contoso Ltd") == (
        "Token request failed: the app is not registered in tenant Contoso Ltd (AADSTS700016). "
        "Fix: grant admin consent for the app in that tenant, or check the client id"
    )


def test_describe_aadsts_beats_http_status():
    out = describe(_WHAT, status=400, text="AADSTS700016 Application not found", tenant_id="T")
    assert "AADSTS700016" in out and "HTTP 400" not in out


def test_describe_no_workspace_golden():
    assert describe(_WHAT, tenant_id=TB, tenant_name="Contoso Ltd", no_workspace=True) == (
        "Sentinel query failed: no workspace is configured for tenant Contoso Ltd. "
        "Fix: add <tenant id>=<workspaceId> to SENTINEL_WORKSPACES"
    )
    assert describe(_WHAT, tenant_id=TB, no_workspace=True) == (       # unnamed: neither the id nor a prefix of it
        "Sentinel query failed: no workspace is configured for this tenant. "
        "Fix: add <tenant id>=<workspaceId> to SENTINEL_WORKSPACES"
    )


def test_describe_passes_tenancy_errors_through_unchanged():
    exc = LighthouseAppOnlyError(TB)
    assert describe(_WHAT, error=exc) == LIGHTHOUSE_MSG.format(t="one tenant")       # unnamed: the id is never shown
    named = LighthouseAppOnlyError(TB, "Contoso Ltd")
    assert describe(_WHAT, error=named) == LIGHTHOUSE_MSG.format(t="tenant Contoso Ltd")
    cfg = TenancyConfigError("SENTINEL_WORKSPACES: entry 1 has no '='. Fix: use tenant=workspaceGuid.")
    assert describe(_WHAT, error=cfg) == str(cfg)


def test_describe_reads_status_and_host_from_an_http_status_error():
    from types import SimpleNamespace

    req = SimpleNamespace(url="https://api.loganalytics.io/v1/workspaces/w/query?sig=SUPERSECRET")
    exc = RuntimeError("Client error '403 Forbidden' for url 'https://api.loganalytics.io/v1/x?sig=SUPERSECRET'")
    exc.response = SimpleNamespace(status_code=403, text="InsufficientAccessError", request=req)
    out = describe(_WHAT, error=exc, tenant_id=TA, tenant_name="Contoso Ltd")
    assert out == describe(_WHAT, status=403, url="https://api.loganalytics.io/", tenant_id=TA, tenant_name="Contoso Ltd")
    assert "SUPERSECRET" not in out


class ConnectTimeout(Exception):  # name matches the troubleshooter's network signature
    pass


def test_describe_network_exception_is_classified():
    out = describe(_WHAT, error=ConnectTimeout("timed out"), url=_URL)
    assert out == (
        "Sentinel query failed: network, TLS or proxy error reaching api.loganalytics.io. "
        "Fix: check VPN, proxy and CA trust, then retry"
    )


def test_describe_unknown_exception_is_scrubbed():
    exc = RuntimeError(
        "boom at https://login.example.com/path?code=SECRETVAL&x=1 client_secret=hunter2 "
        "Authorization: Bearer eyJabc.def.ghi"
    )
    out = describe(_WHAT, error=exc)
    for leaked in ("SECRETVAL", "hunter2", "eyJabc", "?code", "/path"):
        assert leaked not in out, leaked
    assert "login.example.com" in out and out.startswith("Sentinel query failed: unexpected RuntimeError")


@pytest.mark.parametrize(
    "kw",
    [
        {"status": 401}, {"status": 403, "tenant_id": TA}, {"status": 404}, {"status": 429},
        {"status": 500}, {"status": 418}, {"text": "AADSTS500011 nope", "tenant_id": TB},
        {"no_workspace": True, "tenant_id": TB}, {"error": RuntimeError("x" * 600)},
        {"error": ConnectTimeout("t")}, {"msal_result": {"error": "invalid_grant"}},
        {"text": "AADSTS53003 blocked"}, {"error": ValueError("word " * 200)},
    ],
)
def test_describe_format_gate(kw):
    out = describe("Sentinel query for tenant " + TA + " and a rather long operation label", **kw)
    assert re.match(r"^[^\n]+(\.|…) Fix: [^\n]+$", out), out
    assert len(out) <= 200, (len(out), out)
    assert "…." not in out
    assert "Traceback" not in out and "?" not in out.replace("<workspaceId>", "")


def test_describe_long_cause_is_clipped_at_a_word_boundary():
    out = describe("X", error=ValueError("alpha beta gamma delta " * 40))
    assert len(out) <= 200 and "…" in out
    cause = out.split("failed: ", 1)[1].split(" Fix:", 1)[0]
    last_word = cause.rstrip("…").rsplit(" ", 1)[-1]
    assert last_word in {"alpha", "beta", "gamma", "delta"}  # never a sliced word


def test_describe_clipped_cause_ends_with_one_ellipsis_then_fix_without_a_period():
    out = describe("Sentinel query", error=ValueError("alpha beta gamma delta " * 40))
    cause, fix = out.split(" failed: ", 1)[1].split(" Fix: ", 1)
    assert cause.endswith("…") and "…." not in out and "…. Fix" not in out
    assert fix == "see the Activity Log for detail, then retry" and len(out) <= 200
    # the workspace 403 now fits whole: nothing is clipped, with a long label too
    long_what = "tenant aaaaaaaa… workspace a1a1a1a1…"
    out = describe(long_what, status=403, url=_URL)
    assert out == (
        f"{long_what} failed: HTTP 403 from api.loganalytics.io, access refused. "
        "Fix: assign Log Analytics Reader or Log Analytics Data Reader on the workspace"
    )


def test_describe_unclipped_cause_keeps_the_period_before_fix():
    out = describe(_WHAT, status=429, url=_URL)
    assert ". Fix: wait a minute" in out and "…" not in out


# ---------------------------------------------------------------------------
# AddonContext API
# ---------------------------------------------------------------------------

class _App:
    def __init__(self, tenant, cid, secret):
        self.tenant, self.cid, self.secret = tenant, cid, secret

    def __repr__(self):  # a real MSAL app never prints its secret
        return f"_App({self.tenant})"


@pytest.fixture
def conf_calls(monkeypatch):
    calls: list[tuple] = []

    def fake(tenant, cid, secret, cfg=None):
        calls.append((tenant, cid, secret))
        return _App(tenant, cid, secret)

    monkeypatch.setattr("shared.addons.context.get_confidential_app", fake)
    return calls


async def _ctx(env, **kw):
    return await AddonContext.from_env(AppConfig(), env={**_CRED, **env}, platforms=kw.pop("platforms", ()), **kw)


@pytest.mark.asyncio
async def test_ctx_tenants_access_and_workspaces_are_sync_and_explicit(conf_calls):
    ctx = await _ctx({
        "AZURE_TENANT_IDS": f"{TA},{TB}", "DEFENDER_TENANT_ID": TA,
        "SENTINEL_WORKSPACES": f"{TA}={WA};{TB}={WB}", "TENANT_ACCESS": f"{TB}=lighthouse@{TM}",
    })
    assert ctx.tenants() == [TenantRef(TA), TenantRef(TB)]
    assert ctx.access_path(TA) == AccessPath(TA, "direct", TA, None)
    assert ctx.access_path(TB).method == "lighthouse"
    assert [w.workspace_id for w in ctx.workspaces()] == [WA, WB]
    assert [w.workspace_id for w in ctx.workspaces(TB)] == [WB]
    assert conf_calls == []  # resolving builds nothing


@pytest.mark.asyncio
async def test_ctx_reads_env_passed_in_not_os_environ(conf_calls, monkeypatch):
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{TA},{TB}")
    ctx = await _ctx({})
    assert ctx.tenants() == [] and ctx.workspaces() == []


@pytest.mark.asyncio
async def test_two_tenants_use_two_authorities_and_one_credential_pair(conf_calls, caplog):
    caplog.set_level(logging.DEBUG)
    ctx = await _ctx({"SENTINEL_WORKSPACES": f"{TA}={WA};{TB}={WB}"})
    ca = ctx.client_for("sentinel", TA)
    cb = ctx.client_for("sentinel", TB)
    assert ca is not cb
    assert ctx.client_for("sentinel", TA) is ca and ctx.client_for("sentinel", TB) is cb  # cached
    assert conf_calls == [(TA, "the-client-id", SECRET), (TB, "the-client-id", SECRET)]
    assert ca.app.tenant == TA and cb.app.tenant == TB
    assert SECRET not in caplog.text and SECRET not in repr(ca) + repr(cb)  # (ctx.env itself is in repr(ctx): pre-existing)


@pytest.mark.asyncio
async def test_client_for_reuses_the_pair_and_warns_about_fallback_once(conf_calls, caplog):
    env = {"DEFENDER_RW_CLIENT_ID": "i", "DEFENDER_RW_CLIENT_SECRET": "s"}
    ctx = await AddonContext.from_env(AppConfig(), env=env, platforms=())
    caplog.set_level(logging.WARNING)
    ctx.client_for("sentinel", TA)
    ctx.client_for("sentinel", TB)
    assert len([r for r in caplog.records if "least-privilege" in r.getMessage()]) == 1
    assert conf_calls == [(TA, "i", "s"), (TB, "i", "s")]


@pytest.mark.asyncio
async def test_client_for_error_cases(conf_calls):
    ctx = await _ctx({})
    with pytest.raises(ValueError, match="unknown platform 'nope'"):
        ctx.client_for("nope", TA)
    with pytest.raises(MissingCredentialsError, match="write-only"):
        ctx.client_for("mail", TA)
    with pytest.raises(MissingCredentialsError, match="not tenant-scoped"):
        ctx.client_for("falcon", TA)
    bare = await AddonContext.from_env(AppConfig(), env={}, platforms=())
    with pytest.raises(MissingCredentialsError, match="SENTINEL_RO") as ei:
        bare.client_for("sentinel", TA)
    assert ei.value.platform == "sentinel"
    assert conf_calls == []


@pytest.mark.asyncio
async def test_lighthouse_is_refused_for_app_only_runs_without_any_token_work(conf_calls):
    ctx = await _ctx({"SENTINEL_WORKSPACES": f"{TB}={WB}", "TENANT_ACCESS": f"{TB}=lighthouse@{TM}"})
    with pytest.raises(LighthouseAppOnlyError) as ei:
        ctx.client_for("sentinel", TB)
    assert str(ei.value) == LIGHTHOUSE_MSG.format(t="one tenant")
    assert conf_calls == []  # no app built for the customer OR the managing tenant


@pytest.mark.asyncio
async def test_lighthouse_interactive_is_refused_as_not_yet_supported(monkeypatch):
    monkeypatch.setattr("shared.addons.context.get_public_app", lambda *a, **k: object())
    ctx = await AddonContext.from_env(
        AppConfig(),
        env={"AZURE_CLIENT_ID": "pub", "AZURE_TENANT_ID": TA, "TENANT_ACCESS": f"{TB}=lighthouse@{TM}"},
        auth_mode="interactive", platforms=(),
    )
    with pytest.raises(tenancy.TenancyError, match="Lighthouse") as ei:
        ctx.client_for("sentinel", TB)
    assert "Fix:" in str(ei.value) and "\n" not in str(ei.value)


@pytest.mark.asyncio
async def test_interactive_direct_builds_a_public_app_on_the_token_tenant(monkeypatch):
    built = []
    monkeypatch.setattr(
        "shared.addons.context.get_public_app",
        lambda tenant, cid, cfg: built.append((tenant, cid)) or _App(tenant, cid, ""),
    )
    ctx = await AddonContext.from_env(
        AppConfig(), env={"AZURE_CLIENT_ID": "pub", "AZURE_TENANT_ID": TA},
        auth_mode="interactive", platforms=(),
    )
    built.clear()
    c = ctx.client_for("sentinel", TB)
    assert built == [(TB, "pub")] and c.app.tenant == TB


@pytest.mark.asyncio
async def test_for_each_workspace_two_tenants_two_results_same_pair(conf_calls):
    ctx = await _ctx({"SENTINEL_WORKSPACES": f"{TA}={WA};{TB}={WB}"})
    seen = []

    async def fn(ws, client):
        seen.append((ws.workspace_id, client.app.tenant, client.app.cid))
        return f"rows-{ws.workspace_id[:4]}"

    results = await ctx.for_each_workspace(fn)
    assert [(r.tenant_id, r.ok, r.value, r.error) for r in results] == [
        (TA, True, "rows-6666", None), (TB, True, "rows-7777", None),
    ]
    assert [r.workspace_id for r in results] == [WA, WB]
    assert results[0].path == AccessPath(TA, "direct", TA, None)
    assert sorted(seen) == sorted([(WA, TA, "the-client-id"), (WB, TB, "the-client-id")])
    assert len({c[1:] for c in conf_calls}) == 1  # identical (client_id, secret) in both authorities
    assert {c[0] for c in conf_calls} == {TA, TB}


@pytest.mark.asyncio
async def test_one_failing_tenant_never_drops_the_others_result(conf_calls):
    ctx = await _ctx({"SENTINEL_WORKSPACES": f"{TA}={WA};{TB}={WB};{TC}={WC}"})

    async def fn(ws, client):
        if ws.tenant_id == TB:
            raise RuntimeError("boom " + SECRET)
        return ws.workspace_id

    results = await ctx.for_each_workspace(fn)
    assert [r.ok for r in results] == [True, False, True]  # stable order
    assert results[0].value == WA and results[2].value == WC
    bad = results[1]
    assert bad.value is None and bad.tenant_id == TB
    assert re.match(r"^[^\n]+(\.|…) Fix: [^\n]+$", bad.error) and len(bad.error) <= 200


@pytest.mark.asyncio
async def test_all_tenants_failing_raises_nothing(conf_calls):
    ctx = await _ctx({"SENTINEL_WORKSPACES": f"{TA}={WA};{TB}={WB}"})

    async def fn(ws, client):
        raise ConnectTimeout("t")

    results = await ctx.for_each_workspace(fn)
    assert [r.ok for r in results] == [False, False]
    assert all("network, TLS or proxy" in r.error for r in results)


@pytest.mark.asyncio
async def test_concurrency_cap_is_respected(conf_calls):
    spec = ";".join(f"{TA}={g}" for g in (
        "00000000-0000-4000-8000-00000000000%d" % i for i in range(6)
    ))
    ctx = await _ctx({"SENTINEL_WORKSPACES": spec})
    live = peak = 0

    async def fn(ws, client):
        nonlocal live, peak
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0.02)
        live -= 1
        return 1

    results = await ctx.for_each_workspace(fn, concurrency=2)
    assert len(results) == 6 and all(r.ok for r in results)
    assert peak == 2
    live = peak = 0
    await ctx.for_each_workspace(fn)  # default cap is 4
    assert peak == 4
    with pytest.raises(ValueError, match="concurrency"):
        await ctx.for_each_workspace(fn, concurrency=0)


@pytest.mark.asyncio
async def test_lighthouse_workspace_reports_the_exact_error_and_other_tenants_still_run(conf_calls):
    ctx = await _ctx({
        "SENTINEL_WORKSPACES": f"{TA}={WA};{TB}={WB}", "TENANT_ACCESS": f"{TB}=lighthouse@{TM}",
    })
    called = []

    async def fn(ws, client):
        called.append(ws.tenant_id)
        return "ok"

    ra, rb = await ctx.for_each_workspace(fn)
    assert ra.ok and ra.value == "ok"
    assert not rb.ok and rb.error == LIGHTHOUSE_MSG.format(t="one tenant")
    assert rb.path.method == "lighthouse" and rb.path.token_tenant == TM
    assert called == [TA]
    assert [c[0] for c in conf_calls] == [TA]  # never a token authority for TB or TM


@pytest.mark.asyncio
async def test_tenant_without_a_workspace_is_reported_not_run(conf_calls):
    ctx = await _ctx({
        "AZURE_TENANT_IDS": f"{TA},{TB}", "DEFENDER_TENANT_ID": TA, "SENTINEL_WORKSPACE_ID": WA,
    })
    called = []

    async def fn(ws, client):
        called.append(ws.tenant_id)
        return "ok"

    ra, rb = await ctx.for_each_workspace(fn)
    assert (ra.tenant_id, ra.ok, ra.workspace_id) == (TA, True, WA)
    assert (rb.tenant_id, rb.ok, rb.workspace_id, rb.value) == (TB, False, None, None)
    assert rb.error == describe("Sentinel workspace lookup", tenant_id=TB, no_workspace=True)
    assert called == [TA]


@pytest.mark.asyncio
async def test_ambiguous_legacy_config_raises_the_config_error(conf_calls):
    ctx = await _ctx({"AZURE_TENANT_IDS": f"{TA},{TB}", "SENTINEL_WORKSPACE_ID": WA})

    async def fn(ws, client):
        return 1

    with pytest.raises(TenancyConfigError, match="SENTINEL_WORKSPACES"):
        await ctx.for_each_workspace(fn)


@pytest.mark.asyncio
async def test_aclose_closes_cached_tenant_clients_and_survives_a_failure(conf_calls, caplog):
    ctx = await _ctx({})
    a, b = ctx.client_for("sentinel", TA), ctx.client_for("sentinel", TB)
    closed = []

    async def ok():
        closed.append("a")

    async def boom():
        raise RuntimeError("close failed")

    a.aclose, b.aclose = boom, ok
    caplog.set_level(logging.WARNING)
    await ctx.aclose()
    assert closed == ["a"]
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == [
        "addon context: client close failed"
    ]


@pytest.mark.asyncio
async def test_tenant_results_never_carry_secrets(conf_calls, caplog):
    caplog.set_level(logging.DEBUG)
    ctx = await _ctx({"SENTINEL_WORKSPACES": f"{TA}={WA}"})

    async def fn(ws, client):
        raise RuntimeError(f"upstream said client_secret={SECRET}")

    (r,) = await ctx.for_each_workspace(fn)
    assert SECRET not in repr(r) and SECRET not in (r.error or "") and SECRET not in caplog.text


# --- backward compatibility: one tenant + only SENTINEL_WORKSPACE_ID ----------

_LEGACY = {
    "DEFENDER_RO_CLIENT_ID": "did", "DEFENDER_RO_CLIENT_SECRET": "dsec",
    "DEFENDER_TENANT_ID": TA, "SENTINEL_WORKSPACE_ID": "ws",
}


@pytest.mark.asyncio
async def test_legacy_single_tenant_resolves_exactly_as_before(conf_calls):
    ctx = await AddonContext.from_env(AppConfig(), env=dict(_LEGACY))
    built_before = list(conf_calls)
    assert ctx.client("sentinel") is ctx.sentinel and ctx.sentinel._workspace_id == "ws"
    assert ctx.tenants() == [TenantRef(TA)]
    (ws,) = ctx.workspaces()
    assert (ws.workspace_id, ws.tenant_id, ws.access.method, ws.source) == ("ws", TA, "direct", "legacy")
    assert ctx.access_path(TA).token_tenant == TA and ctx.tenant_id() == TA
    assert conf_calls == built_before  # the new read-only API built nothing

    async def fn(w, client):
        return client._workspace_id

    (r,) = await ctx.for_each_workspace(fn)
    assert r.ok and r.value == "ws" and r.tenant_id == TA
    assert conf_calls[len(built_before):] == [(TA, "did", "dsec")]
    # ctx.client() still hands back the very same prebuilt object after the cache was used
    assert ctx.client("sentinel") is ctx.sentinel


# ---------------------------------------------------------------------------
# slice 1b: any-of workspace key through ctx.require, safe repr
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_require_sentinel_passes_with_only_sentinel_workspaces(conf_calls):
    env = {**_CRED, "DEFENDER_TENANT_ID": TA, "SENTINEL_WORKSPACES": f"{TA}={WA}"}
    ctx = await AddonContext.from_env(AppConfig(), env=env)
    ctx.require(("sentinel",))  # no MissingCredentialsError
    assert ctx.sentinel is not None and ctx.sentinel.workspace_id == WA


@pytest.mark.asyncio
async def test_require_sentinel_fails_without_either_key_and_names_both(conf_calls):
    ctx = await AddonContext.from_env(AppConfig(), env={**_CRED, "DEFENDER_TENANT_ID": TA})
    with pytest.raises(MissingCredentialsError) as exc:
        ctx.require(("sentinel",))
    assert "SENTINEL_WORKSPACE_ID" in str(exc.value) and "SENTINEL_WORKSPACES" in str(exc.value)


@pytest.mark.asyncio
async def test_require_sentinel_still_passes_with_only_the_legacy_key(conf_calls):
    env = {**_CRED, "DEFENDER_TENANT_ID": TA, "SENTINEL_WORKSPACE_ID": WA}
    ctx = await AddonContext.from_env(AppConfig(), env=env)
    ctx.require(("sentinel",))


@pytest.mark.asyncio
async def test_addon_context_repr_never_contains_secrets(conf_calls):
    env = {**_CRED, "DEFENDER_TENANT_ID": TA, "SENTINEL_WORKSPACES": f"{TA}={WA}",
           "FALCON_RO_CLIENT_ID": "fid", "FALCON_RO_CLIENT_SECRET": SECRET + "-falcon"}
    ctx = await AddonContext.from_env(AppConfig(), env=env)
    ctx.client_for("sentinel", TA)
    out = repr(ctx) + str(ctx)
    assert SECRET not in out and "the-client-id" not in out
    assert "s3cr3t" not in out and "-falcon" not in out
    assert out.startswith("AddonContext(")


def test_H2_is_discovery_tenant_accepts_only_a_guid_or_an_onmicrosoft_name():
    ok = ["11111111-aaaa-4aaa-8aaa-000000000001", "Contoso.onmicrosoft.com", "x.onmicrosoft.com"]
    bad = ["", "not a tenant", "https://evil/", "contoso.com", "contoso", "a.b.onmicrosoft.com", "x.onmicrosoft.com\n "]
    assert all(tenancy.is_discovery_tenant(v) for v in ok)
    assert not any(tenancy.is_discovery_tenant(v) for v in bad)


# -- the workspace 403 states the observed refusal, fits 200 chars and is never cut mid-clause --------------

_WS_FIX = "assign Log Analytics Reader or Log Analytics Data Reader on the workspace"


@pytest.mark.parametrize("host", ["api.loganalytics.io", "management.azure.com"])
@pytest.mark.parametrize("tenant", [None, "Contoso Ltd", "T" * 90])
@pytest.mark.parametrize("what_len", [5, 14, 40, 80, 120, 300])
def test_workspace_403_is_one_whole_line_of_at_most_200_chars(host, tenant, what_len):
    what = ("Sentinel query " * 30)[:what_len].strip() or "q"
    line = describe(what, status=403, url=f"https://{host}/v1/x?sig=S", tenant_id=TA, tenant_name=tenant)
    assert len(line) <= 200 and "\n" not in line, line
    assert line.endswith(f"Fix: {_WS_FIX}"), line               # the Fix clause is whole
    assert f"HTTP 403 from {host}, access refused" in line, line  # the cause clause is whole
    assert "no role" not in line and "app registration" not in line, line   # no unobserved cause stated as fact
    assert "…" not in line.split(" failed: ", 1)[1], line         # only the label may be shortened


def test_hunt_path_error_with_a_403_response_uses_the_same_whole_line():
    import httpx
    req = httpx.Request("POST", "https://api.loganalytics.io/v1/workspaces/w/query")
    err = httpx.HTTPStatusError("403", request=req, response=httpx.Response(403, request=req, text="denied"))
    line = describe("Sentinel query", error=err, tenant_id=TA, tenant_name="Contoso Ltd")
    assert line == ("Sentinel query failed: HTTP 403 from api.loganalytics.io, access refused in tenant Contoso Ltd. "
                    f"Fix: {_WS_FIX}")
