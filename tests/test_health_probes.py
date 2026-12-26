"""Health checks test EVERY unlocked credential (OD-22a, operator: keep the RW path), read-only only:
one registry, N tenants, negatives skipped, exact missing permissions with impact, Enterprise App name,
one-line details, no payload/token in results, no write call ever, no call site but the POST routes."""
from __future__ import annotations

import ast
import asyncio
import dataclasses
import logging
import re
import time
from pathlib import Path

import httpx
import pytest

from shared.platform import health_probes as hp
from shared.platform import scope_manifest as sm
from shared.platform import spn_discovery as sd
from tests._repo_files import repo_files

ROOT = Path(__file__).resolve().parent.parent
RESEARCH = ROOT / "docs" / "api-permissions.md"
LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
T1, T2 = "22222222-bbbb-4bbb-8bbb-000000000001", "22222222-bbbb-4bbb-8bbb-000000000002"
W1, W2 = "33333333-cccc-4ccc-8ccc-000000000001", "33333333-cccc-4ccc-8ccc-000000000002"
C_RO, C_RW, C_S = ("11111111-aaaa-4aaa-8aaa-000000000001", "11111111-aaaa-4aaa-8aaa-000000000002",
                   "11111111-aaaa-4aaa-8aaa-000000000003")
TOKEN = "canary-token-not-real"
BODY = "canary-response-body-not-real"
APP = "canary-app-name-not-logged"
DEF_AUD = "https://api.security.microsoft.com"
GRAPH_AUD = "https://graph.microsoft.com"
SPECS = (
    hp.CredentialSpec("SENTINEL_RO", "ro", "entra", "read", "sentinel", "Sentinel read app",
                      ("https://api.loganalytics.io/.default",), ("sentinel",)),
    hp.CredentialSpec("DEFENDER_RO", "ro", "entra", "read", "defender", "Defender read app",
                      (DEF_AUD + "/.default",), ("defender", "graph")),
    hp.CredentialSpec("FALCON_RO", "ro", "falcon", "read", "crowdstrike", "Falcon read client", (), ("crowdstrike",)),
    hp.CredentialSpec("NETBOX_RO_API_KEY", "ro", "apikey", "read", "netbox", "NetBox token",
                      reason="NetBox token not tested: no verified read-only check (UNVERIFIED). Fix: none needed."),
    hp.CredentialSpec("AZURE_CLIENT_ID", "ro", "public", "read", "azure", "Interactive sign-in app",
                      reason="Interactive sign-in app not tested: it needs a signed-in user. Fix: none needed."),
    hp.CredentialSpec("DEFENDER_RW", "rw", "entra", "write", "defender", "Defender write app",
                      (DEF_AUD + "/.default",), ("defender",)),
    hp.CredentialSpec("FALCON_RW", "rw", "falcon", "write", "crowdstrike", "Falcon write client", (), ("crowdstrike",)),
)


def _env(**extra):
    env = {"SENTINEL_WORKSPACES": f"{T1}={W1};{T2}={W2}", "AZURE_TENANT_IDS": f"{T1},{T2}",
           "SENTINEL_RO_CLIENT_ID": C_S, "SENTINEL_RO_CLIENT_SECRET": "canary-secret-not-real",
           "DEFENDER_RO_CLIENT_ID": C_RO, "DEFENDER_RO_CLIENT_SECRET": "canary-secret-not-real",
           "DEFENDER_RW_CLIENT_ID": C_RW, "DEFENDER_RW_CLIENT_SECRET": "canary-secret-not-real"}
    env.update(extra)
    return env


class _Resp:
    def __init__(self, code, payload):
        self.status_code, self.text, self._payload = code, BODY, payload

    def json(self):
        return self._payload


class _Client:
    """Fake httpx client. by_key maps a workspace id, a tenant id or "app" to a status or an exception."""

    def __init__(self, by_key, calls):
        self.by_key, self.calls = by_key, calls

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def _answer(self, key, payload):
        out = self.by_key.get(key, 200)
        if isinstance(out, BaseException):
            raise out
        return _Resp(out, payload)

    async def post(self, url, headers=None, json=None):
        self.calls.append(("POST", url, json, headers["X-Test-App"]))
        return self._answer(url.split("/workspaces/")[1].split("/")[0], {"tables": []})

    async def get(self, url, headers=None):
        self.calls.append(("GET", url, None, headers["X-Test-App"]))
        if "servicePrincipals" in url:
            return self._answer("app", {"displayName": APP})
        return self._answer(headers["X-Test-Tenant"], {"value": [{"displayName": BODY}]})


@pytest.fixture(autouse=True)
def specs(monkeypatch):
    monkeypatch.setattr(hp, "CREDENTIALS", SPECS)
    monkeypatch.setattr(sm, "MANIFEST", ())
    monkeypatch.setattr(sm, "CAPABILITIES", {})


@pytest.fixture()
def net(monkeypatch):
    """Fake Entra + HTTP. Returns (by_key, calls, apps). The fake token names its tenant and client."""
    by_key, calls, apps = {}, [], []

    def factory(tenant, cid, sec, cfg):
        apps.append((tenant, cid))
        return f"{tenant}|{cid}"

    async def fake_token(app, scopes):
        return f"{TOKEN}:{app}"

    def headers(tok):
        tenant, cid = tok.split(":")[1].split("|")
        return {"Authorization": "Bearer x", "X-Test-Tenant": tenant, "X-Test-App": cid}

    monkeypatch.setattr(hp, "get_confidential_app_ephemeral", factory)
    monkeypatch.setattr(hp, "acquire_token_async", fake_token)
    monkeypatch.setattr(hp, "bearer_headers", headers)
    monkeypatch.setattr(hp, "make_client", lambda cfg: _Client(by_key, calls))
    monkeypatch.setattr(sd, "is_absent", lambda c, t, path=None: False)
    # Test fake: the fake tokens are not JWTs. Patch the claim reader to an empty claim set so
    # these tests keep their meaning; an undecodable token is tested separately (not-checkable).
    import shared.token_claims as tc
    monkeypatch.setattr(tc, "permission_names", lambda tok: frozenset())
    return by_key, calls, apps


def _clean(results):
    for r in results:
        if r.status != "ok":
            assert LINE.match(r.detail) and len(r.detail) <= 200, r.detail
        for text in (r.detail, r.impact):
            assert BODY not in text and TOKEN not in text and "canary-secret" not in text and APP not in text


def _reads(calls):
    return [c for c in calls if "servicePrincipals" not in c[1]]


def test_classify_http():
    # OD-21 restore (P39): a 401 is a rejected token, an error with its own text; only a 403 is missing-access.
    assert [hp.classify_http(c) for c in (200, 204, 401, 403, 404, 400, 408, 429, 500, 503)] == [
        "ok", "ok", "error", "missing-access", "error", "error",
        "transient", "transient", "transient", "transient"]


async def test_ro_run_never_builds_a_read_write_app(net):
    _, calls, apps = net
    rs = await hp.run_probes(_env(), cfg=None)
    assert C_RW not in {a[1] for a in apps} and C_RW not in {c[3] for c in calls}
    assert {r.bundle for r in rs if r.credential} == {"ro"}


async def test_rw_run_tests_only_rw_credentials_with_reads(net):
    _, calls, apps = net
    rs = await hp.run_probes(_env(), cfg=None, bundles=("rw",))
    assert {a[1] for a in apps} == {C_RW}
    assert {(c[0], c[1]) for c in _reads(calls)} == {("GET", hp.DEFENDER_PROBE_URL)}
    assert {r.credential: r.status for r in rs if r.credential == "DEFENDER_RW"} == {"DEFENDER_RW": "ok"}
    assert {r.credential for r in rs if r.credential} == {"DEFENDER_RW", "FALCON_RW"}
    _clean(rs)


async def test_every_request_is_a_listed_read(net, falcon):
    _, calls, _ = net
    await hp.run_probes(_env(FALCON_RO_CLIENT_ID="x", FALCON_RO_CLIENT_SECRET="y", FALCON_RW_CLIENT_ID="x",
                             FALCON_RW_CLIENT_SECRET="y"), cfg=None, bundles=("ro", "rw"))
    allowed = [(m, re.compile("^" + re.escape(u).replace(r"\{workspace_id\}", "[^/]+")
                               .replace(r"\{app_id\}", "[0-9a-fA-F-]+") + "$")) for m, u in hp.READ_ONLY_REQUESTS]
    for method, url, *_ in calls:
        assert any(m == method and p.match(url) for m, p in allowed), (method, url)
    assert falcon.seen and set(falcon.seen) == {hp.FALCON_READ}


def test_module_has_no_write_call():
    tree = ast.parse((ROOT / "shared" / "platform" / "health_probes.py").read_text(encoding="utf-8"))
    attrs = [n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    assert not {"put", "patch", "delete", "request", "send", "stream", "touch_rw_activity"} & set(attrs)
    raw = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "call_raw"]
    assert len(raw) == 1 and ast.unparse(raw[0].args[0]) == "*FALCON_READ"
    assert hp.FALCON_READ == ("Hosts", "query_devices_by_filter")
    assert all(m in ("GET", "POST") for m, _u in hp.READ_ONLY_REQUESTS)
    assert [u for m, u in hp.READ_ONLY_REQUESTS if m == "POST"] == [hp.LA_QUERY_URL]


async def test_sentinel_probes_every_workspace_in_every_tenant(net):
    by_key, calls, _ = net
    by_key[W2] = 403
    rs = await hp.run_probes(_env(), cfg=None, products=["sentinel"])
    assert {(r.tenant_id, r.workspace_id): r.status for r in rs} == {(T1, W1): "ok", (T2, W2): "not-checkable"}
    assert [c[2] for c in _reads(calls)] == [{"query": "SecurityAlert | take 1 | count"}] * 2
    _clean(rs)


@pytest.mark.parametrize("product,url", [("defender", hp.DEFENDER_PROBE_URL), ("graph", hp.GRAPH_PROBE_URL)])
async def test_defender_and_graph_probe_every_tenant(net, product, url):
    by_key, calls, _ = net
    by_key[T2] = 403
    rs = [r for r in await hp.run_probes(_env(), cfg=None, products=[product]) if r.credential == "DEFENDER_RO"]
    assert {r.tenant_id: r.status for r in rs} == {T1: "ok", T2: "missing-access"}
    assert {c[1] for c in _reads(calls)} == {url}
    assert all(r.detail == "read succeeded." for r in rs if r.status == "ok")
    _clean(rs)


async def test_graph_carries_the_tenant_name_but_never_logs_it(net, caplog):
    with caplog.at_level(logging.DEBUG):
        rs = await hp.run_probes(_env(), cfg=None, products=["graph"])
    assert {r.tenant_id: r.tenant_name for r in rs if r.product == "graph"} == {T1: BODY, T2: BODY}
    assert BODY not in caplog.text
    defender = await hp.run_probes(_env(), cfg=None, products=["defender"])
    assert all(r.tenant_name is None for r in defender)


async def test_enterprise_app_name_is_read_once_and_never_logged(net, caplog):
    _, calls, _ = net
    with caplog.at_level(logging.DEBUG):
        rs = await hp.run_probes(_env(), cfg=None, products=["defender"])
    mine = [r for r in rs if r.credential == "DEFENDER_RO"]
    assert {(r.app_name, r.app_name_source) for r in mine} == {(APP, "entra")}
    assert [c[1] for c in calls if "servicePrincipals" in c[1]] == [hp.APP_NAME_URL.format(app_id=C_RO)]
    assert APP not in caplog.text


async def test_app_name_falls_back_to_the_label_without_application_read(net):
    by_key, _, _ = net
    by_key["app"] = 403
    rs = [r for r in await hp.run_probes(_env(), cfg=None, products=["defender"]) if r.credential == "DEFENDER_RO"]
    assert {(r.app_name, r.app_name_source) for r in rs} == {("Defender read app", "configured label")}
    assert all(r.status == "ok" for r in rs)


async def test_one_platform_runs_alone(net):
    _, calls, _ = net
    await hp.run_probes(_env(), cfg=None, products=["graph"])
    assert {c[1] for c in _reads(calls)} == {hp.GRAPH_PROBE_URL}


@pytest.mark.parametrize("product", ["sentinel", "defender", "graph"])
async def test_recorded_negative_pair_is_never_probed(net, monkeypatch, product):
    _, calls, apps = net
    monkeypatch.setattr(sd, "is_absent", lambda c, t, path=None: t == T2)
    rs = [r for r in await hp.run_probes(_env(), cfg=None, products=[product]) if r.product == product]
    assert {r.tenant_id: r.status for r in rs} == {T1: "ok", T2: "skipped"}
    assert T2 not in {a[0] for a in apps}
    _clean(rs)


@pytest.mark.parametrize("product", ["sentinel", "defender", "graph"])
async def test_lighthouse_path_is_skipped_app_only(net, product):
    _, _, apps = net
    rs = await hp.run_probes(_env(TENANT_ACCESS=f"{T2}=lighthouse@{T1}"), cfg=None, products=[product])
    assert {r.tenant_id: r.status for r in rs if r.product == product or r.status == "skipped"}[T2] == "skipped"
    assert all(a[0] == T1 for a in apps)


async def test_tenant_without_workspace_gets_a_row(net):
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}"), cfg=None, products=["sentinel"])
    assert any(r.tenant_id == T2 and r.status == "skipped" and r.workspace_id is None for r in rs)


async def test_workspace_tenant_missing_from_the_tenant_list_is_still_probed(net):
    rs = await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["sentinel"])
    assert {(r.tenant_id, r.workspace_id) for r in rs} == {(T1, W1), (T2, W2)}


async def test_transient_and_config_errors(net):
    by_key, _, _ = net
    by_key[W1] = httpx.ConnectTimeout("t")
    by_key[W2] = 404
    rs = await hp.run_probes(_env(), cfg=None, products=["sentinel"])
    assert {r.workspace_id: r.status for r in rs} == {W1: "transient", W2: "error"}
    _clean(rs)


@pytest.mark.parametrize("code,status", [(65001, "missing-access"), (7000215, "auth_error"), (7000222, "expired")])
async def test_token_errors_are_classified(net, monkeypatch, code, status):
    from shared.auth import AuthError

    async def failing(app, scopes):
        raise AuthError(f"invalid_client: AADSTS{code}: canary-secret-not-real")

    monkeypatch.setattr(hp, "acquire_token_async", failing)
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    assert [r.status for r in rs] == [status]
    _clean(rs)


def _cap(monkeypatch):
    monkeypatch.setattr(sm, "CAPABILITIES", {"advanced-hunting": ("Hunt", "Defender advanced hunting"),
                                             "isolate-devices": ("IR", "Device isolation")})


async def test_missing_token_permissions_are_named_with_their_impact(net, monkeypatch):
    _cap(monkeypatch)
    # Defender role rows are never enforced. The enforced row is a Graph role that
    # DEFENDER_RO's Graph read needs; the Defender names must land in the unverified list, never in missing.
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("graph", GRAPH_AUD, "User.Read.All", "role", "", True, "/x", ("DEFENDER_RO",),
                            ("advanced-hunting",)),
        sm.ScopeRequirement("defender", DEF_AUD, "AdvancedQuery.Read.All", "role", "", True, "/x", ("DEFENDER_RO",),
                            ("advanced-hunting",)),
        sm.ScopeRequirement("defender", DEF_AUD, "Maybe.Read", "role", "", False, "docs/x.md", ("DEFENDER_RO",),
                            ("advanced-hunting",)),
        sm.ScopeRequirement("defender", DEF_AUD, "Machine.Isolate", "role", "", True, "/x", ("DEFENDER_RW",),
                            ("isolate-devices",)),
    ))
    import shared.token_claims as tc
    monkeypatch.setattr(tc, "permission_names", lambda tok: frozenset({"Alert.Read.All"}))
    rs = [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["graph"])
          if r.credential == "DEFENDER_RO"]
    (r,) = rs
    assert r.status == "missing-access"
    assert [x for x in r.required if x[2]] == [("User.Read.All", "role", True)]
    assert ("AdvancedQuery.Read.All", "role", False) in r.required and ("Maybe.Read", "role", False) in r.required
    assert "User.Read.All" in r.detail and "AdvancedQuery" not in r.detail
    assert r.impact == "Hunt: Defender advanced hunting unavailable"
    rw = [x for x in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"], bundles=("rw",))
          if x.credential == "DEFENDER_RW"]
    (w,) = rw
    assert w.status == "ok" and w.impact == ""
    assert w.required == (("Machine.Isolate", "role", False),)
    _clean(rs + rw)


async def test_a_403_names_exactly_what_to_grant(net, monkeypatch):
    by_key, _, _ = net
    by_key[W1] = 403
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("sentinel", "", "Log Analytics Reader", "rbac", "", True, "/x", ("SENTINEL_RO",), ()),
        sm.ScopeRequirement("sentinel", "", "Maybe Role", "rbac", "", False, "docs/x.md", ("SENTINEL_RO",), ()),
        sm.ScopeRequirement("sentinel", "", "Other Role", "rbac", "", True, "/x", ("DEFENDER_RW",), ()),
    ))
    (r,) = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                               products=["sentinel"])
    assert r.status == "not-checkable"          # refused; the fixed alternatives, not the manifest, are named
    assert r.required == (("Log Analytics Reader", "rbac", False), ("Log Analytics Data Reader", "rbac", False))


async def test_an_expired_secret_reports_everything_it_disables(net, monkeypatch):
    from shared.auth import AuthError
    _cap(monkeypatch)
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("defender", DEF_AUD, "A.Read", "role", "", True, "/x", ("DEFENDER_RW",), ("advanced-hunting",)),
        sm.ScopeRequirement("defender", DEF_AUD, "Machine.Isolate", "role", "", True, "/x", ("DEFENDER_RW",),
                            ("isolate-devices",)),
    ))

    async def failing(app, scopes):
        raise AuthError("invalid_client: AADSTS7000222: keys expired")

    monkeypatch.setattr(hp, "acquire_token_async", failing)
    rs = [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, bundles=("rw",))
          if r.credential == "DEFENDER_RW"]
    assert [r.status for r in rs] == ["expired"]
    assert rs[0].impact == "Hunt: Defender advanced hunting unavailable; IR: Device isolation unavailable"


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


async def test_crowdstrike_rw_is_tested_only_in_an_rw_run(falcon):
    env = {"FALCON_RO_CLIENT_ID": "ro", "FALCON_RO_CLIENT_SECRET": "y", "FALCON_RW_CLIENT_ID": "rw",
           "FALCON_RW_CLIENT_SECRET": "y"}
    await hp.run_probes(env, cfg=None, products=["crowdstrike"])
    assert falcon.built == ["ro"]
    rs = await hp.run_probes(env, cfg=None, products=["crowdstrike"], bundles=("rw",))
    assert falcon.built == ["ro", "rw"] and [r.status for r in rs] == ["ok"]
    assert rs[0].app_name_source == "configured label"


@pytest.mark.parametrize("outcome,status", [
    (None, "ok"),
    (RuntimeError("Falcon query_devices_by_filter HTTP 403: [403] access denied"), "missing-access"),
    (RuntimeError("Falcon query_devices_by_filter HTTP 503: [503] unavailable"), "transient"),
])
async def test_crowdstrike_outcomes(falcon, outcome, status):
    falcon.outcome = outcome
    (r,) = await hp.run_probes({"FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y"}, cfg=None,
                               products=["crowdstrike"])
    assert r.status == status and "canary-device-id" not in r.detail
    _clean([r])


async def test_keys_that_cannot_be_tested_are_explained():
    rs = {r.credential: r for r in await hp.run_probes({"NETBOX_RO_API_KEY": "k"}, cfg=None)}
    assert rs["NETBOX_RO_API_KEY"].status == "skipped" and rs["AZURE_CLIENT_ID"].status == "skipped"
    assert rs["SENTINEL_RO"].status == "unavailable" and "SENTINEL_RO_CLIENT_ID" in rs["SENTINEL_RO"].detail
    assert all(LINE.match(r.detail) for r in rs.values())
    assert "k" not in {r.detail for r in rs.values()}


async def test_unavailable_platform_is_explained_not_called():
    (r,) = await hp.run_probes({}, cfg=None, products=["sentinel_data_lake"])
    assert r.status == "unavailable" and "UNVERIFIED" in r.detail and LINE.match(r.detail)


async def test_per_operation_timeout_names_the_operation(net, monkeypatch):
    async def slow(app, scopes):
        await asyncio.sleep(1)
    monkeypatch.setattr(hp, "PROBE_TIMEOUT_S", 0.01)
    monkeypatch.setattr(hp, "acquire_token_async", slow)
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    assert [(r.credential, r.status) for r in rs] == [("SENTINEL_RO", "transient")] and LINE.match(rs[0].detail)
    assert rs[0].detail.endswith("no answer within 0.01 s (probe UNVERIFIED). Fix: retry the health check later")


async def test_nothing_is_cached_in_the_module(net):
    await hp.run_probes(_env(), cfg=None, bundles=("ro", "rw"))
    assert not any(isinstance(v, (list, set)) for k, v in vars(hp).items() if not k.startswith("__"))


def test_credential_summary_is_per_app():
    from dataclasses import asdict
    spec = SPECS[1]
    rows = [asdict(hp._row(spec, "defender", T1, None, "ok", "read succeeded.")),
            asdict(hp._row(spec, "graph", T2, None, "missing-access", "a: b. Fix: c.", 1,
                           (("X.Read.All", "role", True), ("Maybe", "rbac", False))))]
    s = hp.credential_summary(rows)["DEFENDER_RO"]
    assert (s["status"], s["missing"], s["unverified"], s["bundle"]) == ("missing-access", ["X.Read.All"], ["Maybe"], "ro")
    assert s["app_name"] == "Defender read app" and s["detail"] == "a: b. Fix: c."


# --- the real registry (no fixture override) -------------------------------------------------------

def _real(monkeypatch):
    monkeypatch.undo()                       # drop the autouse SPECS/MANIFEST overrides
    return hp


TEMPLATES = {"ro-template.env": "ro", "rw-template.env": "rw", "app-packager-template.env": "packager"}


def test_every_template_credential_key_has_a_row(monkeypatch):
    real = _real(monkeypatch)
    by_key = {}
    for c in real.CREDENTIALS:
        by_key[c.prefix + "_CLIENT_ID" if c.kind in ("entra", "falcon", "unattempted") else c.prefix] = c
    for name, bundle in TEMPLATES.items():
        keys = re.findall(r"^([A-Z0-9_]+(?:_CLIENT_ID|_API_KEY))=", (ROOT / name).read_text(encoding="utf-8"), re.M)
        for key in keys:
            assert key in by_key, f"{name}: {key} has no CREDENTIALS row"
            assert by_key[key].bundle in (bundle, "ro"), (key, by_key[key].bundle, bundle)


def test_every_registry_entra_prefix_has_a_row(monkeypatch):
    real = _real(monkeypatch)
    entra = {c.prefix for c in real.CREDENTIALS if c.kind == "entra"}
    assert set(sd.entra_spn_prefixes()) <= entra


def test_rows_are_well_formed(monkeypatch):
    real = _real(monkeypatch)
    from shared.credential_expiry import KNOWN_EXPIRY_KEYS
    assert len({c.prefix for c in real.CREDENTIALS}) == len(real.CREDENTIALS)
    for c in real.CREDENTIALS:
        assert c.bundle in ("ro", "rw", "packager") and c.access in ("read", "write")
        assert c.kind in ("entra", "falcon", "apikey", "public", "packaging", "unattempted") and c.label
        assert not c.expiry_key or c.expiry_key in KNOWN_EXPIRY_KEYS, c
        assert set(c.reads) <= {"sentinel", "defender", "graph", "crowdstrike"}
        # entra rows carry audiences; unattempted rows may document one but read nothing.
        if c.kind == "entra":
            assert c.audiences, c
        elif c.kind != "unattempted":
            assert not c.audiences, c
        assert c.kind != "unattempted" or not c.reads, c
        if c.kind in ("apikey", "public", "packaging", "unattempted"):
            assert LINE.match(c.reason), c


def _research_table(heading):
    sec = RESEARCH.read_text(encoding="utf-8").split(heading, 1)[1].split("\n## ", 1)[0]
    out = []
    for line in sec.splitlines():
        if not line.startswith("| ") or line.startswith("| product") or line.startswith("| credential") \
                or not (set(line.replace("|", "").strip()) - set("-: ")):
            continue
        out.append([x.strip().strip("`") for x in line.strip().strip("|").split("|")])
    return out


def test_registry_matches_the_research_credential_rows(monkeypatch):
    real = _real(monkeypatch)
    # The packager's public AZURE_CLIENT_ID research row is out of health scope; the seed keeps the
    # 16 rows (the ro AZURE_CLIENT_ID row). Its prefix cannot appear twice (test_rows_are_well_formed).
    rows = {c[0]: c for c in _research_table("## Credential rows")
            if not (c[0] == "AZURE_CLIENT_ID" and c[1] == "packager")}
    assert set(rows) == {c.prefix for c in real.CREDENTIALS}
    for c in real.CREDENTIALS:
        r = rows[c.prefix]
        # SENTINEL_INGEST_AUTO_RW is kind "unattempted" (a visible skip); the research kind is entra.
        kind = "entra" if c.prefix == "SENTINEL_INGEST_AUTO_RW" else c.kind
        assert (r[1], r[2], r[3], r[4]) == (c.bundle, kind, c.access, c.product), c.prefix
        assert set(filter(None, r[6].split(", "))) == set(c.reads), c.prefix


def test_reads_match_the_research_probe_rows(monkeypatch):
    real = _real(monkeypatch)
    verified = {c[0]: c[8] == "yes" for c in _research_table("## Probe rows")}
    used = {r for c in real.CREDENTIALS for r in c.reads}
    # The sentinel read ships UNVERIFIED (research row says UNVERIFIED); live verification is an
    # operator hand-off. Every other used read must be verified=yes.
    accepted_unverified = {"sentinel"}
    assert all(verified.get(p) for p in used - accepted_unverified), used
    assert all(verified.get(p) is False for p in accepted_unverified), accepted_unverified
    assert all(verified.get(p) is False for p in real.UNAVAILABLE)
    assert "app_name" in verified


def test_every_tested_credential_has_manifest_rows(monkeypatch):
    real = _real(monkeypatch)
    for c in real.CREDENTIALS:
        if c.kind in ("entra", "falcon"):
            assert any(c.prefix in r.credentials for r in sm.MANIFEST), f"{c.prefix}: no manifest row"


# M2: every repo text file (tracked or untracked-not-ignored) is scanned. Prose that quotes the plan or design never executes; it is listed.
DOC_MENTIONS = frozenset({
    "docs/superpowers/plans/2026-10-17-config-bootstrap-and-known-issues.md",
    "docs/superpowers/specs/2026-10-18-unified-framework-function-catalog-design.md",
    "docs/superpowers/specs/2026-10-17-health-check-parity-matrix.md",   # the parity matrix names the probe module
    "docs/findings/env-detection/ENV-02-config-bootstrap-branch-review.md",   # the whole-branch review names it
    "docs/handoff/2026-10-21-sdd-orchestrator-handoff.md",   # the orchestrator hand-off names the probe module
    "docs/superpowers/plans/2026-10-25-final-pass.md",   # the final-pass plan names the probe module (prose, never executes)
    "docs/superpowers/plans/2026-10-22-quiet-probes-and-scope-failback.md",   # this plan names the probe module (prose, never executes)
    "docs/findings/health-fallback/HF-RV-02-phase2-attacks.md",   # the blind-review attack log names the probe module (prose)
    # copied investigation reports name the probe module (prose)
    "docs/findings/health-fallback/HF-D1-probe-cadence.md",
    "docs/findings/health-fallback/HF-D2-defender-graph-failback.md",
    "docs/findings/health-fallback/HF-D3-sentinel-data-read.md",
    "docs/findings/health-fallback/HF-D4-mail-false-missing.md",
    "docs/findings/health-fallback/HF-R1-plan-review.md",
    "docs/findings/health-fallback/HF-R2-plan-review.md",
    "docs/findings/health-fallback/HF-R3-plan-review.md",
    "docs/findings/health-fallback/HF-E1-live-experiment.md",
})
_NAME = re.compile(r"\b(?:health_probes|run_probes)\b")
_STAR = re.compile(r"from\s+shared(?:\.platform)?\s+import\s+\*")


def references(text: str) -> bool:
    """True when the text names the probe module or its entry point, or star-imports the platform package
    (import, attribute, name, string or importlib/__import__ form: every one of them needs the name)."""
    return bool(_NAME.search(text) or _STAR.search(text))


@pytest.mark.repo_guard
def test_only_the_post_routes_run_probes():
    """No page load, timer, unlock hook or server start reaches a probe except through api.tools (M2)."""
    files = repo_files(ROOT)
    refs, callers = set(), set()
    for rel in filter(None, files):
        if rel.startswith("tests/") or rel == "shared/platform/health_probes.py" or rel in DOC_MENTIONS:
            continue
        try:
            text = (ROOT / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue                       # binary or unreadable: not source
        if references(text):
            refs.add(rel)
        if rel.endswith(".py"):
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                        isinstance(c, ast.Call) and getattr(c.func, "attr", getattr(c.func, "id", "")) == "run_probes"
                        for c in ast.walk(fn)):
                    callers.add(f"{rel}::{fn.name}")
    assert refs == {"api/tools.py"}, refs
    assert callers == {"api/tools.py::run_health_check"}, callers


@pytest.mark.parametrize("src", [
    "from shared.platform import health_probes as hp\nasync def f(): await hp.run_probes({}, None)\n",
    "import importlib\nhp = importlib.import_module('shared.platform.health_probes')\n",
    "hp = __import__('shared.platform.health_probes', fromlist=['x'])\n",
    "from shared.platform import *\n",
    "from shared.platform import health_probes as hp\nf = hp.run_probes\n",
    "getattr(mod, 'run_probes')\n",
])
def test_m2_call_site_detector_flags_every_reference_form(src):
    assert references(src), src


def test_m2_call_site_detector_passes_unrelated_code():
    assert not references("import os\nprint(os.sep)\n")


# --- operator rulings 2026-10-20 (Q1, Q5, Q6) ------------------------------------------------------------------

async def test_sentinel_ok_is_labelled_unverified(net):
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    # M-6 (fix 1): the success line leads with the read and says what is not checked; the sentinel row keeps the marker.
    assert [(r.status, r.detail) for r in rs] == [("ok", "read succeeded via the workspace query; token Data.Read: no, access likely from the Azure RBAC role (probe UNVERIFIED).")]


def test_severity_places_not_checkable_between_error_and_transient():
    assert hp.SEVERITY.index("error") < hp.SEVERITY.index("not-checkable") < hp.SEVERITY.index("transient")
    assert hp.worst(["ok", "not-checkable", "transient"]) == "not-checkable"
    assert hp.worst(["ok", "error", "not-checkable"]) == "error"
    assert hp.worst(["ok", "skipped", "not-checkable"]) == "not-checkable"
    assert hp.worst(["missing-access", "not-checkable"]) == "missing-access"


async def test_unreadable_token_claims_are_not_checkable_never_missing(net, monkeypatch):
    import shared.token_claims as tc
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("graph", GRAPH_AUD, "User.Read.All", "role", "", True, "/x", ("DEFENDER_RO",), ()),))
    monkeypatch.setattr(tc, "permission_names", lambda tok: None)
    rs = [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["graph"])
          if r.credential == "DEFENDER_RO"]
    assert [r.status for r in rs] == ["not-checkable"]
    assert rs[0].required == () and "token claims could not be read" in rs[0].detail
    assert LINE.match(rs[0].detail)
    _clean(rs)


async def test_unattempted_row_is_visibly_skipped(monkeypatch):
    _real(monkeypatch)                                   # the real registry, not the test SPECS
    rs = await hp.run_probes({"SENTINEL_INGEST_AUTO_RW_CLIENT_ID": "x", "SENTINEL_INGEST_AUTO_RW_CLIENT_SECRET": "y"},
                             cfg=None, products=["sentinel_ingest"])
    (r,) = [x for x in rs if x.credential == "SENTINEL_INGEST_AUTO_RW"]
    assert r.status == "skipped" and "not attempted: known gap" in r.detail and LINE.match(r.detail)


# --- regressions, one test per item -------------------------

import dataclasses  # noqa: E402
import requests  # noqa: E402  (I1: the Falcon client raises requests errors, which subclass OSError)
import msal  # noqa: E402  (I1: the real acquisition path wraps a TimeoutError in AuthError)
from shared.auth import AuthError  # noqa: E402

GRAPH = "https://graph.microsoft.com/.default"


@pytest.mark.parametrize("exc", [AuthError("invalid_client: canary-token-not-real"),
                                 RuntimeError("canary-boom-not-real"), OSError("canary-os-not-real")])
async def test_c1_token_path_never_echoes_exception_text(net, monkeypatch, exc):
    async def failing(app, scopes):
        raise exc
    monkeypatch.setattr(hp, "acquire_token_async", failing)
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    assert rs and all("canary" not in r.detail and LINE.match(r.detail) for r in rs)


@pytest.mark.parametrize("exc", [RuntimeError("canary-boom-not-real"), OSError("canary-os-not-real")])
async def test_c1_read_path_never_echoes_exception_text(net, exc):
    by_key, _, _ = net
    by_key[W1] = exc
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    assert rs and all("canary" not in r.detail and LINE.match(r.detail) for r in rs)


@pytest.mark.parametrize("exc", [RuntimeError("canary-boom-not-real"), OSError("canary-os-not-real")])
async def test_c1_falcon_path_never_echoes_exception_text(falcon, exc):
    falcon.outcome = exc
    rs = await hp.run_probes({"FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y"}, cfg=None,
                             products=["crowdstrike"])
    assert rs and all("canary" not in r.detail and LINE.match(r.detail) for r in rs)


async def test_i1_transport_error_inside_the_real_sign_in_is_transient(monkeypatch):
    class _TimesOut(msal.ConfidentialClientApplication):
        def __init__(self):   # the real acquire_token_async is used; only the MSAL call raises
            self.forge_tenant_id, self.forge_epoch, self.client_id = T1, 0, C_RO

        def acquire_token_for_client(self, scopes):
            raise TimeoutError("canary-timeout-not-real")

    monkeypatch.setattr(hp, "get_confidential_app_ephemeral", lambda t, c, s, cfg: _TimesOut())
    monkeypatch.setattr(sd, "is_absent", lambda c, t, path=None: False)
    rs = [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
          if r.credential == "DEFENDER_RO"]
    assert rs and {r.status for r in rs} == {"transient"}
    assert all("canary" not in r.detail and LINE.match(r.detail) for r in rs)


@pytest.mark.parametrize("exc", [requests.exceptions.ConnectionError("canary-req-not-real"),
                                 requests.exceptions.Timeout("canary-req-not-real")])
async def test_i1_requests_errors_from_falcon_are_transient(falcon, exc):
    falcon.outcome = exc
    rs = await hp.run_probes({"FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y"}, cfg=None,
                             products=["crowdstrike"])
    assert [r.status for r in rs] == ["transient"] and "canary" not in rs[0].detail and LINE.match(rs[0].detail)


async def test_i2_a_tenant_failure_never_hides_another(net, monkeypatch):
    from shared.platform import tenancy
    real = tenancy.access_path

    def broken(env, tid):
        if tid == T1:
            raise ValueError("canary-access-not-real")
        return real(env, tid)

    monkeypatch.setattr(tenancy, "access_path", broken)
    rs = [r for r in await hp.run_probes(_env(), cfg=None, products=["defender"]) if r.credential == "DEFENDER_RO"]
    assert {r.tenant_id: r.status for r in rs} == {T1: "error", T2: "ok"}
    assert all("canary" not in r.detail for r in rs)


async def test_i2_expiry_keeps_the_finished_tenants(net, monkeypatch):
    async def slow_for_t2(app, scopes):
        if app.startswith(T2):
            await asyncio.sleep(1.0)
        return f"{TOKEN}:{app}"

    monkeypatch.setattr(hp, "acquire_token_async", slow_for_t2)
    monkeypatch.setattr(hp, "PROBE_TIMEOUT_S", 0.2)
    rs = [r for r in await hp.run_probes(_env(), cfg=None, products=["defender"]) if r.credential == "DEFENDER_RO"]
    by = {r.tenant_id: r for r in rs}
    assert by[T1].status == "ok" and by[T2].status == "transient"
    assert "0.2 s" in by[T2].detail and LINE.match(by[T2].detail)


@pytest.mark.parametrize("code", [200, 403, 404])
async def test_i5_every_sentinel_status_carries_the_unverified_marker(net, code):
    by_key, _, _ = net
    by_key[W1] = code
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    assert rs and all(r.verified is False for r in rs)
    assert all("probe UNVERIFIED" in r.detail for r in rs)
    assert all(LINE.match(r.detail) for r in rs if r.status != "ok")


async def test_i5_sentinel_marker_on_transient_skipped_and_expired_rows(net, monkeypatch):
    from shared.auth import AuthError
    by_key, _, _ = net
    by_key[W1] = httpx.ConnectTimeout("t")
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=f"{T1},{T2}"), cfg=None,
                             products=["sentinel"])
    assert {r.status for r in rs} == {"transient", "skipped"}
    assert all(r.verified is False for r in rs)
    assert all(("probe UNVERIFIED" in r.detail) is (r.status == "transient") for r in rs)

    async def expired(app, scopes):
        raise AuthError("invalid_client: AADSTS7000222: canary")
    monkeypatch.setattr(hp, "acquire_token_async", expired)
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    assert [r.status for r in rs] == ["expired"] and rs[0].verified is False and "probe UNVERIFIED" in rs[0].detail


async def test_i6_700011_in_one_tenant_is_that_tenants_missing_access(net, monkeypatch):
    from shared.auth import AuthError
    import shared.token_claims as tc
    _cap(monkeypatch)
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("graph", GRAPH_AUD, "User.Read.All", "role", "", True, "/x", ("DEFENDER_RO",),
                            ("advanced-hunting",)),))
    monkeypatch.setattr(tc, "permission_names", lambda tok: frozenset({"User.Read.All"}))

    async def acq(app, scopes):
        if app.startswith(T1):
            raise AuthError("invalid_client: AADSTS700011: canary")
        return f"{TOKEN}:{app}"
    monkeypatch.setattr(hp, "acquire_token_async", acq)
    rs = [r for r in await hp.run_probes(_env(), cfg=None, products=["graph"]) if r.credential == "DEFENDER_RO"]
    by = {r.tenant_id: r for r in rs}
    assert by[T1].status == "missing-access" and "not valid in this tenant" in by[T1].detail
    assert by[T2].status == "ok" and by[T1].impact == ""
    summ = hp.credential_summary([dataclasses.asdict(r) for r in rs])["DEFENDER_RO"]
    assert summ["status"] == "missing-access" and summ["impact"] == "" and summ["missing"] == []
    assert set(sd.PERMANENT_NEGATIVE_CODES) <= hp._MISSING_ACCESS_AADSTS


async def test_i6_credential_wide_impact_only_when_every_tenant_fails_the_same_way(net, monkeypatch):
    from shared.auth import AuthError
    _cap(monkeypatch)
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("defender", DEF_AUD, "A.Read", "role", "", True, "/x", ("DEFENDER_RW",),
                            ("advanced-hunting",)),))

    def acq_failing(bad):
        async def acq(app, scopes):
            if app.split("|")[0] in bad:
                raise AuthError("invalid_client: AADSTS7000222: canary")
            return f"{TOKEN}:{app}"
        return acq

    monkeypatch.setattr(hp, "acquire_token_async", acq_failing({T1}))
    one = [r for r in await hp.run_probes(_env(), cfg=None, products=["defender"], bundles=("rw",))
           if r.credential == "DEFENDER_RW"]
    assert {r.tenant_id: r.status for r in one} == {T1: "expired", T2: "ok"}
    assert [r.impact for r in one if r.tenant_id == T1] == [""]
    summ = hp.credential_summary([dataclasses.asdict(r) for r in one])["DEFENDER_RW"]
    assert summ["status"] == "expired" and summ["impact"] == ""

    monkeypatch.setattr(hp, "acquire_token_async", acq_failing({T1, T2}))
    both = [r for r in await hp.run_probes(_env(), cfg=None, products=["defender"], bundles=("rw",))
            if r.credential == "DEFENDER_RW"]
    assert {r.impact for r in both} == {"Hunt: Defender advanced hunting unavailable"}
    summ = hp.credential_summary([dataclasses.asdict(r) for r in both])["DEFENDER_RW"]
    assert summ["impact"] == "Hunt: Defender advanced hunting unavailable"


async def test_i7_a_permanent_negative_tenant_never_supplies_the_app_name(net, monkeypatch):
    from shared.auth import AuthError
    seen = []

    async def acq(app, scopes):
        tid = app.split("|")[0]
        seen.append((tid, scopes[0]))
        if tid == T1:
            raise AuthError("invalid_client: AADSTS700016: canary")
        return f"{TOKEN}:{app}"
    monkeypatch.setattr(hp, "acquire_token_async", acq)
    rs = [r for r in await hp.run_probes(_env(), cfg=None, products=["defender"]) if r.credential == "DEFENDER_RO"]
    assert (T1, GRAPH) not in seen
    assert seen.count((T2, GRAPH)) == 1          # the Graph token acquired at sign-in is reused for the name
    assert {r.app_name_source for r in rs} == {"entra"}


async def test_i8_one_global_semaphore_bounds_sign_ins_and_reads(net, monkeypatch):
    by_key, calls, _ = net
    tenants = tuple(f"22222222-bbbb-4bbb-8bbb-00000000003{i}" for i in range(6))
    env = _env(AZURE_TENANT_IDS=",".join(tenants),
               SENTINEL_WORKSPACES=";".join(f"{t}=33333333-cccc-4ccc-8ccc-00000000004{i}" for i, t in enumerate(tenants)))
    state = {"n": 0, "max": 0}

    def enter():
        state["n"] += 1
        state["max"] = max(state["max"], state["n"])

    def leave():
        state["n"] -= 1

    async def acq(app, scopes):
        enter()
        try:
            await asyncio.sleep(0.05)
            return f"{TOKEN}:{app}"
        finally:
            leave()

    class _Counted(_Client):
        async def get(self, url, headers=None):
            enter()
            try:
                await asyncio.sleep(0.05)
                return await super().get(url, headers=headers)
            finally:
                leave()

        async def post(self, url, headers=None, json=None):
            enter()
            try:
                await asyncio.sleep(0.05)
                return await super().post(url, headers=headers, json=json)
            finally:
                leave()

    monkeypatch.setattr(hp, "acquire_token_async", acq)
    monkeypatch.setattr(hp, "make_client", lambda cfg: _Counted(by_key, calls))
    rs = await hp.run_probes(env, cfg=None, products=["sentinel", "defender"])
    assert rs and 2 <= state["max"] <= hp.PROBE_CONCURRENCY, state


async def test_i9_unknown_platform_is_one_error_row_per_name(net):
    rs = await hp.run_probes(_env(), cfg=None, products=["defendr", "graph", "nope"])
    errs = [r for r in rs if r.status == "error"]
    assert {r.product for r in errs} == {"defendr", "nope"}
    for r in errs:
        assert "unknown platform" in r.detail and LINE.match(r.detail) and len(r.detail) <= 200
    assert any(r.product == "graph" and r.status != "error" for r in rs)


async def test_i9_empty_products_and_unknown_bundles_are_explicit_errors(net):
    (r,) = await hp.run_probes(_env(), cfg=None, products=[])
    assert r.status == "error" and "no platform selected" in r.detail and LINE.match(r.detail)
    (b,) = await hp.run_probes(_env(), cfg=None, bundles=("zz",))
    assert b.status == "error" and "unknown bundle 'zz'" in b.detail and LINE.match(b.detail)


async def test_i10_falcon_client_gets_the_production_options(monkeypatch):
    from types import SimpleNamespace
    from shared.platform import credentials
    seen = []

    class Rec:
        @classmethod
        def from_credentials(cls, **kw):
            seen.append(kw)
            return cls()

        async def call_raw(self, service, method, **kw):
            return {"resources": []}

    monkeypatch.setattr(hp, "FalconClient", Rec)
    monkeypatch.setattr(hp, "get_falcon_base_url", lambda: "us-1")
    cfg = SimpleNamespace(proxy=SimpleNamespace(https_proxy="http://proxy.example:3128"))
    env = {"FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y", "HUNT_NO_VERIFY_SSL": "1"}
    rs = await hp.run_probes(env, cfg=cfg, products=["crowdstrike"])
    assert [r.status for r in rs] == ["ok"]
    kw = seen[0]
    assert kw["ssl_verify"] is False
    assert kw["proxy"] == {"http": "http://proxy.example:3128", "https": "http://proxy.example:3128"}
    assert kw["base_url"] == credentials._cloud_base_url("us-1") and kw["client_id"] == "x"
    await hp.run_probes({"FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y", "HUNT_PROXY": "http://p:1"},
                        cfg=None, products=["crowdstrike"])
    assert set(seen[1]) == {"client_id", "client_secret", "base_url", "proxy"}


async def test_m1_names_are_one_clean_line_capped_and_never_in_repr(net, monkeypatch):
    by_key, calls, _ = net
    # the control characters come FIRST, so a missing strip shows in the capped result (mutation M1)
    long_t = "\x07<script>x</script>" + "B" * 3000
    long_app = "\x1b[2J<img src=x onerror=1>" + "A" * 300

    class _Names(_Client):
        async def get(self, url, headers=None):
            self.calls.append(("GET", url, None, headers["X-Test-App"]))
            if "servicePrincipals" in url:
                return _Resp(200, {"displayName": long_app})
            return _Resp(200, {"value": [{"displayName": long_t}]})

    monkeypatch.setattr(hp, "make_client", lambda cfg: _Names(by_key, calls))
    rs = await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["graph"])
    g = [r for r in rs if r.product == "graph" and r.credential == "DEFENDER_RO"][0]
    for value in (g.tenant_name, g.app_name):
        assert value and len(value) <= 120 and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value)
    assert "\x1b" not in g.app_name and "B" * 50 not in repr(g) and "\x1b" not in repr(g)


@pytest.mark.parametrize("code,phrase", [(7000215, "client secret is wrong"),
                                         (7000222, "client secret has expired"),
                                         (700011, "not valid in this tenant")])
async def test_m3_known_aadsts_codes_have_their_own_cause_and_fix(net, monkeypatch, code, phrase):
    from shared.auth import AuthError

    async def failing(app, scopes):
        raise AuthError(f"invalid_client: AADSTS{code}: canary-token-not-real")
    monkeypatch.setattr(hp, "acquire_token_async", failing)
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    assert rs and all(phrase in r.detail and " Fix: " in r.detail and LINE.match(r.detail) for r in rs)


async def test_p19_aadsts90002_keeps_the_shared_translation(net, monkeypatch):
    from shared.auth import AuthError

    async def failing(app, scopes):
        raise AuthError("invalid_client: AADSTS90002: canary-tenant-name")
    monkeypatch.setattr(hp, "acquire_token_async", failing)
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    # The wrong tenant id keeps its real cause and fix; the id itself is never shown (no name set: unnamed).
    assert rs and all("the tenant was not found (90002)" in r.detail and "Fix: check the tenant id" in r.detail
                      and T1 not in r.detail and T1[:8] not in r.detail
                      and LINE.match(r.detail) and "canary" not in r.detail for r in rs)
    _clean(rs)


async def test_p19_unknown_aadsts_points_to_the_sign_in_logs(net, monkeypatch):
    from shared.auth import AuthError

    async def failing(app, scopes):
        raise AuthError("invalid_client: AADSTS50126: canary-tenant-name")
    monkeypatch.setattr(hp, "acquire_token_async", failing)
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                             products=["sentinel"])
    # An unknown code names the code and the Entra sign-in logs; no Activity Log claim.
    assert rs and all("sign-in failed with AADSTS50126" in r.detail and "Microsoft Entra sign-in logs" in r.detail
                      and "Activity Log" not in r.detail and LINE.match(r.detail) and "canary" not in r.detail
                      for r in rs)
    _clean(rs)


def test_p19_tenant_not_found_copy_matches_the_shared_row():
    from shared.platform import tenancy
    from shared.troubleshooter import ErrorClass
    # Drift guard: the constant in health_probes mirrors tenancy's own TENANT_MISROUTED row (unnamed tenant: no name, no id).
    assert hp._tenant_not_found(T1) == tenancy._aad_row(ErrorClass.TENANT_MISROUTED, "", "90002")
    assert "tenant" in hp._tenant_not_found(T1)[0] and T1 not in hp._tenant_not_found(T1)[0]


def test_p19_tenant_not_found_names_a_configured_tenant_by_its_name(monkeypatch):
    from shared.platform import tenancy
    from shared.troubleshooter import ErrorClass
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1", T1)
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1_NAME", "Contoso Ltd")
    assert hp._tenant_not_found(T1) == tenancy._aad_row(ErrorClass.TENANT_MISROUTED, "Contoso Ltd", "90002")
    assert "in tenant Contoso Ltd (90002)" in hp._tenant_not_found(T1)[0]


async def test_i3_falcon_403_names_only_the_hosts_row(monkeypatch):
    _real(monkeypatch)                                # the real manifest and registry, not the test SPECS

    class _Denied:
        @classmethod
        def from_credentials(cls, **kw):
            return cls()

        async def call_raw(self, service, method, **kw):
            raise RuntimeError("Falcon query_devices_by_filter HTTP 403: [403] access denied")

    monkeypatch.setattr(hp, "FalconClient", _Denied)
    monkeypatch.setattr(hp, "get_falcon_base_url", lambda: "us-1")
    (r,) = await hp.run_probes({"FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y"}, cfg=None,
                               products=["crowdstrike"])
    assert r.status == "missing-access"
    assert r.required == (("Hosts: Read (hosts:read)", "vendor-scope", True),)
    summ = hp.credential_summary([dataclasses.asdict(r)])["FALCON_RO"]
    assert summ["missing"] == ["Hosts: Read (hosts:read)"] and summ["unverified"] == []
    assert LINE.match(r.detail)


async def test_m4_falcon_401_is_a_rejected_credential_not_a_missing_scope(falcon):
    falcon.outcome = RuntimeError("Falcon query_devices_by_filter HTTP 401: [401] unauthorized")
    (r,) = await hp.run_probes({"FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y"}, cfg=None,
                               products=["crowdstrike"])
    assert r.status == "error" and r.required == () and "credential rejected" in r.detail and LINE.match(r.detail)


async def test_i4_an_unnamed_denial_says_so_and_never_claims_a_missing_name(net, monkeypatch):
    import dataclasses as _dc
    by_key, _, _ = net
    by_key[T1] = 403                                  # the Defender read answers 403 for this tenant
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("defender", DEF_AUD, "AdvancedQuery.Read.All", "role", "", True, "/x", ("DEFENDER_RO",),
                            ()),))
    rs = [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
          if r.credential == "DEFENDER_RO"]
    assert [r.status for r in rs] == ["missing-access"]
    assert "cannot be named (UNVERIFIED)" in rs[0].detail and LINE.match(rs[0].detail)
    summ = hp.credential_summary([_dc.asdict(r) for r in rs])["DEFENDER_RO"]
    assert summ["missing"] == [] and summ["unverified"] == ["AdvancedQuery.Read.All"]


async def test_m1_app_name_and_tenant_name_are_redacted_from_repr_by_field(net):
    rs = await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["graph"])
    for r in rs:
        assert "canary-response-body-not-real" not in repr(r) and "canary-app-name-not-logged" not in repr(r)


async def test_m6_defender_ro_never_probes_sentinel_through_its_chain(net):
    """M6 (record): sentinel is probed only by SENTINEL_RO. DEFENDER_RO's chain (defender, graph) never posts a
    Log Analytics query, even when a workspace is configured for the same tenant."""
    _, calls, _ = net
    await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                        products=["defender", "graph"])
    assert not [c for c in _reads(calls) if c[0] == "POST"]


async def test_m6_sentinel_requested_without_sentinel_ro_never_runs_a_log_analytics_read(net):
    """I-1 (M6, P45/P21): sentinel requested, SENTINEL_RO absent, DEFENDER_RO present. No Log Analytics request is
    sent (DEFENDER_RO never serves sentinel), no sentinel row is built from DEFENDER_RO, and every sentinel row is
    unavailable. It uses the test-local SPECS: a mutation that adds "sentinel" to DEFENDER_RO's reads there makes
    it fail. The production CREDENTIALS table is pinned by test_registry_matches_the_research_credential_rows, not here."""
    _, calls, _ = net
    env = _env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1)
    del env["SENTINEL_RO_CLIENT_ID"], env["SENTINEL_RO_CLIENT_SECRET"]
    rs = await hp.run_probes(env, cfg=None, products=["sentinel", "defender", "graph"])
    assert not [c for c in calls if "loganalytics" in c[1]]
    sentinel = [r for r in rs if r.product == "sentinel"]
    assert sentinel and {r.status for r in sentinel} == {"unavailable"}
    assert not [r for r in sentinel if r.credential == "DEFENDER_RO"]


# --- run budget, per-operation messages, fix action by kind -------------

def _sentinel_rbac_manifest(monkeypatch):
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("sentinel", "", "Log Analytics Reader", "rbac", "", True, "/x", ("SENTINEL_RO",), ()),))


async def test_i5_named_sentinel_403_keeps_the_unverified_marker_within_200(net, monkeypatch):
    by_key, _, _ = net
    by_key[W1] = 403
    _sentinel_rbac_manifest(monkeypatch)
    rs = [r for r in await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                                         products=["sentinel"]) if r.credential == "SENTINEL_RO"]
    (r,) = rs
    assert r.status == "not-checkable" and "(probe UNVERIFIED)" in r.detail
    assert len(r.detail) <= 200 and LINE.match(r.detail) and "Log Analytics Reader" in r.detail
    assert "in tenant" not in r.detail and r.verified is False


async def test_i5_credential_summary_carries_verified(net, monkeypatch):
    by_key, _, _ = net
    by_key[W1] = 403
    _sentinel_rbac_manifest(monkeypatch)
    rows = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                               products=["sentinel"])
    assert hp.credential_summary([dataclasses.asdict(r) for r in rows])["SENTINEL_RO"]["verified"] is False
    rows = await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
    defender = [dataclasses.asdict(r) for r in rows if r.credential == "DEFENDER_RO"]
    assert hp.credential_summary(defender)["DEFENDER_RO"]["verified"] is True


async def test_issue3_entra_role_fix_is_grant_it_and_admin_consent(net, monkeypatch):
    import shared.token_claims as tc
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("graph", GRAPH_AUD, "User.Read.All", "role", "", True, "/x", ("DEFENDER_RO",), ()),))
    monkeypatch.setattr(tc, "permission_names", lambda tok: frozenset())
    rs = [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["graph"])
          if r.credential == "DEFENDER_RO"]
    (r,) = rs
    assert r.status == "missing-access" and LINE.match(r.detail) and len(r.detail) <= 200
    assert r.detail.endswith("Fix: grant the application permission with admin consent.")


async def test_issue3_rbac_fix_is_assign_the_role_on_the_workspace(net, monkeypatch):
    by_key, _, _ = net
    by_key[W1] = 403
    _sentinel_rbac_manifest(monkeypatch)
    rs = [r for r in await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=T1), cfg=None,
                                         products=["sentinel"]) if r.credential == "SENTINEL_RO"]
    (r,) = rs
    assert r.detail.endswith("Fix: assign Log Analytics Reader or Log Analytics Data Reader on the workspace")
    assert LINE.match(r.detail)


async def test_issue3_vendor_scope_fix_is_add_the_scope_to_the_client(monkeypatch):
    _real(monkeypatch)

    class _Denied:
        @classmethod
        def from_credentials(cls, **kw):
            return cls()

        async def call_raw(self, service, method, **kw):
            raise RuntimeError("Falcon query_devices_by_filter HTTP 403: [403] access denied")

    monkeypatch.setattr(hp, "FalconClient", _Denied)
    monkeypatch.setattr(hp, "get_falcon_base_url", lambda: "us-1")
    (r,) = await hp.run_probes({"FALCON_RO_CLIENT_ID": "x", "FALCON_RO_CLIENT_SECRET": "y"}, cfg=None,
                               products=["crowdstrike"])
    assert r.status == "missing-access" and LINE.match(r.detail) and len(r.detail) <= 200
    assert r.detail.endswith("Fix: add the scope to the CrowdStrike API client.")


async def test_minor_b_caller_platform_name_is_cleaned_before_it_reaches_a_detail(net):
    (r,) = await hp.run_probes(_env(), cfg=None, products=["defendr\nINJECT\x07"])
    assert r.status == "error" and "\n" not in r.detail and "\x07" not in r.detail
    assert "unknown platform" in r.detail and LINE.match(r.detail) and len(r.detail) <= 200
    (b,) = await hp.run_probes(_env(), cfg=None, bundles=("zz\n",))
    assert "\n" not in b.detail and LINE.match(b.detail)


async def test_issue2_queueing_never_turns_a_healthy_tenant_transient(monkeypatch):
    """The review's queue scenario: 7 Entra credentials x 6 tenants at 0.12 s per operation with a 2 s per-operation
    budget. Waiting for a slot is not an operation, so no healthy tenant becomes transient."""
    import shared.token_claims as tc
    from types import SimpleNamespace
    _real(monkeypatch)
    tenants = [f"22222222-bbbb-4bbb-8bbb-00000000aa{i:02d}" for i in range(6)]
    creds = ["SENTINEL_RO", "DEFENDER_RO", "GRAPH_RO", "MAIL", "DEFENDER_RW", "GRAPH_RW", "SENTINEL_DEST_RW"]
    env = {"AZURE_TENANT_IDS": ",".join(tenants)}
    for n in creds:
        env[f"{n}_CLIENT_ID"] = C_S
        env[f"{n}_CLIENT_SECRET"] = "x"
    delay = 0.12

    async def acq(app, scopes):
        await asyncio.sleep(delay)
        return f"{TOKEN}:{app.tenant}:{app.cid}"

    class _Slow:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, headers=None):
            await asyncio.sleep(delay)
            return _Resp(200, {"value": [{"displayName": "t"}]})

        async def post(self, url, headers=None, json=None):
            await asyncio.sleep(delay)
            return _Resp(200, {"tables": []})

    monkeypatch.setattr(hp, "PROBE_TIMEOUT_S", 2.0)
    monkeypatch.setattr(hp, "get_confidential_app_ephemeral", lambda t, c, s, cfg: SimpleNamespace(tenant=t, cid=c))
    monkeypatch.setattr(hp, "acquire_token_async", acq)
    monkeypatch.setattr(hp, "make_client", lambda cfg: _Slow())
    monkeypatch.setattr(tc, "permission_names", lambda tok: frozenset(r.permission for r in sm.MANIFEST
                                                                      if r.kind == "role"))
    monkeypatch.setattr(sd, "is_absent", lambda c, t, path=None: False)
    rows = await hp.run_probes(env, cfg=None, bundles=("ro", "rw"))
    assert len(rows) > 40, len(rows)
    assert not [r.detail for r in rows if r.status == "transient"]


async def test_issue2_a_slow_operation_still_times_out_with_its_own_message(net, monkeypatch):
    async def acq(app, scopes):
        if app.startswith(T2):
            await asyncio.sleep(1.0)
        return f"{TOKEN}:{app}"
    monkeypatch.setattr(hp, "acquire_token_async", acq)
    monkeypatch.setattr(hp, "PROBE_TIMEOUT_S", 0.2)
    rs = [r for r in await hp.run_probes(_env(), cfg=None, products=["defender"]) if r.credential == "DEFENDER_RO"]
    by = {r.tenant_id: r for r in rs}
    assert by[T1].status == "ok"
    assert by[T2].detail == ("Defender read app (DEFENDER_RO) check failed: no answer within 0.2 s. "
                             "Fix: retry the health check later")


async def test_issue2_run_budget_keeps_the_finished_tenant_and_marks_the_rest_not_run(net, monkeypatch):
    async def acq(app, scopes):
        if app.startswith(T2):
            await asyncio.sleep(1.0)
        return f"{TOKEN}:{app}"
    monkeypatch.setattr(hp, "RUN_BUDGET_S", 0.3)
    monkeypatch.setattr(hp, "PROBE_TIMEOUT_S", 5.0)
    monkeypatch.setattr(hp, "acquire_token_async", acq)
    rs = [r for r in await hp.run_probes(_env(), cfg=None, products=["defender"]) if r.credential == "DEFENDER_RO"]
    by = {r.tenant_id: r for r in rs}
    assert by[T1].status == "ok"
    assert "not run: run budget exhausted" in by[T2].detail and "no answer within" not in by[T2].detail
    assert by[T2].status == "transient" and LINE.match(by[T2].detail)


async def test_issue2_an_operation_cut_by_the_run_budget_is_not_run_not_slow(net, monkeypatch):
    """An operation that STARTS before the run budget ends, and would run past it, is cut at the budget and reported
    as not run. It is not left to finish, and it is not reported as a timeout."""
    async def acq(app, scopes):
        await asyncio.sleep(1.0)
        return f"{TOKEN}:{app}"
    monkeypatch.setattr(hp, "RUN_BUDGET_S", 0.3)
    monkeypatch.setattr(hp, "PROBE_TIMEOUT_S", 5.0)
    monkeypatch.setattr(hp, "acquire_token_async", acq)
    t0 = time.monotonic()
    rs = [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"])
          if r.credential == "DEFENDER_RO"]
    assert time.monotonic() - t0 < 0.9
    (r,) = rs
    assert r.status == "transient" and "not run: run budget exhausted" in r.detail and "no answer" not in r.detail


# --- binding key, tenant id echo, AADSTS digit count -------------

@pytest.mark.parametrize("key,shown", [
    ("SENTINEL_WORKSPACE_ID", True),                       # a clean legacy key is kept
    ("SENTINEL_WORKSPACE_ID\u202e\x00\n" + "Y" * 300, False),  # hostile: bidi, NUL, LF, long: the key is omitted
    ("A" * 41, False),                                     # over 40 characters: omitted
    ("x " + W1, False),                                    # no leading key: the GUID is never echoed
])
async def test_i3_ambiguous_binding_skip_keeps_only_a_plain_key(net, monkeypatch, key, shown):
    """I-3 (P10, fix 2 item 4): the key is kept only when it matches [A-Z0-9_]{1,40}; otherwise the row omits it.
    The row keeps the one-line standard and the Fix in every case."""
    def boom(env, tenant_id=None):
        raise hp.tenancy.TenancyConfigError(f"{key}: cannot tell which of 2 tenants owns workspace {W1}. "
                                            "Fix: set SENTINEL_WORKSPACES=tenant=workspaceGuid, then retry")
    monkeypatch.setattr(hp.tenancy, "resolve_workspaces", boom)
    rs = await hp.run_probes(_env(), cfg=None, products=["sentinel"])
    (r,) = [x for x in rs if "TenancyConfigError" in x.detail]     # the one binding row (sign-in rows follow)
    assert r.status == "error" and r.credential == "SENTINEL_RO"
    assert LINE.match(r.detail) and len(r.detail) <= 200
    assert ("for SENTINEL_WORKSPACE_ID" in r.detail) is shown
    assert "Y" * 5 not in r.detail and "A" * 5 not in r.detail and W1 not in r.detail
    assert not any(ch in r.detail for ch in "\u202e\x00\n")
    assert "Fix: correct SENTINEL_WORKSPACES, then retry" in r.detail
    _clean(rs)


# Fix 3 (I-2): the whole Unicode Bidi_Control set (U+061C, U+200E, U+200F, U+202A-U+202E, U+2066-U+2069).
BIDI_CONTROL = ["\u061c", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
                "\u2066", "\u2067", "\u2068", "\u2069"]


@pytest.mark.parametrize("ch", BIDI_CONTROL)
def test_m1_every_bidi_control_character_is_filtered(ch):
    """Fix 2 item 3 and fix 3 (I-2): each Bidi_Control character becomes a space in a name and in a label."""
    assert hp._name("a" + ch + "b") == "a b"
    assert hp._label_text("t" + ch + "x") == "t x"


@pytest.mark.parametrize("ch", ["\u200b", "\x00", "\x9f"])
def test_m1_zero_width_and_control_characters_are_filtered(ch):
    assert hp._name("a" + ch + "b") == "a b"


def test_m1_mixed_digit_runs_are_never_quoted_as_codes():
    """Fix 4 (I-3): a run of ASCII digits that continues with ARABIC-INDIC digits is still a run of eight or more digits,
    so no code is quoted. "AADSTS9000" + four U+0660 (eight digits) and "AADSTS1234" + seven U+0660 (eleven) must not
    quote their prefix. The 90002 explanation survives in both orders."""
    from shared.auth import AuthError
    d = "\u0660"
    for text in ("invalid_client: AADSTS9000" + d * 4 + ": x", "invalid_client: AADSTS1234" + d * 7 + ": x"):
        _, detail, _ = hp._sign_in_failure("Sentinel workspace read", AuthError(text), T1)
        assert LINE.match(detail) and len(detail) <= 200, detail
        assert "AADSTS9000" not in detail and "AADSTS1234" not in detail and "sign-in failed (AuthError)" in detail, detail
    for text in ("invalid_client: AADSTS90002: x AADSTS" + d * 4 + ": y", "invalid_client: AADSTS" + d * 4 + ": y AADSTS90002: x"):
        status, detail, _ = hp._sign_in_failure("Sentinel workspace read", AuthError(text), T1)
        assert status == "auth_error" and "(90002)" in detail and "the tenant was not found" in detail, detail


def test_m1_arabic_indic_digits_are_never_a_code():
    """Fix 3 (M-1): the code is parsed with [0-9]. With \\d, U+0660 (ARABIC-INDIC DIGIT ZERO) would read as digit zero,
    so a run of them ahead of AADSTS90002 would hide the 90002 explanation."""
    from shared.auth import AuthError
    text = "invalid_client: AADSTS\u0660\u0660\u0660\u0660: x AADSTS90002: y"
    status, detail, _ = hp._sign_in_failure("Sentinel workspace read", AuthError(text), T1)
    assert status == "auth_error" and LINE.match(detail) and len(detail) <= 200, detail
    assert "the tenant was not found" in detail and "(90002)" in detail, detail
    _, alone, _ = hp._sign_in_failure("Sentinel workspace read",
                                      AuthError("invalid_client: AADSTS\u0660\u0660\u0660\u0660: x"), T1)
    assert "AADSTS" not in alone and "\u0660" not in alone


def test_m1_a_later_long_digit_run_keeps_the_90002_explanation():
    """Fix 2 item 5: the digit guard applies per match. A longer run after AADSTS90002 (or before it) does not
    remove the 90002 explanation."""
    from shared.auth import AuthError
    for text in ("invalid_client: AADSTS12345678: x AADSTS90002: y", "invalid_client: AADSTS90002: x AADSTS12345678: y"):
        status, detail, _ = hp._sign_in_failure("Sentinel workspace read", AuthError(text), T1)
        assert status == "auth_error" and LINE.match(detail) and len(detail) <= 200, detail
        assert "the tenant was not found" in detail and "(90002)" in detail, detail


def test_m1_the_90002_detail_filters_the_echoed_tenant_name(monkeypatch):
    """M-1: the tenant NAME echoed into the AADSTS90002 detail is filtered like a display name: no control or bidi
    characters, capped, and the line keeps its Fix. The tenant id is never echoed."""
    from shared.auth import AuthError
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1", T1)
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1_NAME", "‮Contoso\x07\n" + "Z" * 300)
    status, detail, _ = hp._sign_in_failure("Sentinel workspace read", AuthError("invalid_client: AADSTS90002: x"), T1)
    assert status == "auth_error" and LINE.match(detail) and len(detail) <= 200
    assert "the tenant was not found in tenant " in detail and "Fix: check the tenant id" in detail
    assert not any(ch in detail for ch in "‮\x07\n") and "Z" * 41 not in detail
    assert T1 not in detail and T1[:8] not in detail


def test_m1_a_long_aadsts_number_is_never_echoed_as_a_code():
    """M-1: AADSTS followed by more than seven digits is not a code. The 40-digit case used to be quoted as its
    first seven digits. Seven-digit codes still reach the detail."""
    from shared.auth import AuthError
    _, long_detail, _ = hp._sign_in_failure("Sentinel workspace read",
                                            AuthError("invalid_client: AADSTS" + "9" * 40 + ": canary"), T1)
    assert "9999999" not in long_detail and "AADSTS" not in long_detail
    assert LINE.match(long_detail) and len(long_detail) <= 200
    _, short_detail, _ = hp._sign_in_failure("Sentinel workspace read",
                                             AuthError("invalid_client: AADSTS1234567: canary"), T1)
    assert "sign-in failed with AADSTS1234567" in short_detail and LINE.match(short_detail)


# --- W2 fail-back: sibling Graph tokens, only when something is missing ---------------------------------
C_GRO, C_GRW = "11111111-aaaa-4aaa-8aaa-00000000000a", "11111111-aaaa-4aaa-8aaa-00000000000b"
SIX = ("ThreatHunting.Read.All", "SecurityAlert.Read.All", "SecurityIncident.Read.All", "IdentityRiskyUser.Read.All",
       "IdentityRiskEvent.Read.All", "User.Read.All")
DRO_SIX = ("Defender read app (DEFENDER_RO) permission check failed: missing IdentityRiskEvent.Read.All and 5 more"
           "{}. Fix: grant the application permission with admin consent.")
DRO_SHORT = DRO_SIX.replace("Defender read app (DEFENDER_RO)", "DEFENDER_RO")    # the label goes first, never the Fix


def _graph_rows(*names, creds=("DEFENDER_RO",)):
    return tuple(sm.ScopeRequirement("graph", GRAPH_AUD, n, "role", "", True, "/x", creds, ()) for n in names)


@pytest.fixture()
def fb(net, monkeypatch):
    """DEFENDER_RO and DEFENDER_RW also check the Graph audience; six Graph rows for DEFENDER_RO. The claims come from
    the returned table, keyed by client id or (tenant, client id), so each app is told apart by who signed in."""
    import shared.token_claims as tc
    held: dict = {}
    monkeypatch.setattr(hp, "CREDENTIALS", tuple(
        dataclasses.replace(s, audiences=(*s.audiences, hp.GRAPH_SCOPE)) if s.prefix.startswith("DEFENDER") else s
        for s in SPECS))

    def names(tok):
        tenant, cid = tok.split(":")[1].split("|")
        return frozenset(held.get((tenant, cid), held.get(cid, ())))

    monkeypatch.setattr(tc, "permission_names", names)
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows(*SIX))
    return held


def _graph_env(*prefixes, drop=(), **extra):
    env = _env(**{"AZURE_TENANT_IDS": T1, **extra})
    for p in prefixes:
        env[f"{p}_CLIENT_ID"], env[f"{p}_CLIENT_SECRET"] = {"GRAPH_RO": C_GRO, "GRAPH_RW": C_GRW}[p], "canary-secret-not-real"
    for p in drop:
        del env[f"{p}_CLIENT_ID"], env[f"{p}_CLIENT_SECRET"]
    return env


async def _dro(env, products=("defender", "graph"), bundles=("ro",)):
    return [r for r in await hp.run_probes(env, cfg=None, products=list(products), bundles=bundles)
            if r.credential == "DEFENDER_RO"]


async def test_defender_ro_missing_six_but_graph_ro_holds_them_is_ok(fb, net):
    _, _, apps = net
    fb[C_GRO] = SIX
    rows = await _dro(_graph_env("GRAPH_RO"))
    assert rows and {r.status for r in rows} == {"ok"}, [r.detail for r in rows]
    assert not [x for r in rows for x in r.required if x[2]]
    assert apps.count((T1, C_GRO)) == 1
    _clean(rows)


async def test_both_lack_them_still_missing_with_the_same_line(fb, net):
    _, _, apps = net
    rows = await _dro(_graph_env("GRAPH_RO", "GRAPH_RW"))       # every satisfier is loaded and holds nothing
    assert {r.status for r in rows} == {"missing-access"} and {r.detail for r in rows} == {DRO_SIX.format("")}
    assert [x[0] for x in rows[0].required if x[2]] == sorted(SIX)
    assert sorted(a[1] for a in apps) == sorted([C_RO, C_RW, C_GRO, C_GRW])
    _clean(rows)


async def test_graph_rw_not_loaded_reports_missing_and_names_the_unconsulted_key(fb):
    rows = await _dro(_graph_env("GRAPH_RO"))
    assert {r.status for r in rows} == {"missing-access"}
    assert {r.detail for r in rows} == {DRO_SHORT.format(" (also checked DEFENDER_RW, GRAPH_RO; GRAPH_RW not loaded)")}
    assert [x[0] for x in rows[0].required if x[2]] == sorted(SIX)       # OQ-4: the row stays missing
    _clean(rows)


async def test_happy_path_makes_no_sibling_acquire(fb, net):
    _, calls, apps = net
    fb[C_RO] = SIX
    rows = await _dro(_graph_env("GRAPH_RO", "GRAPH_RW"))
    assert rows and {r.status for r in rows} == {"ok"}
    assert apps == [(T1, C_RO)] and {c[3] for c in calls} == {C_RO}


async def test_sibling_signin_respects_absent_spn_budget_and_semaphore(net, monkeypatch):
    _, _, apps = net
    env = _graph_env("GRAPH_RO", "GRAPH_RW")
    ask = ("DEFENDER_RO", "GRAPH_RO", "GRAPH_RW", "MAIL")
    run = hp._Run(sem=asyncio.Semaphore(1), deadline=time.monotonic() + 60)
    monkeypatch.setattr(sd, "is_absent", lambda c, t, path=None: c == C_GRW)
    await run.sem.acquire()                                         # the shared pool is full
    task = asyncio.ensure_future(hp._sibling_names(run, env, None, T1, hp.GRAPH_SCOPE, ask, "DEFENDER_RO"))
    await asyncio.sleep(0.05)
    assert not task.done() and apps == []                           # the sign-in waits for a slot
    run.sem.release()
    # own key never asked; absent SPN, a prefix with no pair: None; a held pair: its names
    assert await task == {"GRAPH_RO": frozenset(), "GRAPH_RW": None, "MAIL": None} and apps == [(T1, C_GRO)]
    spent = hp._Run(sem=asyncio.Semaphore(4), deadline=time.monotonic() - 1)       # budget exhausted: _NotRun -> None
    assert await hp._sibling_names(spent, env, None, T1, hp.GRAPH_SCOPE, ("GRAPH_RO",), "X") == {"GRAPH_RO": None}
    assert apps == [(T1, C_GRO)]


async def test_sibling_signins_hold_the_pool_of_four(fb, net, monkeypatch):
    _, _, apps = net
    state = {"n": 0, "max": 0}
    real = hp.acquire_token_async

    async def acq(app, scopes):
        state["n"] += 1
        state["max"] = max(state["max"], state["n"])
        try:
            await asyncio.sleep(0.02)
            return await real(app, scopes)
        finally:
            state["n"] -= 1

    monkeypatch.setattr(hp, "acquire_token_async", acq)
    tenants = [f"22222222-bbbb-4bbb-8bbb-00000000005{i}" for i in range(6)]
    rows = await _dro(_graph_env("GRAPH_RO", AZURE_TENANT_IDS=",".join(tenants)))
    assert len(rows) == 12 and 1 < state["max"] <= hp.PROBE_CONCURRENCY, state
    assert [a[1] for a in apps].count(C_GRO) == 6          # every tenant did sign in the sibling


async def test_one_sibling_signin_shared_by_defender_ro_and_defender_rw(fb, net, monkeypatch):
    _, _, apps = net
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows(*SIX, creds=("DEFENDER_RO", "DEFENDER_RW")))
    fb[C_GRO] = SIX
    rows = [r for r in await hp.run_probes(_graph_env("GRAPH_RO"), cfg=None, bundles=("ro", "rw"),
                                           products=["defender", "graph"]) if r.credential.startswith("DEFENDER")]
    assert {r.credential for r in rows} == {"DEFENDER_RO", "DEFENDER_RW"} and {r.status for r in rows} == {"ok"}
    assert sorted(apps) == sorted([(T1, C_RO), (T1, C_RW), (T1, C_GRO)])       # GRAPH_RO signed in ONCE


async def test_a_credentials_own_token_names_seed_the_sibling_memo(fb, net):
    _, _, apps = net
    fb[C_RW] = SIX
    run = hp._Run(sem=asyncio.Semaphore(4), deadline=time.monotonic() + 60)
    env = _graph_env()
    by = {s.prefix: s for s in hp.CREDENTIALS}
    await hp._check(by["DEFENDER_RW"], env, None, None, run)                 # signs in, holds all six on Graph
    rows = await hp._check(by["DEFENDER_RO"], env, None, None, run)          # DEFENDER_RW is its satisfier: read from memo
    assert {r.status for r in rows} == {"ok"} and apps.count((T1, C_RW)) == 1


async def test_lighthouse_tenant_gets_no_sibling_signin(fb, net):
    _, _, apps = net
    env = _graph_env("GRAPH_RO", AZURE_TENANT_IDS=f"{T1},{T2}", TENANT_ACCESS=f"{T2}=lighthouse@{T1}")
    rows = await _dro(env)
    assert {r.tenant_id: {x.status for x in rows if x.tenant_id == r.tenant_id} for r in rows}[T2] == {"skipped"}
    assert {a[0] for a in apps} == {T1} and apps.count((T1, C_GRO)) == 1 and apps.count((T1, C_RO)) == 1


async def test_sibling_signin_failure_never_changes_the_primary_verdict_except_the_suffix(fb, net, monkeypatch):
    from shared.auth import AuthError
    real = hp.acquire_token_async

    async def acq(app, scopes):
        if app.endswith(C_GRO):                                     # only the GRAPH_RO sibling fails
            raise AuthError("invalid_client: AADSTS7000222: canary-secret-not-real")
        return await real(app, scopes)

    monkeypatch.setattr(hp, "acquire_token_async", acq)
    rows = await _dro(_graph_env("GRAPH_RO"))
    assert {r.status for r in rows} == {"missing-access"}
    assert {re.sub(r" \(also checked [^)]*\)", "", r.detail) for r in rows} == {DRO_SHORT.format("")}
    assert all("also checked DEFENDER_RW; GRAPH_RO, GRAPH_RW not loaded" in r.detail for r in rows)
    _clean(rows)


async def test_per_platform_run_still_resolves_siblings(fb, net):
    _, _, apps = net
    fb[C_GRO] = SIX
    rows = await _dro(_graph_env("GRAPH_RO"), products=["graph"])
    assert [r.product for r in rows] == ["graph"] and rows[0].status == "ok" and apps.count((T1, C_GRO)) == 1


async def test_successful_read_overrides_a_claims_gap_for_the_permission_it_exercises(fb, net, monkeypatch):
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows("Organization.Read.All"))
    rows = await _dro(_graph_env(), products=["defender", "graph"])      # claims lack it; the Graph read answers 200
    assert {r.product for r in rows} == {"defender", "graph"} and {r.status for r in rows} == {"ok"}, \
        [r.detail for r in rows]
    assert {r.detail for r in rows} == {"read succeeded."}
    assert not [x for r in rows for x in r.required if x[0] == "Organization.Read.All" and x[2]]


@pytest.mark.parametrize("claims", [("Organization.Read.All",), ()])
async def test_403_read_is_refused_even_when_claims_hold_the_name(fb, net, monkeypatch, claims):
    by_key, _, _ = net
    by_key[T1] = 403
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows("Organization.Read.All"))
    fb[C_RO] = claims
    (row,) = [r for r in await _dro(_graph_env(), products=["graph"])]
    assert row.status == "missing-access" and LINE.match(row.detail), row.detail
    assert ("Organization.Read.All" in row.detail) == (not claims)         # held: the unnamed-denial wording
    assert ("access denied; the required permission cannot be named" in row.detail) == bool(claims)


async def test_read_exercises_is_a_label_only_unknown_platform_read_changes_nothing(fb, net, monkeypatch):
    assert hp.READ_EXERCISES == {"graph": ("Organization.Read.All",)}
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows("User.Read.All", "Organization.Read.All"))
    (row,) = await _dro(_graph_env(), products=("graph",))                   # the 200 read exercises Organization only
    assert row.status == "missing-access" and "User.Read.All" in row.detail and "Organization" not in row.detail
    monkeypatch.setattr(hp, "READ_EXERCISES", {"nonesuch": ("User.Read.All",)})
    (row,) = await _dro(_graph_env(), products=("graph",))                   # a label for an unknown read clears nothing
    assert row.status == "missing-access" and "IdentityRisk" not in row.detail
    assert [x[0] for x in row.required if x[2]] == ["Organization.Read.All", "User.Read.All"]


async def test_cancelling_the_run_mid_sibling_cancels_the_sibling_signin(fb, net, monkeypatch):
    """I-4 (vault lock): a cancelled run stops the sibling sign-ins it started; none is left pending or completes."""
    real = hp.acquire_token_async
    state = {"start": 0, "end": 0}

    async def acq(app, scopes):
        if app.endswith(C_GRO):                                     # only the GRAPH_RO sibling is slow
            state["start"] += 1
            await asyncio.sleep(0.3)
            state["end"] += 1
        return await real(app, scopes)

    monkeypatch.setattr(hp, "acquire_token_async", acq)
    run = asyncio.ensure_future(hp.run_probes(_graph_env("GRAPH_RO"), cfg=None, products=["defender", "graph"]))
    while not state["start"]:
        await asyncio.sleep(0.01)
    run.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run
    assert [t for t in asyncio.all_tasks() if t is not asyncio.current_task()] == []
    await asyncio.sleep(0.35)                                       # long enough for an orphan to finish
    assert state == {"start": 1, "end": 0}


async def test_one_of_two_sharers_cancelled_leaves_the_sibling_signin_to_the_other(net, monkeypatch):
    _, _, apps = net
    real = hp.acquire_token_async

    async def slow(app, scopes):
        await asyncio.sleep(0.1)
        return await real(app, scopes)

    monkeypatch.setattr(hp, "acquire_token_async", slow)
    run = hp._Run(sem=asyncio.Semaphore(4), deadline=time.monotonic() + 60)
    ask = (T1, hp.GRAPH_SCOPE, ("GRAPH_RO",), "DEFENDER_RO")
    first = asyncio.ensure_future(hp._sibling_names(run, _graph_env("GRAPH_RO"), None, *ask))
    second = asyncio.ensure_future(hp._sibling_names(run, _graph_env("GRAPH_RO"), None, *ask))
    await asyncio.sleep(0.03)
    first.cancel()
    assert await second == {"GRAPH_RO": frozenset()} and apps == [(T1, C_GRO)]
    assert first.cancelled()


async def test_claims_lacking_only_the_exercised_permission_make_zero_sibling_signins(fb, net, monkeypatch):
    _, _, apps = net
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows("Organization.Read.All"))
    rows = await _dro(_graph_env("GRAPH_RO", "GRAPH_RW"))           # the Graph read answers 200 before any sibling
    assert rows and {r.status for r in rows} == {"ok"} and apps == [(T1, C_RO)]


class _GraphAnswers(_Client):
    """The Graph organization read answers `graph`; every other read answers 200 (an int or an exception to raise)."""
    graph = 200

    async def get(self, url, headers=None):
        if url == hp.GRAPH_PROBE_URL:
            self.calls.append(("GET", url, None, headers["X-Test-App"]))
            if isinstance(self.graph, BaseException):
                raise self.graph
            return _Resp(self.graph, {"value": [{"displayName": BODY}]})
        return await super().get(url, headers=headers)


@pytest.mark.parametrize("answer,status", [(401, "error"), (403, "missing-access"), (500, "transient"),
                                           (hp._NotRun(), "transient")])
async def test_a_graph_read_that_did_not_succeed_clears_nothing(fb, net, monkeypatch, answer, status):
    by_key, calls, _ = net
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows("Organization.Read.All"))
    client = type("Client", (_GraphAnswers,), {"graph": answer})
    monkeypatch.setattr(hp, "make_client", lambda cfg: client(by_key, calls))
    rows = {r.product: r for r in await _dro(_graph_env())}
    assert rows["graph"].status == status and ("Organization.Read.All", "role", True) in rows["graph"].required
    if answer == 401:
        assert "token rejected" in rows["graph"].detail                    # never the success wording
    assert rows["defender"].status == "missing-access"                     # the 200 Defender read cannot clear it
    assert "Organization.Read.All" in rows["defender"].detail and ("Organization.Read.All", "role", True) in rows["defender"].required
    _clean(list(rows.values()))


async def test_an_rw_pair_in_an_ro_run_is_sign_in_only(fb, net):
    _, calls, apps = net
    rows = await _dro(_graph_env("GRAPH_RO", "GRAPH_RW"))                   # nothing holds the names: every sibling is read
    assert {r.status for r in rows} == {"missing-access"} and (T1, C_RW) in apps and (T1, C_GRW) in apps
    assert calls and {c[3] for c in calls} == {C_RO}                        # no request carries a sibling's token
    assert all(c[0] == "GET" and (c[1] in (hp.DEFENDER_PROBE_URL, hp.GRAPH_PROBE_URL) or "servicePrincipals(appId=" in c[1])
               for c in calls)


# --- W2 fail-back: probe rows and summaries carry `via` -------------------------------------------------

async def test_row_via_lists_each_held_enforced_permission_with_its_key(fb, net):
    fb[C_RO] = SIX[:2]
    rows = await _dro(_graph_env(), products=("defender",))
    assert rows and all(r.via == tuple((p, "DEFENDER_RO", GRAPH_AUD) for p in sorted(SIX[:2])) for r in rows), rows[0].via
    assert [x[0] for x in rows[0].required if x[2]] == sorted(SIX[2:])           # missing ones are not in via


async def test_via_for_a_sibling_names_the_sibling_key(fb, net):
    fb[C_RO], fb[C_GRO] = SIX[:1], SIX[1:]
    rows = await _dro(_graph_env("GRAPH_RO"))
    assert {r.status for r in rows} == {"ok"}
    assert rows[0].via == tuple((p, "DEFENDER_RO" if p == SIX[0] else "GRAPH_RO", GRAPH_AUD) for p in sorted(SIX))


async def test_credential_summary_via_is_unique_and_additive(fb, net):
    fb[C_RO] = SIX
    rows = await _dro(_graph_env(), products=("defender", "graph"))
    assert len(rows) == 2 and rows[0].via == rows[1].via
    s = hp.credential_summary([dataclasses.asdict(r) for r in rows])["DEFENDER_RO"]
    assert s["via"] == [{"permission": p, "key": "DEFENDER_RO", "audience": GRAPH_AUD,
                    "flow": "app"} for p in sorted(SIX)]
    assert {"bundle", "status", "missing", "unverified", "verified", "impact"} <= set(s)
    old = [dict(dataclasses.asdict(r), via=()) for r in rows]                     # a row without via still summarises
    assert hp.credential_summary([{k: v for k, v in o.items() if k != "via"} for o in old])["DEFENDER_RO"]["via"] == []


async def test_via_never_contains_token_or_claim_content(fb, net):
    fb[C_RO], fb[C_GRO] = SIX[:3], SIX[3:]
    rows = await _dro(_graph_env("GRAPH_RO"))
    blob = repr([dataclasses.asdict(r)["via"] for r in rows]) + repr(
        hp.credential_summary([dataclasses.asdict(r) for r in rows])["DEFENDER_RO"]["via"])
    assert rows[0].via and all(len(v) == 3 for v in rows[0].via)
    for secret in (TOKEN, "canary-secret", C_RO, C_GRO, T1):
        assert secret not in blob


# --- W2 fail-back: a Defender 403 names its candidates, still UNVERIFIED ---------------------------------

DEFENDER_403 = ("Defender alerts read with {} failed: access denied; the required permission cannot be named "
                "(UNVERIFIED), maybe Alert.Read.All or Alert.ReadWrite.All. Fix: grant the app its API permission")


async def _defender_403(net, monkeypatch, prefix, bundle):
    by_key, _, _ = net
    by_key[T1] = 403                                  # the Defender read answers 403 for this tenant
    monkeypatch.setattr(sm, "MANIFEST", (
        sm.ScopeRequirement("defender", DEF_AUD, "AdvancedQuery.Read.All", "role", "", True, "/x", (prefix,), ()),))
    return [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["defender"], bundles=(bundle,))
            if r.credential == prefix]


async def test_defender_rw_403_names_the_alert_candidates_and_stays_unverified(net, monkeypatch):
    assert hp.READ_NEEDS == {"defender": ("Alert.Read.All", "Alert.ReadWrite.All")}
    rs = await _defender_403(net, monkeypatch, "DEFENDER_RW", "rw")
    assert [r.status for r in rs] == ["missing-access"] and rs[0].detail == DEFENDER_403.format("DEFENDER_RW")
    assert "cannot be named (UNVERIFIED)" in rs[0].detail                  # the candidates are a hint, not a verdict


@pytest.mark.parametrize("prefix,bundle", [("DEFENDER_RW", "rw"), ("DEFENDER_RO", "ro")])
async def test_defender_403_line_matches_LINE_and_is_at_most_200_chars(net, monkeypatch, prefix, bundle):
    (r,) = await _defender_403(net, monkeypatch, prefix, bundle)
    assert LINE.match(r.detail) and len(r.detail) == 197 == len(hp._clip(r.detail)), (len(r.detail), r.detail)


@pytest.mark.parametrize("prefix,bundle", [("DEFENDER_RW", "rw"), ("DEFENDER_RO", "ro")])
async def test_defender_403_is_not_a_missing_verdict_for_unverified_names(net, monkeypatch, prefix, bundle):
    rs = await _defender_403(net, monkeypatch, prefix, bundle)
    row = dataclasses.asdict(rs[0])
    assert not [x for x in row["required"] if x[2] and x[0] in hp.READ_NEEDS["defender"]]    # a candidate is never required
    summ = hp.credential_summary([row])[prefix]
    assert summ["missing"] == [] and "Alert.Read.All" not in summ["missing"] + summ["unverified"]


# --- via is () on error/skipped rows, stamped without reads, and unioned across tenants -----------------

def _tenant_signin(monkeypatch, fail_tenant):
    from shared.auth import AuthError

    async def token(app, scopes):
        if app.split("|")[0] == fail_tenant:
            raise AuthError("invalid_client: AADSTS7000215: canary-secret-not-real")
        return f"{TOKEN}:{app}"

    monkeypatch.setattr(hp, "acquire_token_async", token)


async def test_via_is_empty_on_an_error_row_while_the_other_tenant_carries_it(fb, net, monkeypatch):
    fb[C_RO] = SIX
    _tenant_signin(monkeypatch, T2)
    rows = await _dro(_graph_env(AZURE_TENANT_IDS=f"{T1},{T2}"), products=("defender",))
    by = {r.tenant_id: r for r in rows}
    assert by[T2].status == "auth_error" and by[T2].via == () and len(by[T1].via) == len(SIX)


async def test_via_is_empty_on_a_skipped_row_while_the_other_tenant_carries_it(fb, net, monkeypatch):
    fb[C_RO] = SIX
    monkeypatch.setattr(sd, "is_absent", lambda c, t, path=None: t == T2)      # T2 is a recorded negative
    rows = await _dro(_graph_env(AZURE_TENANT_IDS=f"{T1},{T2}"), products=("defender",))
    by = {r.tenant_id: r for r in rows}
    assert by[T2].status == "skipped" and by[T2].via == () and len(by[T1].via) == len(SIX)


async def test_via_is_stamped_when_the_credential_has_no_reads(fb, net, monkeypatch):
    fb[C_RO] = SIX
    monkeypatch.setattr(hp, "CREDENTIALS", tuple(dataclasses.replace(s, reads=()) if s.prefix == "DEFENDER_RO" else s
                                                 for s in hp.CREDENTIALS))
    rows = await _dro(_graph_env(), products=("defender",))
    assert [r.status for r in rows] == ["ok"] and rows[0].via == tuple((p, "DEFENDER_RO", GRAPH_AUD) for p in sorted(SIX))


async def test_credential_summary_via_is_the_union_across_tenants(fb, net):
    fb[(T1, C_RO)], fb[(T2, C_RO)] = SIX[:2], SIX[2:]                           # each tenant's app holds a different part
    rows = await _dro(_graph_env(AZURE_TENANT_IDS=f"{T1},{T2}"), products=("defender",))
    assert len(rows) == 2 and rows[0].via != rows[1].via
    s = hp.credential_summary([dataclasses.asdict(r) for r in rows])["DEFENDER_RO"]
    assert {v["permission"] for v in s["via"]} == set(SIX)


@pytest.mark.parametrize("extra,keeps_candidates", [(0, True), (6, False), (400, False)])
def test_defender_403_trim_drops_candidates_first_and_never_the_fix_or_unverified(extra, keeps_candidates):
    spec = next(s for s in hp.CREDENTIALS if s.prefix == "DEFENDER_RW")
    what = "Defender alerts read with DEFENDER_RW" + "x" * extra
    line = hp._denied(spec, what, (), "defender")
    assert len(line) <= 200 and LINE.match(line), line
    assert "cannot be named (UNVERIFIED)" in line and line.endswith("Fix: grant the app its API permission")
    assert ("maybe Alert.Read.All" in line) is keeps_candidates
    if extra == 0:
        assert line == DEFENDER_403.format("DEFENDER_RW")


# --- A Sentinel 403 is "refused" (the live query is the arbiter), not "missing" -----------------------

SENT_403 = ("Sentinel read with SENTINEL_RO failed: HTTP 403, refused (Data.Read: {dr}; alone not shown enough) "
            "(probe UNVERIFIED). Fix: assign Log Analytics Reader or Log Analytics Data Reader on the workspace")
LA_ROLES = (("Log Analytics Reader", "rbac", False), ("Log Analytics Data Reader", "rbac", False))
_ONE_WS = {"SENTINEL_WORKSPACES": f"{T1}={W1}", "AZURE_TENANT_IDS": T1}


async def _refused(net, monkeypatch, claims=frozenset(), body=None):
    """One SENTINEL_RO workspace answering 403 (optional JSON body); the token carries `claims`."""
    import shared.token_claims as tc
    by_key, _, _ = net
    by_key[W1] = 403
    monkeypatch.setattr(tc, "permission_names", lambda tok: claims)
    if body is not None:
        orig = _Client._answer
        monkeypatch.setattr(_Client, "_answer", lambda self, key, payload: (
            _Resp(403, body) if orig(self, key, payload).status_code == 403 else orig(self, key, payload)))
    (r,) = [x for x in await hp.run_probes(_env(**_ONE_WS), cfg=None, products=["sentinel"])
            if x.credential == "SENTINEL_RO"]
    return r


async def _http_403(claims, body):
    """_http straight, for the claims the sign-in path never lets through (None = unreadable)."""
    async def fetch():
        return _Resp(403, body)
    spec = next(s for s in hp.CREDENTIALS if s.prefix == "SENTINEL_RO")
    run = hp._Run(sem=asyncio.Semaphore(1), deadline=time.monotonic() + 60)
    return await hp._http(spec, "sentinel", "POST", hp.LA_QUERY_URL.format(workspace_id=W1), TOKEN, None, T1, W1,
                          {}, (), run, fetch=fetch(), claims=claims)


async def test_403_with_data_read_claim_says_refused_names_both_roles_and_never_missing_reader(net, monkeypatch):
    r = await _refused(net, monkeypatch, frozenset({"Data.Read"}))
    assert r.detail == SENT_403.format(dr="yes")
    assert "refused" in r.detail and "missing" not in r.detail and "Log Analytics Reader or Log Analytics Data" in r.detail


async def test_403_without_the_claim_says_data_read_no(net, monkeypatch):
    r = await _refused(net, monkeypatch, frozenset({"Other.Read"}))
    assert r.detail == SENT_403.format(dr="no")


async def test_403_with_unreadable_claims_says_unknown():
    r = await _http_403(None, {})                                  # claims=None must not crash
    assert r.detail == SENT_403.format(dr="unknown") and r.status == "not-checkable"


async def test_403_status_is_not_checkable_not_missing_access(net, monkeypatch):
    r = await _refused(net, monkeypatch)
    assert r.status == "not-checkable" and r.verified is False and r.status != "missing-access"


@pytest.mark.parametrize("sent,kept", [("InsufficientAccessError", "InsufficientAccessError"),
                                       ("AuthorizationFailedError", "AuthorizationFailedError"),
                                       ("WorkspaceNotFound", "WorkspaceNotFound"),
                                       ("insufficientaccesserror", ""), ("WORKSPACENOTFOUND", ""),
                                       ("SomethingElse", ""), pytest.param("X" * 5000, "", id="very-long"), (403, ""), (None, "")])
async def test_403_error_code_in_allowlist_is_stored_in_the_code_field_and_other_codes_are_dropped(
        net, monkeypatch, caplog, sent, kept):
    with caplog.at_level(logging.DEBUG):
        r = await _refused(net, monkeypatch, body={"error": {"code": sent}})
    assert hp.LA_ERROR_CODES == ("InsufficientAccessError", "AuthorizationFailedError", "WorkspaceNotFound")
    assert r.code == kept and (not kept or kept not in r.detail)
    assert (f"sentinel 403 error.code={kept}" in caplog.text) is bool(kept)
    if not kept and isinstance(sent, str):
        assert sent not in caplog.text and sent not in repr(dataclasses.asdict(r))


async def test_403_body_message_never_reaches_the_line_or_the_code_field(net, monkeypatch, caplog):
    body = {"error": {"code": "InsufficientAccessError", "message": "canary-message-text",
                      "details": [{"message": "canary-detail"}]}, "other": "canary-other"}
    with caplog.at_level(logging.DEBUG):
        r = await _refused(net, monkeypatch, body=body)
    assert r.code == "InsufficientAccessError"
    shown = repr(dataclasses.asdict(r)) + caplog.text
    assert not [c for c in ("canary-message-text", "canary-detail", "canary-other", BODY) if c in shown]


@pytest.mark.parametrize("claims,dr,size", [(frozenset({"Data.Read"}), "yes", 196), (frozenset(), "no", 195),
                                            (None, "unknown", 200)])
async def test_sentinel_403_line_matches_LINE_is_at_most_200_chars_and_keeps_the_marker(net, monkeypatch, claims, dr,
                                                                                         size):
    r = await (_http_403(None, {}) if claims is None else _refused(net, monkeypatch, claims))
    assert r.detail == SENT_403.format(dr=dr) and len(r.detail) == size <= 200
    assert LINE.match(r.detail) and "(probe UNVERIFIED)" in r.detail


async def test_sentinel_403_summary_missing_is_empty_and_alternatives_are_unverified(net, monkeypatch):
    r = await _refused(net, monkeypatch)
    assert r.required == LA_ROLES
    s = hp.credential_summary([dataclasses.asdict(r)])["SENTINEL_RO"]
    assert s["missing"] == [] and s["unverified"] == ["Log Analytics Data Reader", "Log Analytics Reader"]


async def test_observed_403_is_refused_even_when_the_claims_hold_data_read(net, monkeypatch):
    r = await _refused(net, monkeypatch, frozenset({"Data.Read", "Log Analytics Reader"}))   # names never override a call
    assert r.status == "not-checkable" and "refused" in r.detail and "Data.Read: yes" in r.detail


# --- A Sentinel 200 names the path that satisfied it; a skipped workspace row carries no probe marker --

SENT_200 = "read succeeded via the workspace query; token Data.Read: {dr} (probe UNVERIFIED)."
_SENT_200_DR = {"yes": "", "no": ", access likely from the Azure RBAC role"}


def _sent_200(dr):
    return ("read succeeded via the workspace query; token Data.Read: " + dr
            + _SENT_200_DR.get(dr, "") + " (probe UNVERIFIED).")


async def _http_200(claims):
    """_http straight with a 200, for the claims the sign-in path never lets through (None = unreadable)."""
    async def fetch():
        return _Resp(200, {})
    spec = next(s for s in hp.CREDENTIALS if s.prefix == "SENTINEL_RO")
    run = hp._Run(sem=asyncio.Semaphore(1), deadline=time.monotonic() + 60)
    return await hp._http(spec, "sentinel", "POST", hp.LA_QUERY_URL.format(workspace_id=W1), TOKEN, None, T1, W1,
                          {}, (), run, fetch=fetch(), claims=claims)


async def _ok_with(net, monkeypatch, claims):
    import shared.token_claims as tc
    monkeypatch.setattr(tc, "permission_names", lambda tok: claims)
    (r,) = [x for x in await hp.run_probes(_env(**_ONE_WS), cfg=None, products=["sentinel"])
            if x.credential == "SENTINEL_RO"]
    return r


async def test_200_with_data_read_names_the_api_permission_path(net, monkeypatch):
    r = await _ok_with(net, monkeypatch, frozenset({"Data.Read"}))
    assert r.status == "ok" and r.detail == _sent_200("yes") and len(r.detail) == 80 and r.verified is False


async def test_200_without_it_names_the_rbac_path_and_is_never_missing(net, monkeypatch):
    r = await _ok_with(net, monkeypatch, frozenset())
    assert r.status == "ok" and r.status != "missing-access"
    assert r.detail == _sent_200("no") and len(r.detail) == 119 and r.verified is False


async def test_200_with_unreadable_claims_says_unknown():
    r = await _http_200(None)                                      # claims=None must not crash
    assert r.status == "ok" and r.detail == _sent_200("unknown") and len(r.detail) == 84 and r.verified is False


async def test_skipped_workspace_row_has_no_probe_unverified_suffix_and_is_still_unverified(net):
    rs = await hp.run_probes(_env(SENTINEL_WORKSPACES=f"{T1}={W1}", AZURE_TENANT_IDS=f"{T1},{T2}"), cfg=None,
                             products=["sentinel"])
    (sk,) = [r for r in rs if r.status == "skipped" and r.credential == "SENTINEL_RO"]
    assert sk.verified is False and "probe UNVERIFIED" not in sk.detail and LINE.match(sk.detail)


@pytest.mark.parametrize("claims", [frozenset(), frozenset({"Other.Read"}), None])
async def test_observed_200_is_ok_even_when_the_claims_hold_no_listed_role_or_cannot_be_read(net, monkeypatch, claims):
    r = await (_http_200(None) if claims is None else _ok_with(net, monkeypatch, claims))
    assert r.status == "ok" and "Data.Read" in r.detail


# ── The probe signs in app-only, so MAIL's delegated alternative is "not tested", never "missing" ──

_REAL_MANIFEST = sm.MANIFEST            # taken at import, before the autouse fixture empties it
C_MAIL = "11111111-aaaa-4aaa-8aaa-00000000000c"
MAIL_SPEC = hp.CredentialSpec("MAIL", "ro", "entra", "write", "mail", "Mail sender app", (hp.GRAPH_SCOPE,), ())
NO_ROLES_LINE = ("Mail sender app (MAIL): no application permission granted (its token has no roles); app-only send "
                 "unavailable. Fix: only if app-only sending is wanted, add application Mail.Send with admin consent")


def _lacks_line(perm):
    """The whole not-tested line for a token that holds some roles but not `perm`: never clipped (the operator rule)."""
    return (f"Mail sender app (MAIL): application {perm} not granted (its token lacks it); app-only use unavailable. "
            f"Fix: only if app-only use is wanted, add application {perm} with admin consent")


@pytest.fixture()
def mail(net, monkeypatch):
    """MAIL and DEFENDER_RO (both from the real manifest) side by side; claims come from the returned table."""
    import shared.token_claims as tc
    held: dict = {}
    dro = dataclasses.replace(SPECS[1], audiences=(DEF_AUD + "/.default", hp.GRAPH_SCOPE))
    monkeypatch.setattr(hp, "CREDENTIALS", (dro, MAIL_SPEC))
    monkeypatch.setattr(tc, "permission_names", lambda tok: frozenset(held.get(tok.split(":")[1].split("|")[1], ())))
    monkeypatch.setattr(sm, "MANIFEST", _REAL_MANIFEST)
    return held


async def _mail(held_names, products=("mail",)):
    env = _env(AZURE_TENANT_IDS=T1, MAIL_CLIENT_ID=C_MAIL, MAIL_CLIENT_SECRET="canary-secret-not-real")
    return [r for r in await hp.run_probes(env, cfg=None, products=list(products)) if r.credential == "MAIL"]


async def test_mail_client_credentials_token_with_no_roles_is_skipped_not_missing_and_has_no_email_impact(mail):
    (r,) = await _mail(())
    assert r.status == "skipped" and r.detail == NO_ROLES_LINE and r.impact == ""
    assert r.required and not any(v for (_n, _k, v) in r.required) and r.verified is True
    _clean([r])


async def test_mail_token_with_both_roles_is_ok(mail):
    mail[C_MAIL] = ("Mail.Send", "Mail.ReadWrite")
    (r,) = await _mail(())
    assert r.status == "ok" and "no application permission" not in r.detail


async def test_mail_token_with_only_mail_send_is_ok_and_never_mentions_mail_readwrite(mail):
    """Mail.ReadWrite is optional (operator rule): Mail.Send alone is green and the missing name shows nowhere."""
    mail[C_MAIL] = ("Mail.Send",)
    (r,) = await _mail(())
    assert r.status == "ok" and "Mail.ReadWrite" not in r.detail
    assert not any(x[0] == "Mail.ReadWrite" for x in r.required)


async def test_mail_send_only_summary_carries_untested_pair_and_app_flow_from_the_probe(mail):
    """untested comes from untested_for (literal expectation), never the unenforced candidates in `unverified`;
    Mail.Send held by the app-only token is flow 'app'."""
    mail[C_MAIL] = ("Mail.Send",)
    (r,) = await _mail(())
    s = hp.credential_summary([dataclasses.asdict(r)])["MAIL"]
    assert s["status"] == "ok"
    assert s["untested"] == [] and "Mail.ReadWrite" not in s["unverified"]
    assert {"Mail.Send.Shared", "Mail.ReadWrite.Shared", "User.Read", "Files.ReadWrite.All",
            "Sites.Selected"} <= set(s["unverified"]), "the candidates stay in unverified, only there"
    assert [v["flow"] for v in s["via"] if v["permission"] == "Mail.Send"] == ["app"]


def test_mixed_ok_and_skipped_defender_summary_has_no_untested():
    ok = {"credential": "DEFENDER_RO", "bundle": "ro", "product": "defender", "app_name": "a", "app_name_source": "entra",
          "status": "ok", "detail": "x", "required": [["AdvancedQuery.Read.All", "role", False]], "via": [],
          "verified": True}
    skip = dict(ok, status="skipped", required=[], detail="reached through Lighthouse")
    s = hp.credential_summary([ok, skip])["DEFENDER_RO"]
    assert s["untested"] == [] and s["status"] == "skipped"


async def test_defender_ro_missing_graph_roles_is_still_missing(mail):
    rows = [r for r in await hp.run_probes(_env(AZURE_TENANT_IDS=T1), cfg=None, products=["graph"])
            if r.credential == "DEFENDER_RO"]
    (r,) = rows
    assert r.status == "missing-access" and "IdentityRiskEvent.Read.All" in r.detail and [x for x in r.required if x[2]]
    _clean([r])


def test_scp_kind_fix_text_says_delegated():
    line = hp._missing_line(MAIL_SPEC, [("Mail.Send", "scp")])
    assert line.endswith("Fix: grant the delegated permission with admin consent.") and LINE.match(line)


def test_role_fix_text_says_application():
    line = hp._missing_line(MAIL_SPEC, [("Mail.Send", "role")])
    assert line.endswith("Fix: grant the application permission with admin consent.") and LINE.match(line)
    both = hp._missing_line(MAIL_SPEC, [("A", "role"), ("B", "scp")])
    assert "grant the application permission" in both and "grant the delegated permission" in both and len(both) <= 200


@pytest.mark.parametrize("roles", [(), ("Mail.ReadWrite",), ("Files.Read.All",)])
async def test_verified_scp_name_from_an_app_token_never_appears_in_required_as_verified(mail, roles):
    mail[C_MAIL] = roles
    (r,) = await _mail(())
    assert not [x for x in r.required if x[1] == "scp" and x[2]], r.required
    assert ("Mail.Send", "scp", False) in r.required            # the unseen delegated twin is carried, unverified
    assert r.status == "skipped"                                # never missing, and never ok without Mail.Send


async def test_mail_token_with_only_mail_readwrite_never_reads_ok(mail):
    mail[C_MAIL] = ("Mail.ReadWrite",)
    (r,) = await _mail(())
    assert r.status == "skipped" and r.status != "ok" and r.detail == _lacks_line("Mail.Send")
    assert LINE.match(r.detail) and len(r.detail) <= 200 and r.detail.endswith("admin consent")


async def test_existing_line_regex_and_200_char_bound_hold(mail):
    (r,) = await _mail(())
    assert LINE.match(r.detail) and len(r.detail) <= 200 and "\n" not in r.detail
    assert not any(s in r.detail for s in (T1, C_MAIL, TOKEN, "canary-secret"))
    mail[C_MAIL] = ("Files.Read.All",)            # roles held, none of them the ones needed: still a one-line, bounded text
    (r,) = await _mail(())
    assert r.status == "skipped" and LINE.match(r.detail) and len(r.detail) <= 200 and r.detail == _lacks_line("Mail.Send")


async def test_not_tested_lines_are_whole_never_clipped(mail):
    """Zero roles and ReadWrite-only (names Mail.Send): each line is bounded, one
    line, and ends with its Fix intact. A clipped line (ending in an ellipsis, losing 'consent') fails."""
    for roles, expected in (((), NO_ROLES_LINE), (("Mail.ReadWrite",), _lacks_line("Mail.Send"))):
        mail[C_MAIL] = roles
        (r,) = await _mail(())
        assert r.detail == expected and len(r.detail) <= 200 and LINE.match(r.detail), (roles, len(r.detail))
        assert r.detail.endswith("admin consent") and "…" not in r.detail


# ── The signed-in user's cached token, audience by audience, silent and guarded ─────────────────────

import base64
import json as _json

import msal

import shared.auth as _auth
from shared.platform import user_probes as up

_REAL_READERS = (_auth.has_cached_account, _auth.cached_usernames, _auth.recorded_forge_username)   # before any patch

USER = "analyst@example.test"
C_PUB = "44444444-dddd-4ddd-8ddd-000000000001"
UPN_LEAK, GUID_LEAK = "leaky.user@example.test", "99999999-eeee-4eee-8eee-000000000009"
GRAPH_DEFAULT = "https://graph.microsoft.com/.default"
ARM = "https://management.azure.com/.default"
UNCONFIGURED = "not tested: the FORGE sign-in app is not configured. Fix: set AZURE_CLIENT_ID and AZURE_TENANT_ID"
NO_CACHE = "not tested: no cached sign-in for the signed-in user. Fix: sign in to FORGE"
AMBIGUOUS = "not tested: more than one cached sign-in and none recorded. Fix: sign in to FORGE"


def _jwt(scp="") -> str:
    seg = base64.urlsafe_b64encode(_json.dumps({"scp": scp}).encode()).decode().rstrip("=")
    return f"h.{seg}.s"


def _err(code, error="invalid_grant") -> dict:
    return {"error": error, "error_description": f"AADSTS{code}: boom for {UPN_LEAK} tenant {GUID_LEAK} Trace ID: x"}


class _UserApp:
    """Fake MSAL public app. Only acquire_token_silent_with_error is allowed; any other entry point is recorded."""

    def __init__(self, accounts, answers):
        self.accounts, self.answers, self.calls, self.forbidden = accounts, answers, [], []

    def get_accounts(self):
        return self.accounts

    def acquire_token_silent_with_error(self, scopes, account=None, **kw):
        self.calls.append((tuple(scopes), account))
        return self.answers.get(scopes[0], {"access_token": _jwt("User.Read")})

    def __getattr__(self, name):    # acquire_token_silent, interactive, device-code, password, refresh: all forbidden
        if name.startswith(("acquire_token", "initiate_device", "get_authorization")):
            return lambda *a, **k: self.forbidden.append(name)
        raise AttributeError(name)


_REAL_GRANTS = getattr(hp, "_observe_app_grants", None)    # captured before any patch


async def _no_grants(*_a, **_k) -> list:
    return []


@pytest.fixture()
def user_net(monkeypatch, net):
    """Signed-in user with one cached account, a Graph + ARM audience, MAIL scp rows; counts every MSAL app built."""
    ns = type("NS", (), {})()
    ns.built, ns.answers = [], {}
    ns.app = _UserApp([{"username": USER, "home_account_id": "h"}], ns.answers)
    mk = lambda perm, kind, cred, opt=False: sm.ScopeRequirement("graph", "https://graph.microsoft.com", perm, kind, "",
                                                                 True, "t", (cred,), (), optional=opt)
    monkeypatch.setattr(sm, "MANIFEST", (mk("Mail.Send", "scp", "MAIL"), mk("Mail.ReadWrite", "scp", "MAIL", True),
                                         mk("Mail.Send", "role", "MAIL"), mk("User.Read", "scp", "GRAPH_RO")))
    monkeypatch.setattr(hp, "CREDENTIALS", (
        hp.CredentialSpec("GRAPH_RO", "ro", "entra", "read", "graph", "Graph read app", (GRAPH_DEFAULT,), ()),
        hp.CredentialSpec("DEFENDER_RW", "rw", "entra", "write", "defender", "Defender write app", (ARM,), ())))
    monkeypatch.setattr(_auth, "has_cached_account", lambda: True)
    monkeypatch.setattr(_auth, "cached_usernames", lambda: [USER])
    monkeypatch.setattr(_auth, "recorded_forge_username", lambda: USER)
    monkeypatch.setattr(_auth, "get_public_app", lambda t, c, cfg: ns.built.append((t, c)) or ns.app)
    import shared.token_claims as tc      # `net` blanks the claim reader; these tokens are real (unsigned) JWTs
    monkeypatch.setattr(tc, "permission_names", lambda tok: frozenset((tc._payload(tok) or {}).get("scp", "").split()))
    ns.env = _env(AZURE_TENANT_ID=T1, AZURE_CLIENT_ID=C_PUB)
    ns.calls = net[1]
    monkeypatch.setattr(hp, "_observe_app_grants", _no_grants)   # grant rows are tested through `grants_net` only

    async def run(env=None):    # the registry's own "unavailable" platform row is not a user row
        rows = await hp.run_probes(ns.env if env is None else env, cfg=None, bundles=("user",))
        return [r for r in rows if r.credential == "SIGNED_IN_USER"]
    ns.run = run
    return ns


def _no_msal_at_all(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("an MSAL app, acquire or HTTP call was made")
    monkeypatch.setattr(_auth, "get_public_app", boom)
    monkeypatch.setattr(msal, "PublicClientApplication", boom)
    monkeypatch.setattr(hp, "make_client", boom)
    monkeypatch.setattr(httpx.Client, "send", boom)
    monkeypatch.setattr(httpx.AsyncClient, "send", boom)


async def test_no_cached_account_constructs_no_msal_app_and_makes_no_network_call(user_net, monkeypatch):
    monkeypatch.setattr(_auth, "has_cached_account", lambda: False)
    _no_msal_at_all(monkeypatch)
    rows = await user_net.run()
    assert len(rows) == 2 and {r.status for r in rows} == {"skipped"}
    assert {r.detail for r in rows} == {NO_CACHE} and user_net.calls == []     # the guard's reason, VERBATIM


async def test_unconfigured_sign_in_app_constructs_no_msal_app(user_net, monkeypatch):
    _no_msal_at_all(monkeypatch)
    rows = await user_net.run(_env())
    assert {r.status for r in rows} == {"skipped"} and {r.detail for r in rows} == {UNCONFIGURED}
    assert {r.credential for r in rows} == {"SIGNED_IN_USER"} and {r.bundle for r in rows} == {"user"}


async def test_two_cached_accounts_and_no_recorded_user_is_not_tested_never_accounts_zero(user_net, monkeypatch):
    monkeypatch.setattr(_auth, "cached_usernames", lambda: [USER, "other@example.test"])
    monkeypatch.setattr(_auth, "recorded_forge_username", lambda: None)
    _no_msal_at_all(monkeypatch)
    rows = await user_net.run()
    assert {r.status for r in rows} == {"skipped"} and {r.detail for r in rows} == {AMBIGUOUS}
    user_net.app.accounts[:] = [{"username": "other@example.test"}, {"username": USER}]   # accounts[0] must not be used
    monkeypatch.setattr(_auth, "recorded_forge_username", lambda: USER)
    monkeypatch.setattr(_auth, "get_public_app", lambda t, c, cfg: user_net.app)
    monkeypatch.setattr(msal, "PublicClientApplication", lambda *a, **k: None)
    await user_net.run()
    assert {a["username"] for _s, a in user_net.app.calls} == {USER}


async def test_user_rows_have_credential_signed_in_user_bundle_user_and_the_app_label(user_net):
    rows = await user_net.run()
    assert [r.status for r in rows] == ["ok"] * 3        # Graph .default, ARM, and the O365 names row
    for r in rows:
        assert (r.product, r.credential, r.bundle, r.tenant_id, r.verified) == ("signed_in_user", "SIGNED_IN_USER",
                                                                               "user", T1, True)
        assert r.app_name == _auth.app_display_label(C_PUB) and r.app_name_source == "configured label"
        assert LINE.match(r.detail) or r.status == "ok"
    assert user_net.built == [(T1, C_PUB)] and user_net.app.forbidden == [] and user_net.calls == []
    assert rows[-1].detail.startswith("Microsoft Graph (O365 delegated scopes) via signed-in user (")


async def test_success_row_via_lists_decoded_names_and_the_requested_name(user_net):
    user_net.answers[GRAPH_DEFAULT] = {"access_token": _jwt("User.Read Mail.Send")}
    user_net.answers["Mail.ReadWrite"] = {"access_token": _jwt("")}     # observed success; the scp lacks the name
    rows = await user_net.run()
    graph, arm, o365 = rows
    aud = "https://graph.microsoft.com"
    assert set(graph.via) == {("User.Read", "SIGNED_IN_USER", aud), ("Mail.Send", "SIGNED_IN_USER", aud)}
    assert {v[0] for v in o365.via} == {"User.Read", "Mail.Send", "Mail.ReadWrite"} and o365.required == ()
    assert arm.via == (("User.Read", "SIGNED_IN_USER", "https://management.azure.com"),)


async def test_graph_per_name_attempts_use_the_manifest_scp_names_as_labels_only(user_net, monkeypatch):
    await user_net.run()
    scopes = [s[0] for s, _a in user_net.app.calls]
    assert scopes.count(GRAPH_DEFAULT) == 1 and scopes.count(ARM) == 1
    assert sorted(s for s in scopes if s not in (GRAPH_DEFAULT, ARM)) == ["Mail.ReadWrite", "Mail.Send"]   # MAIL scp rows only; calls run concurrently
    assert all(a["username"] == USER for _s, a in user_net.app.calls)
    user_net.app.calls.clear()
    monkeypatch.setattr(sm, "MANIFEST", ())
    rows = await user_net.run()
    assert [s[0] for s, _a in user_net.app.calls].count("Mail.Send") == 0 and len(rows) == 2    # no names: no O365 row


async def test_default_failure_skips_the_per_name_attempts_and_marks_them_not_tested(user_net):
    user_net.answers[GRAPH_DEFAULT] = _err(70043)
    graph, arm, o365 = await user_net.run()
    scopes = [s[0] for s, _a in user_net.app.calls]
    assert "Mail.Send" not in scopes and "Mail.ReadWrite" not in scopes and graph.status == "auth_error"
    assert o365.status == "skipped" and set(o365.untested) == {("Mail.Send", "scp")}
    assert o365.detail.startswith("not tested:") and "sign in to FORGE again" in o365.detail
    assert LINE.match(o365.detail) and o365.required == () and o365.via == ()


async def test_skipped_user_card_never_lists_the_optional_mail_readwrite(user_net):
    from shared import health_view as hv
    user_net.answers[GRAPH_DEFAULT] = _err(70043)
    rows = await user_net.run()
    summary = hp.credential_summary([dataclasses.asdict(r) for r in rows])
    run = {"ran": True, "trigger": "manual-all", "at": "t", "results": [dataclasses.asdict(r) for r in rows],
           "credentials": summary, "tiers": {}}
    card = next(c for c in hv.build_view([], [], run, sm.MANIFEST)["credentials"] if c["credential"] == "SIGNED_IN_USER")
    assert ("Mail.Send", "scp") in {(u["permission"], u["kind"]) for u in summary["SIGNED_IN_USER"]["untested"]}
    for key in ("missing", "unverified", "untested"):
        assert "Mail.ReadWrite" not in _json.dumps(card[key]), key
        assert "Mail.ReadWrite" not in _json.dumps(summary["SIGNED_IN_USER"][key]), key


async def test_arm_70043_row_is_auth_error_has_no_required_and_never_says_missing(user_net):
    user_net.answers[ARM] = _err(70043)
    rows = await user_net.run()
    (arm,) = [r for r in rows if "Azure Resource Manager" in r.detail]
    assert arm.status == "auth_error" and arm.required == () and arm.via == ()
    assert "missing" not in arm.detail.lower() and "consent" not in arm.detail.lower() and LINE.match(arm.detail)
    assert not any(s in r.detail + str(r.required) for r in rows for s in (UPN_LEAK, GUID_LEAK, "Trace ID", "boom"))


async def test_interaction_required_row_is_auth_error_needs_interactive_and_never_consent(user_net):
    user_net.answers[ARM] = _err(50076, "interaction_required")
    rows = await user_net.run()
    (arm,) = [r for r in rows if "Azure Resource Manager" in r.detail]
    assert arm.status == "auth_error" and arm.required == () and "interactive" in arm.detail
    assert "consent" not in arm.detail.lower() and "missing" not in arm.detail.lower() and LINE.match(arm.detail)


async def test_not_consented_name_is_missing_access_with_an_observed_required(user_net):
    user_net.answers["Mail.Send"] = _err(65001)
    o365 = (await user_net.run())[-1]
    assert o365.status == "missing-access" and o365.required == (("Mail.Send", "scp", True),)
    assert o365.detail.startswith("not consented: Mail.Send on ") and "User.Read" in {v[0] for v in o365.via}


async def test_optional_mail_readwrite_refused_is_ok_silent_and_never_held(user_net):
    user_net.answers["Mail.ReadWrite"] = _err(65001)
    o365 = (await user_net.run())[-1]
    assert o365.status == "ok" and o365.required == () and "Mail.ReadWrite" not in o365.detail
    assert "Mail.ReadWrite" not in {v[0] for v in o365.via}


async def test_optional_mail_readwrite_not_run_is_not_a_transient(user_net, monkeypatch):
    real = hp._silent

    async def silent(run, app, acct, scope, requested=""):
        return None if requested == "Mail.ReadWrite" else await real(run, app, acct, scope, requested)
    monkeypatch.setattr(hp, "_silent", silent)
    o365 = (await user_net.run())[-1]
    assert o365.status == "ok" and o365.required == () and "Mail.ReadWrite" not in o365.detail


async def test_required_name_not_run_is_still_transient(user_net, monkeypatch):
    real = hp._silent

    async def silent(run, app, acct, scope, requested=""):
        return None if requested == "Mail.Send" else await real(run, app, acct, scope, requested)
    monkeypatch.setattr(hp, "_silent", silent)
    assert (await user_net.run())[-1].status == "transient"


async def test_unclassified_error_and_a_raising_call_are_error_rows_without_raw_text(user_net, monkeypatch):
    user_net.answers[ARM] = _err(1234)

    real = user_net.app.acquire_token_silent_with_error

    def boom(scopes, account=None, **kw):
        if scopes[0] == GRAPH_DEFAULT:
            raise RuntimeError(f"secret {UPN_LEAK} {GUID_LEAK}")
        return real(scopes, account=account)
    monkeypatch.setattr(user_net.app, "acquire_token_silent_with_error", boom)
    rows = await user_net.run()
    assert [r.status for r in rows] == ["error", "error", "skipped"]      # Graph raised, ARM 1234, names not tested
    assert not any(s in r.detail for r in rows for s in (UPN_LEAK, GUID_LEAK, "RuntimeError", "secret"))


async def test_a_call_cut_short_by_the_run_budget_is_a_not_run_row_never_an_error(user_net, monkeypatch):
    monkeypatch.setattr(hp, "RUN_BUDGET_S", 0.0)
    rows = await user_net.run()
    assert rows and {r.status for r in rows} == {"transient"} and user_net.app.calls == []
    assert all("not run" in r.detail and LINE.match(r.detail) for r in rows)


async def test_user_rows_use_only_the_silent_call_and_never_touch_the_activity_log_or_token_claims(user_net, monkeypatch):
    import shared.token_claims as tc
    monkeypatch.setattr(tc, "observe", lambda *a, **k: (_ for _ in ()).throw(AssertionError("observe called")))
    await user_net.run()
    assert user_net.app.forbidden == [] and user_net.calls == []
    summary = hp.credential_summary([dataclasses.asdict(r) for r in await user_net.run()])
    assert set(summary) == {"SIGNED_IN_USER"} and summary["SIGNED_IN_USER"]["bundle"] == "user"


def test_user_is_a_known_bundle_and_the_default_run_does_not_include_it():
    assert "user" in hp.KNOWN_BUNDLES and up.USER_BUNDLE == "user"


async def test_a_stale_recorded_user_with_one_other_cached_account_makes_no_silent_call(user_net, monkeypatch):
    """The rule end to end with the REAL readers over the in-memory cache: the recorded user is gone from the cache,
    one OTHER user is cached: that user's tokens must never be reported as "the signed-in user"."""
    monkeypatch.setattr(_auth, "has_cached_account", _REAL_READERS[0])
    monkeypatch.setattr(_auth, "cached_usernames", _REAL_READERS[1])
    monkeypatch.setattr(_auth, "recorded_forge_username", _REAL_READERS[2])
    monkeypatch.setattr(_auth, "_FORGE_USER", None)
    cache = msal.SerializableTokenCache()
    acct = {"home_account_id": "o.t", "environment": "login.microsoftonline.com", "realm": "t",
            "local_account_id": "o", "username": "other@example.test", "authority_type": "MSSTS"}
    cache.modify(msal.TokenCache.CredentialType.ACCOUNT, acct, acct)
    monkeypatch.setattr(_auth, "_token_cache", cache)
    assert _auth.cached_usernames() == ["other@example.test"]
    _auth.record_forge_user("stale@example.test")
    rows = await user_net.run()
    assert user_net.app.calls == [] and user_net.built == []
    assert rows and {r.status for r in rows} == {"skipped"}
    user_net.app.accounts[:] = [acct]                       # nothing recorded and one cached: that account is the pick
    _auth.record_forge_user("")
    assert {r.status for r in await user_net.run()} == {"ok"}
    assert {a["username"] for _s, a in user_net.app.calls} == {"other@example.test"}


async def test_the_sign_in_app_is_the_one_api_pim_uses_not_the_defender_public_client(user_net):
    env = _env(AZURE_TENANT_ID=T1, AZURE_CLIENT_ID=C_PUB, DEFENDER_PUBLIC_CLIENT_ID=C_RO, DEFENDER_TENANT_ID=T2)
    await user_net.run(env)
    assert user_net.built == [(T1, C_PUB)]
    user_net.built.clear()
    rows = await user_net.run(_env(DEFENDER_PUBLIC_CLIENT_ID=C_RO, DEFENDER_TENANT_ID=T2))    # only the Defender keys set
    assert user_net.built == [] and {r.detail for r in rows} == {UNCONFIGURED}


async def test_the_tenant_shown_in_a_row_is_filtered_like_other_display_strings(user_net):
    rows = await user_net.run(_env(AZURE_TENANT_ID="bad\x1b[31m tenant\nx", AZURE_CLIENT_ID=C_PUB))
    assert rows and all("\x1b" not in (r.tenant_id or "") and "\n" not in (r.tenant_id or "") for r in rows)


# ── observed failure beats a claim ──

async def test_observed_failure_is_never_reported_held_because_claims_or_manifest_hold_the_name(user_net):
    user_net.answers[GRAPH_DEFAULT] = {"access_token": _jwt("User.Read Mail.Send")}   # the claims list Mail.Send
    user_net.answers["Mail.Send"] = _err(65001)                                       # but the explicit call is refused
    rows = await user_net.run()
    o365 = rows[-1]
    assert o365.status == "missing-access" and o365.required == (("Mail.Send", "scp", True),)
    assert "Mail.Send" not in {v[0] for v in o365.via}
    summary = hp.credential_summary([dataclasses.asdict(r) for r in rows])["SIGNED_IN_USER"]
    assert summary["missing"] == ["Mail.Send"] and summary["status"] == "missing-access"


# ── The safety rules (observed beats expected) for the signed-in user rows ─────────────

import os as _os
import shared.token_claims as _tc

_FORBIDDEN_ENTRY_POINTS = ("acquire_token_silent", "acquire_token_interactive", "initiate_device_flow",
                           "acquire_token_by_device_code")


class _TripwireApp(_UserApp):
    """Like _UserApp, but every forbidden entry point is a REAL method that records and raises AssertionError, so a
    swallowed raise inside the code under test still leaves a record (nothing is hidden by __getattr__)."""

    def __init__(self, accounts, answers):
        super().__init__(accounts, answers)
        for name in _FORBIDDEN_ENTRY_POINTS:
            setattr(self, name, self._trip(name))

    def _trip(self, name):
        def trip(*a, **k):
            self.forbidden.append(name)
            raise AssertionError(f"{name} must never be called by the signed-in user rows")
        return trip


def _trip_msal_class(monkeypatch, record):
    for name in _FORBIDDEN_ENTRY_POINTS:
        def trip(*a, _n=name, **k):
            record.append(_n)
            raise AssertionError(f"msal {_n} must never be called by the signed-in user rows")
        monkeypatch.setattr(msal.ClientApplication, name, trip, raising=False)
        monkeypatch.setattr(msal.PublicClientApplication, name, trip, raising=False)


async def test_only_silent_with_error_is_used_never_plain_silent_or_interactive(user_net, monkeypatch):
    seen = []
    _trip_msal_class(monkeypatch, seen)
    user_net.app = _TripwireApp(user_net.app.accounts, user_net.answers)
    rows = await user_net.run()
    assert seen == [] and user_net.app.forbidden == []
    assert [r.status for r in rows] == ["ok"] * 3 and user_net.app.calls       # silent_with_error ran, and only it
    assert len({s[0] for s, _a in user_net.app.calls}) == len(user_net.app.calls)


async def test_every_acquisition_goes_through_op_semaphore_and_budget(user_net, monkeypatch):
    state = type("S", (), {"inside": 0, "ops": 0, "run": None, "bad": []})()
    real_op = hp._op

    async def op(run, factory):
        state.run, state.ops = run, state.ops + 1

        async def wrapped():
            state.inside += 1
            try:
                return await factory()
            finally:
                state.inside -= 1
        return await real_op(run, wrapped)
    monkeypatch.setattr(hp, "_op", op)
    real_call = user_net.app.acquire_token_silent_with_error

    def watched(scopes, account=None, **kw):
        if state.inside < 1 or state.run.sem._value >= hp.PROBE_CONCURRENCY:    # not inside _op, or no slot held
            state.bad.append(scopes[0])
        if state.run.deadline <= time.monotonic():
            state.bad.append("past-deadline:" + scopes[0])
        return real_call(scopes, account=account)
    monkeypatch.setattr(user_net.app, "acquire_token_silent_with_error", watched)
    rows = await user_net.run()
    assert [r.status for r in rows] == ["ok"] * 3 and state.bad == []
    assert state.ops == 1 + len(user_net.app.calls) and len(user_net.app.calls) == 4     # the app build + each silent


async def test_budget_exhaustion_gives_not_run_rows_not_errors(user_net, monkeypatch):
    monkeypatch.setattr(hp, "RUN_BUDGET_S", 0.0)                         # cut before the app is even built
    rows = await user_net.run()
    assert rows and {r.status for r in rows} == {"transient"} and user_net.app.calls == [] and user_net.built == []
    assert all("not run" in r.detail and LINE.match(r.detail) and r.required == () and r.via == () for r in rows)


async def test_a_budget_cut_after_the_app_is_built_reaches_the_not_run_branch_of_silent(user_net, monkeypatch):
    """F4: the app build (first _op) succeeds, then the budget is gone: every silent call is _NotRun, not an error."""
    real_op = hp._op

    async def op(run, factory):
        out = await real_op(run, factory)
        run.deadline = time.monotonic() - 1.0                           # budget expires right after the build
        return out
    monkeypatch.setattr(hp, "_op", op)
    rows = await user_net.run()
    assert user_net.built == [(T1, C_PUB)] and user_net.app.calls == []     # the app exists, no acquisition ran
    assert rows and {r.status for r in rows} == {"transient"} and "error" not in {r.status for r in rows}
    assert all("not run" in r.detail and LINE.match(r.detail) and r.required == () for r in rows)


async def test_a_budget_cut_between_default_and_names_makes_a_not_run_names_row(user_net, monkeypatch):
    real_silent, n = hp._silent, []

    async def silent(run, app, acct, scope, requested=""):
        n.append(scope)
        if requested:                                                   # a per-name call: the budget is gone by now
            run.deadline = time.monotonic() - 1.0
        return await real_silent(run, app, acct, scope, requested)
    monkeypatch.setattr(hp, "_silent", silent)
    rows = await user_net.run()
    o365 = rows[-1]
    assert o365.status == "transient" and "not run" in o365.detail and o365.required == () and LINE.match(o365.detail)


async def test_user_probe_writes_nothing_to_the_activity_log(user_net, monkeypatch, caplog):
    import shared.audit as audit

    def boom(*a, **k):
        raise AssertionError("the signed-in user rows wrote an audit/activity event")
    monkeypatch.setattr(audit, "append_audit_event", boom)
    monkeypatch.setattr(audit, "append_audit_events", boom)
    _tc.clear()                                                        # earlier tests may have left observations
    before = _tc.snapshot_by_flow()
    caplog.set_level(logging.DEBUG)
    user_net.answers[ARM] = _err(70043)
    user_net.answers["Mail.ReadWrite"] = _err(65001)
    rows = await user_net.run()
    assert len(rows) == 3 and _tc.snapshot_by_flow() == before         # no token-claims observation recorded either
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert not [r for r in caplog.records if getattr(r, "ui_status", None)]       # nothing the activity ring admits
    assert not any(s in r.getMessage() for r in caplog.records for s in (UPN_LEAK, GUID_LEAK, "Trace ID"))


def _rich_jwt(canary: str) -> str:
    payload = {"scp": "User.Read", "upn": f"{canary}@example.test", "oid": canary, "tid": canary, "name": canary,
               "unique_name": canary}
    seg = base64.urlsafe_b64encode(_json.dumps(payload).encode()).decode().rstrip("=")
    return f"hdr.{seg}.{canary}SIG"


async def test_no_token_secret_or_claim_content_in_rows_or_summary(user_net):
    canary = "CANARYTOKEN7f3a"
    tok = _rich_jwt(canary)
    user_net.answers[GRAPH_DEFAULT] = {"access_token": tok, "refresh_token": canary + "REFRESH", "id_token": canary + "ID",
                                       "id_token_claims": {"preferred_username": canary + "@x.test"}}
    user_net.answers[ARM] = {"access_token": tok}
    user_net.answers["Mail.Send"] = {"access_token": tok}
    rows = await user_net.run()
    as_dicts = [dataclasses.asdict(r) for r in rows]
    summary = hp.credential_summary(as_dicts)
    blob = repr(rows) + _json.dumps(as_dicts, default=str) + _json.dumps(summary, default=str)
    assert canary not in blob and tok not in blob and USER not in blob
    assert all(len(r.detail) <= 200 and "\n" not in r.detail for r in rows) and [r.status for r in rows] == ["ok"] * 3


async def test_credential_summary_handles_the_signed_in_user_credential_with_empty_impact(user_net):
    ok = hp.credential_summary([dataclasses.asdict(r) for r in await user_net.run()])["SIGNED_IN_USER"]
    assert ok["status"] == "ok" and ok["impact"] == "" and ok["missing"] == [] and ok["bundle"] == "user"
    user_net.answers["Mail.Send"] = _err(65001)
    user_net.answers[ARM] = _err(70043)
    bad = hp.credential_summary([dataclasses.asdict(r) for r in await user_net.run()])["SIGNED_IN_USER"]
    assert bad["bundle"] == "user" and bad["status"] in ("missing-access", "auth_error")
    assert bad["missing"] == ["Mail.Send"] and isinstance(bad["impact"], str)     # no KeyError on a credential with no impact map
    assert all(v["key"] == "SIGNED_IN_USER" for v in bad["via"])


def test_no_identity_key_is_written():
    """Static: no assignment to AZURE_CLIENT_ID / AZURE_TENANT_ID in the user observation code (the env mapping is
    read only)."""
    keys = {"AZURE_CLIENT_ID", "AZURE_TENANT_ID"}
    root = Path(__file__).resolve().parents[1]
    hit = []
    for rel in ("shared/platform/user_probes.py", "shared/platform/health_probes.py"):
        tree = ast.parse((root / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                if isinstance(node.slice, ast.Constant) and node.slice.value in keys:
                    hit.append((rel, node.lineno))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in (
                    "setdefault", "update", "putenv", "pop", "__setitem__"):
                consts = {c.value for a in node.args for c in ast.walk(a) if isinstance(c, ast.Constant)}
                consts |= {k.arg for k in node.keywords}
                if consts & keys:
                    hit.append((rel, node.lineno))
    assert hit == [], hit


async def test_no_identity_key_is_written_at_run_time(user_net):
    env = dict(user_net.env)
    before_env, before_os = dict(env), dict(_os.environ)
    rows = await user_net.run(env)
    assert rows and env == before_env and dict(_os.environ) == before_os


# Observed beats expected (decision 7), in both directions: the manifest and the decoded claims never decide a verdict.

async def test_observed_success_is_never_reported_missing_because_a_name_is_absent_from_claims_or_manifest(
        user_net, monkeypatch):
    monkeypatch.setattr(up, "o365_scope_names", lambda manifest=None: ("Files.ReadWrite.All",))
    monkeypatch.setattr(sm, "MANIFEST", tuple(r for r in sm.MANIFEST if r.permission != "Files.ReadWrite.All"))
    user_net.answers["Files.ReadWrite.All"] = {"access_token": _jwt("User.Read")}   # succeeds; scp lacks the name
    rows = await user_net.run()
    o365 = rows[-1]
    assert [s[0] for s, _a in user_net.app.calls].count("Files.ReadWrite.All") == 1
    assert o365.status == "ok" and o365.required == ()
    assert "Files.ReadWrite.All" in {v[0] for v in o365.via}
    summary = hp.credential_summary([dataclasses.asdict(r) for r in rows])["SIGNED_IN_USER"]
    assert "Files.ReadWrite.All" not in summary["missing"] and summary["missing"] == []


async def test_a_manifest_row_never_decides_the_verdict_in_either_direction(user_net, monkeypatch):
    monkeypatch.setattr(up, "o365_scope_names", lambda manifest=None: ("Mail.Send", "Files.ReadWrite.All"))   # fixed tries
    monkeypatch.setattr(up, "optional_scope_names", lambda manifest=None: frozenset({"Mail.ReadWrite"}))     # excluded
    user_net.answers["Files.ReadWrite.All"] = _err(65001)
    mk = lambda perm, kind, cred, enforced=True: sm.ScopeRequirement(
        "graph", "https://graph.microsoft.com", perm, kind, "", enforced, "t", (cred,), ())
    small = sm.MANIFEST
    big = small + tuple(mk(p, k, c) for p in ("Mail.Send", "Mail.ReadWrite", "Files.ReadWrite.All", "Chat.Read")
                        for k, c in (("scp", "MAIL"), ("role", "MAIL"), ("scp", "GRAPH_RO"))) + (
        mk("Mail.ReadWrite", "scp", "SIGNED_IN_USER"), mk("Mail.Send", "scp", "SIGNED_IN_USER", False))
    seen = []
    for manifest in ((), small, big):
        monkeypatch.setattr(sm, "MANIFEST", manifest)
        user_net.app.calls.clear()
        seen.append([dataclasses.asdict(r) for r in await user_net.run()])
    assert seen[0] == seen[1] == seen[2] and len(seen[0]) == 3
    assert seen[0][-1]["required"] == (("Files.ReadWrite.All", "scp", True),) and seen[0][-1]["status"] == "missing-access"


async def test_a_refused_name_is_not_held_in_any_row_or_in_the_summary_even_when_default_claims_it(user_net):
    """M1: the Graph .default row and credential_summary()["via"] are built from claims; an observed refusal of a
    name the claims list must remove it from every held/via, so the summary never says held AND missing."""
    user_net.answers[GRAPH_DEFAULT] = {"access_token": _jwt("User.Read Mail.Send Chat.Read")}
    user_net.answers["Mail.Send"] = _err(65001)
    rows = await user_net.run()
    graph, _arm, o365 = rows
    assert "Mail.Send" not in {v[0] for r in rows for v in r.via} and o365.required == (("Mail.Send", "scp", True),)
    assert {"User.Read", "Chat.Read"} <= {v[0] for v in graph.via}        # claimed and not tried: still held
    summary = hp.credential_summary([dataclasses.asdict(r) for r in rows])["SIGNED_IN_USER"]
    assert summary["missing"] == ["Mail.Send"] and "Mail.Send" not in {v["permission"] for v in summary["via"]}


async def test_a_claimed_name_that_was_not_tried_stays_held(user_net):
    """M2: the per-name tokens do not carry Chat.Read, so only the .default claims can keep it held."""
    user_net.answers[GRAPH_DEFAULT] = {"access_token": _jwt("User.Read Chat.Read")}
    for n in ("Mail.Send", "Mail.ReadWrite"):
        user_net.answers[n] = {"access_token": _jwt("")}
    rows = await user_net.run()
    o365 = rows[-1]
    assert "Chat.Read" in {v[0] for v in o365.via} and "Chat.Read" in {v[0] for v in rows[0].via}


async def test_error_outcomes_never_reach_an_interactive_or_device_code_entry_point(user_net, monkeypatch):
    """M3: every error shape (70043, 50076, 65001, a raising call) with tripwires on every other acquire entry point."""
    seen = []
    _trip_msal_class(monkeypatch, seen)
    app = user_net.app = _TripwireApp(user_net.app.accounts, user_net.answers)
    user_net.answers[GRAPH_DEFAULT] = _err(70043)
    user_net.answers[ARM] = _err(50076, "interaction_required")
    await user_net.run()
    user_net.answers[GRAPH_DEFAULT] = {"access_token": _jwt("User.Read")}
    user_net.answers[ARM] = _err(70043)             # sign-in expired (Conditional Access frequency)
    user_net.answers["Mail.Send"] = _err(65001)
    user_net.answers["Mail.ReadWrite"] = _err(50076, "interaction_required")
    await user_net.run()

    def raising(scopes, account=None, **kw):
        raise RuntimeError("boom")
    monkeypatch.setattr(app, "acquire_token_silent_with_error", raising)
    await user_net.run()
    assert app.forbidden == [] and seen == []               # the recorded lists, not the swallowed raises
    assert app.calls                                                   # the silent call did run on the error paths


async def test_a_successful_token_listing_a_refused_name_does_not_re_hold_it(user_net):
    """M4 + L1: Mail.ReadWrite succeeds with Mail.Send in its scp while Mail.Send itself is refused."""
    user_net.answers["Mail.ReadWrite"] = {"access_token": _jwt("Mail.ReadWrite Mail.Send Calendars.Read")}
    user_net.answers["Mail.Send"] = _err(65001)
    rows = await user_net.run()
    held = {v[0] for r in rows for v in r.via}
    assert "Mail.Send" not in held and "Calendars.Read" in held and rows[-1].required == (("Mail.Send", "scp", True),)


async def test_two_refused_names_only_the_required_one_is_reported(user_net):
    user_net.answers["Mail.Send"] = _err(65001)
    user_net.answers["Mail.ReadWrite"] = _err(65001)
    o365 = (await user_net.run())[-1]
    assert o365.status == "missing-access" and set(o365.required) == {("Mail.Send", "scp", True)}
    assert {v[0] for v in o365.via} == {"User.Read"}


# ── The sign-in app's and the MAIL app's actual grants, read-only GETs with the user's Graph token ──

SP_SIGN, SP_MAIL = "55555555-eeee-4eee-8eee-000000000001", "55555555-eeee-4eee-8eee-000000000002"
GRAPH_AUD_URL = "https://graph.microsoft.com"
GRANTS_TOKEN = _jwt("User.Read")
GRANTS_BASE = "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$filter=clientId%20eq%20%27{}%27"


class _GrantsClient:
    """Fake client for the user's token: records every verb (a write shows in the GET-only checks); others go to net."""

    def __init__(self, ns, other):
        self.ns, self.other = ns, other

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def get(self, url, headers=None):
        if "X-User-Token" not in (headers or {}):
            return await self.other.get(url, headers=headers)
        self.ns.gets.append(("GET", url, headers["X-User-Token"]))
        self.ns.calls.append(("GET", url, None, "user"))
        return self.ns.answer(url)

    async def post(self, url, headers=None, json=None):
        if "X-User-Token" not in (headers or {}):
            return await self.other.post(url, headers=headers, json=json)
        self.ns.gets.append(("POST", url, headers["X-User-Token"]))
        self.ns.calls.append(("POST", url, json, "user"))
        return _Resp(200, {"value": []})


@pytest.fixture()
def grants_net(user_net, monkeypatch, net):
    """user_net with the REAL grants step and a fake Graph answering the three allowed GETs."""
    ns = user_net
    ns.gets, ns.hook, ns.sps, ns.grants, ns.roles = [], None, {}, {}, {}
    ns.env = _env(AZURE_TENANT_ID=T1, AZURE_CLIENT_ID=C_PUB, MAIL_CLIENT_ID=C_MAIL)
    ns.answers[GRAPH_DEFAULT] = {"access_token": GRANTS_TOKEN}
    sp_of = {C_PUB: (SP_SIGN, "Hunt Portal"), C_MAIL: (SP_MAIL, "Mailer App")}

    def answer(url):
        hooked = ns.hook(url) if ns.hook is not None else None
        if hooked is not None:
            return hooked
        if "/servicePrincipals?" in url:
            cid = re.search(r"appId%20eq%20%27([^%]*)%27", url).group(1)
            default = [{"id": sp_of[cid][0], "displayName": sp_of[cid][1]}] if cid in sp_of else []
            return _Resp(200, {"value": ns.sps.get(cid, default)})
        if "/oauth2PermissionGrants?" in url:
            return _Resp(200, {"value": ns.grants.get(url.split("%27")[1], [])})
        return _Resp(200, {"value": ns.roles.get(url.split("/servicePrincipals/")[1].split("/")[0], [])})
    ns.answer = answer
    other = _Client(net[0], net[1])
    real_headers = hp.bearer_headers
    monkeypatch.setattr(hp, "bearer_headers", lambda tok: real_headers(tok) if tok.startswith(TOKEN)
                        else {"Authorization": "Bearer x", "X-User-Token": tok})
    monkeypatch.setattr(hp, "make_client", lambda cfg: _GrantsClient(ns, other))
    monkeypatch.setattr(hp, "_observe_app_grants", _REAL_GRANTS)
    monkeypatch.setattr(_auth, "_APP_NAMES", {})

    async def run_all(env=None):    # every user row; the sign-in app row and the MAIL app row are last
        rows = await hp.run_probes(ns.env if env is None else env, cfg=None, bundles=("user",))
        return [r for r in rows if r.credential == "SIGNED_IN_USER"]
    ns.run_all = run_all
    return ns


async def _grants_rows(ns, env=None):
    return (await ns.run_all(env))[3:]      # after Graph, ARM and the O365 names row


def _allowed_reads():
    sub = {r"\{workspace_id\}": "[^/]+", r"\{app_id\}": "[0-9a-fA-F-]+", r"\{client_id\}": "[0-9a-fA-F-]+",
           r"\{sp_id\}": "[0-9a-fA-F-]+"}
    out = []
    for m, u in hp.READ_ONLY_REQUESTS:
        pat = re.escape(u)
        for k, v in sub.items():
            pat = pat.replace(k, v)
        out.append((m, re.compile("^" + pat + "$")))
    return out


def test_new_grants_urls_are_in_READ_ONLY_REQUESTS_and_all_get():
    base = "https://graph.microsoft.com/v1.0"
    assert hp.SP_BY_APPID_URL == base + "/servicePrincipals?$filter=appId%20eq%20%27{client_id}%27&$select=id,displayName"
    assert hp.GRANTS_URL == base + "/oauth2PermissionGrants?$filter=clientId%20eq%20%27{sp_id}%27"
    assert hp.ROLES_URL == base + "/servicePrincipals/{sp_id}/appRoleAssignments?$select=id"
    assert {("GET", hp.SP_BY_APPID_URL), ("GET", hp.GRANTS_URL), ("GET", hp.ROLES_URL)} <= set(hp.READ_ONLY_REQUESTS)
    assert [u for m, u in hp.READ_ONLY_REQUESTS if m == "POST"] == [hp.LA_QUERY_URL]


async def test_every_user_bundle_request_is_a_listed_read_and_get(grants_net):
    await grants_net.run_all()
    assert len(grants_net.gets) == 5          # sign-in app: lookup + grants; MAIL app: lookup + grants + roles
    allowed = _allowed_reads()
    for method, url, _tok in grants_net.gets:
        assert method == "GET" and any(m == method and p.match(url) for m, p in allowed), (method, url)


async def test_a_non_guid_client_id_makes_no_request_and_says_so(grants_net):
    evil = "x' or appId ne '"
    rows = await _grants_rows(grants_net, _env(AZURE_TENANT_ID=T1, AZURE_CLIENT_ID=evil, MAIL_CLIENT_ID="not a guid/../me"))
    assert grants_net.gets == [] and [r.status for r in rows] == ["skipped", "skipped"]
    assert rows[0].detail == "not tested: the client id is not a GUID. Fix: correct AZURE_CLIENT_ID in the bundle"
    assert rows[1].detail == "not tested: the client id is not a GUID. Fix: correct MAIL_CLIENT_ID in the bundle"
    assert all(LINE.match(r.detail) for r in rows)


async def test_a_non_guid_service_principal_id_in_a_response_is_never_interpolated(grants_net):
    grants_net.sps[C_PUB] = [{"id": "../me?$x=1", "displayName": "Hunt Portal"}]
    grants_net.sps[C_MAIL] = [{"id": SP_MAIL + "/x", "displayName": "Mailer App"}]
    rows = await _grants_rows(grants_net)
    assert [u for _m, u, _t in grants_net.gets if "/servicePrincipals?" not in u] == []     # no grants or roles read at all
    assert not any("me?" in u or "/x/" in u or "%2F" in u for _m, u, _t in grants_net.gets)
    assert all("did not return 200" in r.detail and r.status == "skipped" for r in rows)


async def test_no_cached_account_makes_no_grants_read(grants_net, monkeypatch):
    monkeypatch.setattr(_auth, "has_cached_account", lambda: False)
    rows = await grants_net.run_all()
    assert grants_net.gets == [] and {r.status for r in rows} == {"skipped"} and len(rows) == 2


async def test_a_failed_graph_sign_in_adds_no_grant_rows_and_makes_no_read(grants_net):
    grants_net.answers[GRAPH_DEFAULT] = _err(70043)
    rows = await grants_net.run_all()
    assert len(rows) == 3 and grants_net.gets == [] and rows[0].status == "auth_error"


async def test_grants_reads_are_get_only_and_reuse_the_graph_default_token(grants_net):
    rows = await grants_net.run_all()
    assert len(rows) == 5 and grants_net.gets and {m for m, _u, _t in grants_net.gets} == {"GET"}
    assert {t for _m, _u, t in grants_net.gets} == {GRANTS_TOKEN}
    scopes = [s[0] for s, _a in grants_net.app.calls]
    assert scopes.count(GRAPH_DEFAULT) == 1 and grants_net.app.forbidden == []     # not re-acquired for the reads
    tree = ast.parse((ROOT / "shared" / "platform" / "health_probes.py").read_text(encoding="utf-8"))
    (fn,) = [n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "_observe_app_grants"]
    called = {getattr(c.func, "attr", getattr(c.func, "id", "")) for c in ast.walk(fn) if isinstance(c, ast.Call)}
    assert not {c for c in called if c.startswith(("acquire", "get_public_app", "get_confidential"))} | (
        called & {"_silent", "_app"}), called


async def test_sign_in_app_display_name_is_recorded_and_used_by_app_display_label(grants_net):
    assert _auth.app_display_label(C_PUB) == "FORGE sign-in app"      # before the first run: a fixed label, never the client id
    rows = await _grants_rows(grants_net)
    assert _auth.app_display_label(C_PUB) == "Hunt Portal" and _auth.app_display_label(C_MAIL) == "Mailer App"
    assert 'FORGE sign-in app "Hunt Portal" (home tenant)' in rows[0].detail and 'MAIL app "Mailer App"' in rows[1].detail
    assert all(r.status == "ok" and r.product == "signed_in_user" and r.bundle == "user" and r.verified for r in rows)
    assert not any(c in r.detail for r in rows for c in (C_PUB, C_MAIL, SP_SIGN, SP_MAIL))


async def test_a_403_on_a_grants_read_is_not_tested_with_the_status_and_changes_no_other_row(grants_net):
    await grants_net.run_all()                                                    # records the observed names
    base = [dataclasses.asdict(r) for r in (await grants_net.run_all())[:3]]
    grants_net.hook = lambda u: _Resp(403, {}) if "oauth2PermissionGrants" in u and SP_SIGN in u else None
    rows = await grants_net.run_all()
    signin, mail = rows[3], rows[4]
    assert [dataclasses.asdict(r) for r in rows[:3]] == base                      # no user row changed
    assert signin.status == "skipped" and "not tested: the delegated grants read returned HTTP 403" in signin.detail
    assert "consented: none" not in signin.detail and "consented: 0" not in signin.detail and mail.status == "ok"


async def test_a_401_lookup_and_an_unclassified_roles_status_name_their_code(grants_net):
    grants_net.hook = lambda u: _Resp(401, {}) if "/servicePrincipals?" in u and C_PUB in u else (
        _Resp(500, {}) if "appRoleAssignments" in u else None)
    signin, mail = await _grants_rows(grants_net)
    assert signin.status == "skipped" and "not tested: the app lookup returned HTTP 401" in signin.detail
    assert mail.status == "transient" and "application permissions read returned HTTP 500" in mail.detail
    assert not any(SP_SIGN in u for _m, u, _t in grants_net.gets)                # no grants read after a failed lookup


async def test_missing_mail_client_id_is_not_tested_mail_keys_not_loaded(grants_net):
    rows = await _grants_rows(grants_net, _env(AZURE_TENANT_ID=T1, AZURE_CLIENT_ID=C_PUB))
    assert len(rows) == 2 and rows[1].status == "skipped" and LINE.match(rows[1].detail)
    assert rows[1].detail.startswith("not tested: the MAIL app keys are not loaded.") and "MAIL_CLIENT_ID" in rows[1].detail
    assert not any(C_MAIL in u for _m, u, _t in grants_net.gets) and rows[0].status == "ok"


async def test_zero_service_principals_is_reported_as_not_found_in_the_home_tenant(grants_net):
    grants_net.sps[C_PUB] = []
    rows = await _grants_rows(grants_net)
    assert rows[0].status == "ok" and "not found in the home tenant" in rows[0].detail and "error" not in rows[0].detail
    assert not any("oauth2PermissionGrants" in u and SP_SIGN in u for _m, u, _t in grants_net.gets)
    assert "FORGE sign-in app" in rows[0].detail and rows[1].status == "ok"


async def test_grants_never_decide_the_sender_verdict(grants_net):
    grants_net.grants[SP_MAIL] = [{"scope": "Mail.Send Mail.ReadWrite User.Read"}]
    grants_net.answers["Mail.Send"] = _err(65001)                    # the sign-in app itself is refused Mail.Send
    rows = await grants_net.run_all()
    o365, mail = rows[2], rows[4]
    assert o365.status == "missing-access" and o365.required == (("Mail.Send", "scp", True),)
    assert "Mail.Send" not in {v[0] for v in o365.via}
    assert {v[0] for v in mail.via} == {"Mail.Send", "Mail.ReadWrite", "User.Read"}
    assert {v[1:] for v in mail.via} == {("MAIL_CLIENT_ID", GRAPH_AUD_URL)}
    summary = hp.credential_summary([dataclasses.asdict(r) for r in rows])["SIGNED_IN_USER"]
    assert summary["missing"] == ["Mail.Send"] and summary["status"] == "missing-access"


async def test_second_tenant_is_not_queried(grants_net):
    env = dict(grants_net.env, AZURE_TENANT_IDS=f"{T1},{T2}", DEFENDER_TENANT_ID=T2)
    rows = await _grants_rows(grants_net, env)
    assert len(grants_net.gets) == 5 and all("(home tenant)" in r.detail for r in rows)
    assert {t for _m, _u, t in grants_net.gets} == {GRANTS_TOKEN} and {r.tenant_id for r in rows} == {T1}


async def test_no_identity_key_is_written_by_the_grants_observation(grants_net):
    import types
    env = types.MappingProxyType(dict(grants_net.env))               # any assignment raises
    before_os = dict(_os.environ)
    rows = await grants_net.run_all(env)
    assert len(rows) == 5 and env["AZURE_CLIENT_ID"] == C_PUB and dict(_os.environ) == before_os


async def test_paged_grants_are_followed_and_counted_in_full(grants_net):
    first = GRANTS_BASE.format(SP_SIGN)

    def hook(u):
        if u == first:
            return _Resp(200, {"value": [{"scope": "User.Read"}], "@odata.nextLink": first + "&$skiptoken=p2"})
        if u.endswith("p2"):
            return _Resp(200, {"value": [{"scope": "Mail.Send Files.Read"}]})
        return None
    grants_net.hook = hook
    signin = (await _grants_rows(grants_net))[0]
    assert "delegated scopes consented: 3" in signin.detail and "Files.Read, Mail.Send" in signin.detail
    assert {m for m, _u, _t in grants_net.gets} == {"GET"}


async def test_paging_is_bounded_and_a_page_out_asserts_nothing(grants_net):
    first = GRANTS_BASE.format(SP_SIGN)
    grants_net.hook = lambda u: (_Resp(200, {"value": [{"scope": "Mail.Send"}], "@odata.nextLink": first + "&$skiptoken=again"})
                                 if "oauth2PermissionGrants" in u and SP_SIGN in u else None)
    signin = (await _grants_rows(grants_net))[0]
    reads = [u for _m, u, _t in grants_net.gets if "oauth2PermissionGrants" in u and SP_SIGN in u]
    assert 1 < len(reads) == hp.MAX_GRANT_PAGES <= 10        # bounded, and the bound itself is small
    assert signin.status == "skipped" and "grants read stopped at the page limit" in signin.detail
    assert "Mail.Send" not in signin.detail and "did not return 200" not in signin.detail


async def test_a_next_link_to_another_host_or_path_is_never_followed_with_the_token(grants_net):
    for nxt in ("https://evil.example.test/v1.0/oauth2PermissionGrants?x=1",
                "https://graph.microsoft.com/v1.0/users?$top=1", "http://graph.microsoft.com/v1.0/oauth2PermissionGrants"):
        grants_net.gets.clear()
        grants_net.hook = lambda u, nxt=nxt: (_Resp(200, {"value": [{"scope": "Mail.Send"}], "@odata.nextLink": nxt})
                                              if "oauth2PermissionGrants" in u and SP_SIGN in u else None)
        signin = (await _grants_rows(grants_net))[0]
        assert not any(u == nxt for _m, u, _t in grants_net.gets) and signin.status == "skipped", nxt
        assert "had a next link outside its own path" in signin.detail
        assert "Mail.Send" not in signin.detail


async def test_a_mail_roles_page_out_asserts_nothing(grants_net):
    first = f"https://graph.microsoft.com/v1.0/servicePrincipals/{SP_MAIL}/appRoleAssignments?$select=id"
    grants_net.hook = lambda u: (_Resp(200, {"value": [{"id": "a"}], "@odata.nextLink": first + "&$skiptoken=n"})
                                 if "appRoleAssignments" in u else None)
    mail = (await _grants_rows(grants_net))[1]
    assert mail.status == "skipped" and "application permissions read stopped at the page limit" in mail.detail
    assert "application permissions granted" not in mail.detail


async def test_an_unreadable_200_body_is_named_as_such(grants_net):
    grants_net.hook = lambda u: _Resp(200, {"nope": 1}) if "oauth2PermissionGrants" in u and SP_SIGN in u else None
    signin = (await _grants_rows(grants_net))[0]
    assert signin.status == "skipped" and "grants read returned an unreadable body" in signin.detail


@pytest.mark.parametrize("name,roles,expect", [("Mailer App", [], "no application permission granted"),
                                              ("M" * 120, [{"id": "a"}, {"id": "b"}], "2 application permissions granted")])
async def test_a_failed_mail_grants_read_is_never_read_as_no_delegated_grants(grants_net, name, roles, expect):
    grants_net.sps[C_MAIL] = [{"id": SP_MAIL, "displayName": name}]
    grants_net.roles[SP_MAIL] = roles
    grants_net.hook = lambda u: _Resp(403, {}) if "oauth2PermissionGrants" in u and SP_MAIL in u else None
    mail = (await _grants_rows(grants_net))[1]
    assert mail.status == "skipped" and "delegated grants not read (HTTP 403)" in mail.detail and expect in mail.detail
    assert mail.via == () and mail.untested == (("Delegated grants", "scp"),) and "delegated grants exist" not in mail.detail
    assert LINE.match(mail.detail) and len(mail.detail) <= 200 and SP_MAIL not in mail.detail and "…" not in mail.detail[-30:]
    summary = hp.credential_summary([dataclasses.asdict(r) for r in await grants_net.run_all()])["SIGNED_IN_USER"]
    assert {"permission": "Delegated grants", "kind": "scp"} in summary["untested"]


async def test_a_mail_grants_page_out_with_roles_read_says_page_limit(grants_net):
    first = GRANTS_BASE.format(SP_MAIL)
    grants_net.hook = lambda u: (_Resp(200, {"value": [{"scope": "Mail.Send"}], "@odata.nextLink": first + "&$skiptoken=x"})
                                 if "oauth2PermissionGrants" in u and SP_MAIL in u else None)
    mail = (await _grants_rows(grants_net))[1]
    assert "delegated grants not read (page limit)" in mail.detail and mail.via == () and mail.status == "skipped"
    assert "delegated grants exist" not in mail.detail and LINE.match(mail.detail)


async def test_a_readable_mail_grants_read_is_ok_and_not_marked_untested(grants_net):
    mail = (await _grants_rows(grants_net))[1]
    assert mail.status == "ok" and mail.untested == () and "not read" not in mail.detail


async def test_app_name_source_is_entra_only_for_a_label_that_came_from_a_recorded_name(grants_net):
    signin, mail = await _grants_rows(grants_net)                  # first run: names are recorded before the rows are made
    assert (signin.app_name, signin.app_name_source) == ("Hunt Portal", "entra")
    assert (mail.app_name, mail.app_name_source) == ("Hunt Portal", "entra")     # the label shown is the sign-in app's
    grants_net.sps[C_PUB] = []                                      # the sign-in app is not found: nothing recorded for it
    _auth._APP_NAMES.clear()
    signin, mail = await _grants_rows(grants_net)
    for r in (signin, mail):                                        # the MAIL app's own name never lends its source
        assert r.app_name == "FORGE sign-in app" and r.app_name_source == "configured label"


# ---- the app-flow `via` follows the observed organization read, both directions ----

async def test_403_organization_read_removes_the_name_from_via_though_claims_hold_it(fb, net, monkeypatch):
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows(*SIX, "Organization.Read.All"))
    by_key, _, _ = net
    by_key[T1] = 403
    fb[C_RO] = (*SIX, "Organization.Read.All")                       # claims hold every Graph name, the live read says no
    rows = await _dro(_graph_env(), products=["graph"])
    assert rows and {r.status for r in rows} == {"missing-access"}
    for r in rows:
        names = [v[0] for v in r.via]
        assert "Organization.Read.All" not in names, r.via
        assert "ThreatHunting.Read.All" in names                      # a name no read refused stays as the claims say


async def test_200_organization_read_puts_the_name_in_via_though_claims_lack_it(fb, net, monkeypatch):
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows(*SIX, "Organization.Read.All"))
    fb[C_RO] = SIX                                                   # claims lack Organization.Read.All, the read answers 200
    rows = await _dro(_graph_env(), products=["graph"])
    assert rows and {r.status for r in rows} == {"ok"}
    assert all(("Organization.Read.All", "DEFENDER_RO", GRAPH_AUD) in r.via for r in rows), [r.via for r in rows]


async def test_a_read_that_did_not_answer_changes_nothing_in_via(fb, net, monkeypatch):
    monkeypatch.setattr(sm, "MANIFEST", _graph_rows(*SIX, "Organization.Read.All"))
    by_key, _, _ = net
    by_key[T1] = 503                                                 # transient: not a verdict on the name
    fb[C_RO] = (*SIX, "Organization.Read.All")
    rows = await _dro(_graph_env(), products=["graph"])
    assert all("Organization.Read.All" in [v[0] for v in r.via] for r in rows)


# ---- a missing permission the sender needs is never "Impact: none" on the signed-in user card ----

def _user_summary_row(status, required=()):
    return dataclasses.asdict(hp.ProbeResult("signed_in_user", "t", None, status, "x", None, tuple(required), None,
                                             "SIGNED_IN_USER", "user", "App", "configured label"))


def test_signed_in_user_card_missing_mail_send_names_the_email_impact(monkeypatch):
    _real(monkeypatch)      # the real manifest and capability table, not the autouse blanks
    s = hp.credential_summary([_user_summary_row("missing-access", [("Mail.Send", "scp", True)])])["SIGNED_IN_USER"]
    assert s["missing"] == ["Mail.Send"] and "Email a CSV report" in s["impact"], s["impact"]


def test_signed_in_user_card_expired_sign_in_names_the_email_impact_and_ok_stays_empty(monkeypatch):
    _real(monkeypatch)
    s = hp.credential_summary([_user_summary_row("auth_error")])["SIGNED_IN_USER"]
    assert "Email a CSV report" in s["impact"]
    assert hp.credential_summary([_user_summary_row("ok")])["SIGNED_IN_USER"]["impact"] == ""
    ok_other = hp.credential_summary([_user_summary_row("missing-access", [("Nonesuch.Scope", "scp", True)])])
    assert "Email a CSV report" not in ok_other["SIGNED_IN_USER"]["impact"]    # only names a sender row lists


# ---- an unset AZURE_TENANT_ID is "organizations" for the health observation, as for PIM sign-in ----

async def test_unset_tenant_observes_the_cached_user_on_the_organizations_default(user_net):
    env = _env(AZURE_CLIENT_ID=C_PUB)                      # no AZURE_TENANT_ID: PIM sign-in and the sender still work
    assert "AZURE_TENANT_ID" not in env
    rows = await user_net.run(env)
    assert rows and UNCONFIGURED not in {r.detail for r in rows} and user_net.built == [("organizations", C_PUB)]


@pytest.mark.parametrize("value", ["", "   "])
async def test_blank_tenant_is_also_the_default(user_net, value):
    rows = await user_net.run(_env(AZURE_TENANT_ID=value, AZURE_CLIENT_ID=C_PUB))
    assert UNCONFIGURED not in {r.detail for r in rows} and user_net.built == [("organizations", C_PUB)]


async def test_a_set_tenant_is_used_as_is(user_net):
    await user_net.run()
    assert user_net.built == [(T1, C_PUB)]


def test_the_tenant_default_is_one_helper_shared_with_pim_and_the_sender(monkeypatch):
    from api import pim
    from shared import mail_flow
    for value in (None, "", "   ", "\t ", T1):
        if value is None:
            monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
        else:
            monkeypatch.setenv("AZURE_TENANT_ID", value)
        assert pim._tenant() == up.sign_in_tenant(_os.environ) == mail_flow.sign_in_tenant(_os.environ)
