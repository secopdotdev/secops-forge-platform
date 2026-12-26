"""No client, tenant, workspace or subscription id, and no 8-character prefix of one, in any string an operator can read.

Operator rule: a tenant / app is shown by its friendly name (Enterprise Application name, tenant name), else by a fixed
neutral label ("one tenant", "tenant name not set", "FORGE sign-in app"). One parametrized case per surface that builds
operator-visible text on the server; each is fed runtime-built ids (never a literal GUID in this file), including the
`name_map={tid: tid}` shape where a caller passes the id AS the name. `assert_no_ids` walks every string value of the
object (skipping only the keys that legitimately carry an id) and fails on the id or its first 8 characters.
Violations report the surface and the kind only, never the value.
"""
from __future__ import annotations

import asyncio
import dataclasses
import inspect
import logging
import uuid
from collections.abc import Iterator, Mapping
from types import MappingProxyType
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

import api.pim as pim
from shared import auth, config, log_ring, probe_gate, resolve
from shared import health_view as hv
from shared import pim_engine
from shared import token_claims as tc
from shared.addons import dispatch
from shared.platform import health_probes as hp
from shared.platform import scope_manifest as sm
from shared.platform import tenancy, user_probes

# Keys that legitimately CARRY an id as data (a machine-read field, not prose). Everything else is walked.
ID_KEYS = frozenset({"tenant_id", "client_id", "workspace_id", "id", "match_key", "scope"})
GRAPH = "https://graph.microsoft.com"


class IdLeak(AssertionError):
    pass


class UnwalkableObject(AssertionError):
    pass


_SCALARS = (int, float, bool, type(None), complex)


def _strings(obj):
    """Every string reachable from ``obj`` (mappings, sequences, sets, generators, dataclasses, pydantic models,
    namespaces, exceptions, bytes), minus the values of ID_KEYS keys that are plain strings (a machine-read field).
    An object type it does not know raises, so a new container can never silently pass the guard."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, _SCALARS):
        return
    elif isinstance(obj, (bytes, bytearray)):
        yield bytes(obj).decode("utf-8", "replace")
    elif isinstance(obj, BaseException):
        yield str(obj)
        for a in obj.args:
            yield from _strings(a)
    elif dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        yield from _strings(dataclasses.asdict(obj))
    elif hasattr(obj, "model_dump") and callable(obj.model_dump):         # pydantic v2 model
        yield from _strings(obj.model_dump())
    elif isinstance(obj, SimpleNamespace):
        yield from _strings(vars(obj))
    elif isinstance(obj, Mapping):                                         # dict, MappingProxyType, ...
        for k, v in obj.items():
            yield from _strings(k)
            if k in ID_KEYS and isinstance(v, str):
                continue
            yield from _strings(v)
    elif isinstance(obj, (list, tuple, set, frozenset)) or inspect.isgenerator(obj) or isinstance(obj, Iterator):
        for v in obj:
            yield from _strings(v)
    else:
        raise UnwalkableObject(f"the guard cannot walk a {type(obj).__name__}; teach _strings() about it")


def assert_no_ids(obj, ids, surface="?"):
    """Fail when any visible string holds one of ``ids`` or the first 8 characters of one (case-insensitive)."""
    for text in _strings(obj):
        low = text.lower()
        for label, value in ids.items():
            v = value.lower()
            if v in low:
                raise IdLeak(f"{surface}: a visible string holds the full {label}")
            if v[:8] in low:
                raise IdLeak(f"{surface}: a visible string holds the 8-character prefix of the {label}")


@pytest.fixture()
def ids():
    return {"client id": str(uuid.uuid4()), "tenant id": str(uuid.uuid4()), "second tenant id": str(uuid.uuid4()),
            "workspace id": str(uuid.uuid4()), "subscription id": str(uuid.uuid4()),
            "management group id": str(uuid.uuid4())}


@pytest.fixture(autouse=True)
def _no_ambient_names(monkeypatch):
    """No configured tenant names: every tenant is unnamed unless a case names it."""
    for k in list(__import__("os").environ):
        if k.startswith("AZURE_TENANT_ID_MATCHER_"):
            monkeypatch.delenv(k)
    monkeypatch.delenv("AZURE_TENANT_IDS", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    monkeypatch.setattr(auth, "_APP_NAMES", {})          # "no recorded app name"


@pytest.fixture()
def ring(monkeypatch):
    """A real Activity-Log ring on the root logger: what the operator would read in the panel."""
    handler = log_ring.RingBufferHandler()
    logging.getLogger().addHandler(handler)
    monkeypatch.setattr(probe_gate, "_ring", lambda: handler)
    yield handler
    logging.getLogger().removeHandler(handler)


# ── the guard itself (canary): it must FAIL on a planted id and on its 8-character prefix ───────────────────────

def test_canary_guard_fails_on_a_planted_id_and_on_its_prefix(ids):
    tid = ids["tenant id"]
    assert_no_ids({"detail": "tenant one failed: boom. Fix: retry"}, ids, "clean")             # right input passes
    assert_no_ids({}, ids, "empty")                                                             # empty input passes
    with pytest.raises(IdLeak, match="full tenant id"):
        assert_no_ids({"detail": f"failed in tenant {tid}. Fix: retry"}, ids, "planted id")
    with pytest.raises(IdLeak, match="8-character prefix of the tenant id"):
        assert_no_ids(["fix: look at " + tid[:8] + "…"], ids, "planted prefix")
    with pytest.raises(IdLeak):
        assert_no_ids(("x", {"nested": [tid.upper()]}), ids, "upper-case, nested")
    with pytest.raises(IdLeak):
        assert_no_ids(RuntimeError(f"bad {tid[:8]}"), ids, "exception text")
    assert_no_ids({"tenant_id": tid, "workspace_id": ids["workspace id"]}, ids, "id-carrying keys are skipped")


def test_canary_guard_walks_every_container_type_and_refuses_unknown_ones(ids):
    from pydantic import BaseModel
    tid = ids["tenant id"]

    class Model(BaseModel):
        note: str

    class Holder:
        pass
    leaks = {
        "pydantic model": Model(note=f"in {tid}"),
        "SimpleNamespace": SimpleNamespace(detail=tid[:8]),
        "MappingProxyType": MappingProxyType({"fix": f"x {tid}"}),
        "bytes": f"as bytes {tid}".encode(),
        "generator": (x for x in ["clean", f"gen {tid[:8]}"]),
        "iterator": iter([tid]),
        "id-key with a non-str value": {"tenant_id": [f"nested {tid}"]},
        "exception args": RuntimeError(("x", {"k": tid})),
        "id in a key": {tid: 1},
    }
    for label, obj in leaks.items():
        with pytest.raises(IdLeak):
            assert_no_ids(obj, ids, label)
    with pytest.raises(UnwalkableObject):
        assert_no_ids(Holder(), ids, "unknown type")
    assert_no_ids(Model(note="clean"), ids, "clean model")
    assert_no_ids({"tenant_id": tid}, ids, "plain-str id key is skipped")


# ── health view: build_view / o365_view / credential_cards (no recorded app name) ────────────────────────────

def _view_inputs(ids, names):
    tid, cid = ids["tenant id"], ids["client id"]
    tc.clear()
    tc.observe(GRAPH + "/.default", cid, tid, "e30.e30.sig")        # a token naming no roles: every Graph row is missing
    scopes = sm.scope_status(tc.snapshot(), client_prefixes={cid.lower(): "DEFENDER_RO"})
    tc.clear()
    label = auth.app_display_label(cid)
    cred = {"bundle": "ro", "product": "graph", "app_name": label, "app_name_source": "configured label",
            "status": "missing-access", "detail": "Graph probe failed: HTTP 403. Fix: grant access.",
            "missing": ["ThreatHunting.Read.All"], "unverified": [], "impact": ""}
    probe = {"product": "sentinel", "tenant_id": tid, "workspace_id": ids["workspace id"], "status": "missing-access",
             "detail": "Sentinel workspace probe failed: HTTP 403. Fix: grant access.", "latency_ms": 1,
             "required": [["Log Analytics Reader", "rbac", True]], "tenant_name": names.get(tid.lower())}
    user = dataclasses.asdict(hp.ProbeResult(
        "signed_in_user", tid, None, "ok", f"Microsoft Graph via signed-in user ({label}): ok.", None, (), None,
        "SIGNED_IN_USER", "user", label, "configured label"))
    run = {"ran": True, "trigger": "manual-all", "at": "t", "products": ["sentinel"], "results": [probe, user],
           "credentials": {"DEFENDER_RO": cred}, "tiers": {"ro": "ok"}}
    return scopes, run


@pytest.mark.parametrize("named", [False, True, "id-as-name"])
def test_build_view_cards_and_o365_show_no_id(ids, named):
    tid = ids["tenant id"]
    names = {"id-as-name": {tid.lower(): tid}, True: {tid.lower(): "Contoso Ltd"}, False: {}}[named]
    scopes, run = _view_inputs(ids, names)
    view = hv.build_view([], scopes, run, tenant_names=names)
    assert_no_ids(view, ids, "build_view")
    assert_no_ids(view["credentials"], ids, "credential_cards")
    assert_no_ids(view["o365"], ids, "o365_view")
    fixes = [m["fix"] for p in view["platforms"] for m in p["missing"]]
    assert fixes and all((" in tenant Contoso Ltd" in f) if named is True else (" in one tenant" in f) for f in fixes), fixes


def test_fix_line_and_missing_line_show_no_id(ids):
    tid = ids["tenant id"]
    for kind in ("role", "scp", "rbac", "vendor-scope"):
        assert_no_ids(hv.fix_line("graph", "ThreatHunting.Read.All", kind, tid), ids, "fix_line")
        assert_no_ids(hv.fix_line("graph", "ThreatHunting.Read.All", kind, tid, tid), ids, "fix_line, id as name")
    assert " in one tenant" in hv.fix_line("graph", "X.Read", "role", tid)
    assert " in tenant Contoso Ltd" in hv.fix_line("graph", "X.Read", "role", tid, "Contoso Ltd")
    assert "tenant" not in hv.fix_line("graph", "X.Read", "role", None)
    for names in (["A.Read"], ["A.Read", "B.Read", "C.Read"]):
        line = sm.missing_line("Defender read-only app", "DEFENDER_RO", names, tid)
        assert_no_ids(line, ids, "missing_line")
        assert " in one tenant" in line and len(line) <= 200
        assert " in tenant Contoso Ltd" in sm.missing_line("Defender read-only app", "DEFENDER_RO", names, tid, "Contoso Ltd")


# ── app labels: the sign-in app / MAIL app, no recorded Enterprise Application name ─────────────────────────

def test_app_labels_show_no_client_id(ids):
    cid = ids["client id"]
    assert auth.app_display_label(cid) == "FORGE sign-in app"
    assert auth.app_display_label(cid, auth.MAIL_APP_LABEL_FALLBACK) == "MAIL application"
    assert auth.has_app_name(cid) is False
    auth.record_app_name(cid, "Hunt Portal")
    assert auth.app_display_label(cid) == "Hunt Portal" and auth.has_app_name(cid.upper()) is True
    auth._APP_NAMES.clear()
    for kind in ("signin", "mail"):
        label = auth.app_display_label(cid, auth.MAIL_APP_LABEL_FALLBACK if kind == "mail" else auth.APP_LABEL_FALLBACK)
        facts = user_probes.parse_app_facts(None, None, None)
        assert_no_ids([label, user_probes.app_facts_line(kind, facts, label)], ids, f"app_facts_line {kind}")


def test_mail_consent_line_shows_no_client_id(ids):
    from shared import mail_delegated
    src = mail_delegated.SilentMailSource(None, ids["tenant id"], ids["client id"], "user@example.test")
    src._acquire = lambda scopes: {"error": "invalid_grant", "error_description": "AADSTS65001: consent required"}
    with pytest.raises(mail_delegated.MailFlowError) as ei:
        asyncio.run(src.access_token())
    assert "MAIL application" in str(ei.value) and "\n" not in str(ei.value)
    assert_no_ids(ei.value, ids, "mail consent line")


def test_token_tenant_mismatch_error_shows_no_id(ids):
    other = ids["second tenant id"]
    with pytest.raises(auth.AuthError) as ei:
        auth.verify_token_tid({"id_token_claims": {"tid": other}}, ids["tenant id"])
    assert_no_ids(ei.value, ids, "verify_token_tid")


def test_tenant_not_found_line_shows_no_id(ids, monkeypatch):
    tid = ids["tenant id"]
    assert_no_ids(hp._tenant_not_found(tid), ids, "_tenant_not_found")
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1", tid)
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1_NAME", tid)           # a name equal to the id is no name
    assert_no_ids(hp._tenant_not_found(tid), ids, "_tenant_not_found, id as name")
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1_NAME", "Contoso Ltd")
    assert "Contoso Ltd" in hp._tenant_not_found(tid)[0]


# ── tenancy: describe(), every error class, every parser error ───────────────────────────────────────────

def _parse_failures(ids):
    t, t2, ws, sub = ids["tenant id"], ids["second tenant id"], ids["workspace id"], ids["subscription id"]
    cases = [
        lambda: tenancy.parse_tenant_access(f"{t}=direct;{t}=direct"),
        lambda: tenancy.parse_tenant_access(f"{t}=lighthouse@{t}"),
        lambda: tenancy.parse_tenant_access(f"{t[:-1]}!=direct"),
        lambda: tenancy.parse_tenant_access(f"{t}=direct@{t2}"),
        lambda: tenancy.parse_tenant_access(f"{t}=lighthouse@{t2[:-1]}!"),
        lambda: tenancy.parse_sentinel_workspaces(f"{t}={ws};{t2}={ws}"),
        lambda: tenancy.parse_sentinel_workspaces(f"{t[:-1]}!={ws}"),
        lambda: tenancy.parse_sentinel_workspaces(f"{t}={ws[:-1]}!"),
        lambda: tenancy.parse_sentinel_workspaces(f"{t}={ws},{sub[:-1]}!"),
        lambda: tenancy.resolve_workspaces({"SENTINEL_WORKSPACE_ID": ws, "AZURE_TENANT_IDS": f"{t},{t2}"}),
        lambda: tenancy.resolve_workspaces({"SENTINEL_WORKSPACE_ID": ws}),
    ]
    for build in cases:
        with pytest.raises(tenancy.TenancyError) as ei:
            build()
        yield ei.value


def test_tenancy_parser_errors_show_no_id(ids):
    errors = list(_parse_failures(ids))
    assert len(errors) == 11
    for e in errors:
        assert_no_ids(e, ids, "tenancy parser")
        assert "Fix:" in str(e) and "\n" not in str(e)


@pytest.mark.parametrize("name", [None, "Contoso Ltd", "id-as-name"])
def test_tenancy_error_classes_and_describe_show_no_id(ids, name):
    tid = ids["tenant id"]
    given = tid if name == "id-as-name" else name
    errors = [tenancy.LighthouseAppOnlyError(tid, given), tenancy.LighthouseNotSupportedError(tid, given),
              tenancy.SpnNotInTenantError(tid, tenant_name=given), tenancy.SpnNotInTenantError(tid, 3, tenant_name=given)]
    for e in errors:
        assert_no_ids(e, ids, type(e).__name__)
        assert len(str(e)) <= 200 and "Fix:" in str(e)
        assert_no_ids(tenancy.describe("Sentinel probe", error=e, tenant_id=tid, tenant_name=given), ids, "describe(error)")
    if name == "Contoso Ltd":
        assert all("Contoso Ltd" in str(e) for e in errors)
    else:
        assert all("one tenant" in str(e) for e in errors)


def test_tenancy_describe_every_branch_shows_no_id(ids):
    tid, cid = ids["tenant id"], ids["client id"]
    from shared.troubleshooter import ErrorClass  # noqa: F401  (rows are reached through AADSTS text below)
    lines = [
        tenancy.describe("Query", no_workspace=True, tenant_id=tid),
        tenancy.describe("Query", no_workspace=True, tenant_id=tid, tenant_name=tid),
        tenancy.describe("Query", no_workspace=True),
    ]
    for status in (401, 403, 404, 429, 500, 418):
        for host in ("api.loganalytics.io", "graph.microsoft.com", "example.test"):
            lines.append(tenancy.describe("Query", status=status, url=f"https://{host}/x", tenant_id=tid))
            lines.append(tenancy.describe("Query", status=status, url=f"https://{host}/x", tenant_id=tid, tenant_name=tid))
    for code in (700016, 700011, 90002, 50076, 50079, 53003, 65001, 500011, 7000218, 50058):
        text = f"AADSTS{code}: application {cid} not found in the directory {tid}"
        lines.append(tenancy.describe("Token request", msal_result={"error": "x", "error_description": text}, tenant_id=tid))
        lines.append(tenancy.describe("Token request", text=text, status=400, tenant_id=tid, tenant_name=tid))
    for l in lines:
        assert_no_ids(l, ids, "describe")
        assert "\n" not in l and len(l) <= 200
    named = tenancy.describe("Query", status=403, url="https://api.loganalytics.io/", tenant_id=tid, tenant_name="Contoso Ltd")
    assert "Contoso Ltd" in named


# ── dispatch: fan-out warnings and the skip labels ───────────────────────────────────────────────────────

def _ref(ids, named=False, ws_name=None):
    t = ids["tenant id"]
    return tenancy.WorkspaceRef(workspace_id=ids["workspace id"], tenant_id=t, access=tenancy.AccessPath(t, "direct", t),
                                subscription_id=ids["subscription id"], resource_group="rg", name=ws_name)


@pytest.mark.parametrize("environment", ["unnamed", "named", "id-as-name"])
@pytest.mark.parametrize("ws_name", [None, "Prod Workspace"])
def test_dispatch_workspace_lines_show_no_id(ids, monkeypatch, environment, ws_name):
    tid = ids["tenant id"]
    env = {} if environment == "unnamed" else {"AZURE_TENANT_ID_MATCHER_1": tid,
                                               "AZURE_TENANT_ID_MATCHER_1_NAME": "Contoso Ltd" if environment == "named" else tid}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    ref = _ref(ids, ws_name=ws_name)
    ctx = SimpleNamespace(workspace=ref, warnings=[], env=env)
    names = config.tenant_name_map(env)
    passed_through = [tenancy.LighthouseAppOnlyError(tid), tenancy.SpnNotInTenantError(tid)]     # a TenancyError speaks for itself
    described = [RuntimeError("boom"), httpx.ConnectTimeout("timed out")]
    lines = [dispatch._ws_failure(ref, e, names) for e in passed_through + described]
    for e in passed_through + described:
        dispatch.warn_workspace(ctx, error=e)
    dispatch.warn_workspace(ctx, target=("", "", ""))
    dispatch.warn_workspace(ctx, target=(ids["subscription id"], "rg", ""))
    lines += ctx.warnings
    assert len(ctx.warnings) == 6
    for l in lines:
        assert_no_ids(l, ids, "dispatch warning")
        assert "\n" not in l and len(l) <= 200 and "Fix:" in l
    own = [dispatch._ws_failure(ref, e, names) for e in described] + ctx.warnings[2:]
    if ws_name:
        assert all("Prod Workspace" in l for l in own)
    if environment == "named":
        assert all("Contoso Ltd" in l for l in lines)
    else:
        assert all("one tenant" in l for l in lines)


@pytest.mark.parametrize("environment", ["unnamed", "named"])
def test_dispatch_skip_labels_and_all_skipped_error_show_no_id(ids, ring, caplog, environment):
    caplog.set_level(logging.INFO, logger="addons")
    t1, t2 = ids["tenant id"], ids["second tenant id"]
    env = {} if environment == "unnamed" else {"AZURE_TENANT_ID_MATCHER_1": t1, "AZURE_TENANT_ID_MATCHER_1_NAME": "Contoso Ltd"}
    wss = [dataclasses.replace(_ref(ids), tenant_id=t, workspace_id=str(uuid.uuid4())) for t in (t1, t2, t1, t2)]
    ctx = SimpleNamespace(env=env, sentinel_arm=None, _absent_pair=lambda name, tid: (ids["client id"], tid))
    spec = SimpleNamespace(id="hunt")
    with pytest.raises(dispatch.AddonExecutionError) as ei:
        dispatch._drop_absent_pairs(spec, ctx, wss)
    assert_no_ids(ei.value, ids, "all-skipped error")
    ctx2 = SimpleNamespace(env=env, sentinel_arm=None,
                           _absent_pair=lambda name, tid: (ids["client id"], tid) if tid == t2 else None)
    kept = dispatch._drop_absent_pairs(spec, ctx2, wss)
    assert [w.tenant_id for w in kept] == [t1, t1]
    shown = [e for e in ring.since(0)]
    assert shown, "the skip INFO reaches the Activity Log ring"
    assert_no_ids(shown, ids, "skip label (Activity Log)")


# ── PIM: scope labels, tenant entries, notes ─────────────────────────────────────────────────────────────

def test_arm_scope_labels_show_no_subscription_or_management_group_id(ids):
    sub, mg = ids["subscription id"], ids["management group id"]
    for names in (None, {}, {sub: sub}, {sub: ""}):
        for scope in (f"/subscriptions/{sub}", f"/subscriptions/{sub}/resourceGroups/rg1"):
            assert_no_ids(pim_engine.arm_scope_parts(scope, names, {mg: mg}), ids, "arm_scope_parts")
            assert_no_ids(pim_engine.arm_scope_label(scope), ids, "arm_scope_label")
    scope = f"/providers/Microsoft.Management/managementGroups/{mg}"
    for mg_names in (None, {}, {mg: mg}):
        assert_no_ids(pim_engine.arm_scope_parts(scope, None, mg_names), ids, "arm_scope_parts (management group)")
    assert_no_ids(pim_engine.arm_scope_label(scope), ids, "arm_scope_label (management group)")
    assert pim_engine.arm_scope_parts(f"/subscriptions/{sub}")["scope_target"] == "Subscription (name not read)"
    assert pim_engine.arm_scope_parts(f"/subscriptions/{sub}", {sub: "Prod Sub"})["scope_target"] == "Prod Sub"
    assert pim_engine.arm_scope_parts(scope, None, {mg: "Corp"})["scope_target"] == "Corp"


def _bad_views(tid):
    return [None, {"error": "invalid_grant", "error_description": "AADSTS50076: mfa required"},
            {"error": "invalid_grant", "error_description": "AADSTS700016: app not found"},
            {"error": "invalid_grant", "error_description": "AADSTS50173: expired"}]


@pytest.mark.parametrize("name_map", ["empty", "id-as-name", "named"])
def test_tenant_entry_and_its_ring_line_show_no_id(ids, ring, monkeypatch, name_map):
    tid = ids["tenant id"]
    names = {"empty": {}, "id-as-name": {tid.lower(): tid}, "named": {tid.lower(): "Contoso Ltd"}}[name_map]
    monkeypatch.setattr(pim, "_is_home_tenant", lambda t: False)
    entries = [pim._tenant_entry(tid, names, accounts=False), pim._tenant_entry(tid, names, failed=True)]
    entries += [pim._tenant_entry(tid, names, state="unauthenticated", view=v) for v in _bad_views(tid)]
    for e in entries:
        assert_no_ids(e, ids, "_tenant_entry")
        assert e["tenant_name"] == ("Contoso Ltd" if name_map == "named" else config.TENANT_NAME_UNSET)
    assert_no_ids(list(ring.since(0)), ids, "_tenant_entry (Activity Log)")


async def test_tenant_status_probe_failure_lines_show_no_id(ids, ring, monkeypatch):
    tid = ids["tenant id"]
    monkeypatch.setattr(pim, "_is_home_tenant", lambda t: False)
    monkeypatch.setattr(pim, "_tenant_prep", lambda t: (_ for _ in ()).throw(RuntimeError("app build failed")))
    entry = await pim._tenant_status(tid, {}, fresh=True)
    probe = pim._tenant_status_probe(tid, None, [], {})
    assert_no_ids([entry, probe], ids, "tenant status probe")
    assert_no_ids(list(ring.since(0)), ids, "tenant status probe (Activity Log)")
    assert [e for e in ring.since(0) if "per-tenant probe" in e["message"]], "the failure is still spoken once"


def _act(roles=(), arm_error=None):
    act = MagicMock()
    act.arm_error, act.arm_incomplete, act.active_arm_error = arm_error, None, arm_error
    act.list_eligible = AsyncMock(return_value=[dict(r) for r in roles])
    act.list_active = AsyncMock(return_value=[dict(r) for r in roles])
    return act


@pytest.mark.parametrize("name_map", ["empty", "id-as-name"])
async def test_eligible_and_active_tenant_notes_show_no_id(ids, ring, monkeypatch, name_map):
    t1, t2, t3 = ids["tenant id"], ids["second tenant id"], str(uuid.uuid4())
    names = {} if name_map == "empty" else {t.lower(): t for t in (t1, t2, t3)}
    role = {"plane": "entra", "role_definition_id": "r1", "display_name": "Global Reader", "scope": "/"}
    acts = {t1: _act([role]), t2: _act(arm_error="ARM sign-in unavailable"), t3: _act()}
    acts[t3].list_eligible = AsyncMock(side_effect=RuntimeError("enumeration failed"))
    acts[t3].list_active = AsyncMock(side_effect=RuntimeError("listing failed"))

    async def activator(client, **kw):
        return acts[kw["tenant_id"]]
    with patch.object(pim, "_activator", activator):
        roles, _ae, _ai, eligible_notes = await pim._enumerate_tenants(MagicMock(), MagicMock(), "u", [t1, t2, t3], names)
        active, active_notes = await pim._list_active_all_tenants(MagicMock(), MagicMock(), "u", [t1, t2, t3], names)
    assert eligible_notes and active_notes
    all_ids = {**ids, "third tenant id": t3}
    for surface, obj in (("eligible roles", roles), ("eligible tenant_notes", eligible_notes),
                         ("active roles", active), ("active tenant_notes", active_notes)):
        assert_no_ids(obj, all_ids, surface)
    assert_no_ids(list(ring.since(0)), all_ids, "enumeration (Activity Log)")


def test_discovered_tenant_without_a_display_name_has_an_empty_name_not_its_id(ids):
    tid = ids["tenant id"]
    act = pim_engine.WebPIMActivator(credential=MagicMock(), justification="t", client=MagicMock(), dry_run=True)
    act._arm_all = AsyncMock(return_value=[{"tenantId": tid, "displayName": ""}])
    out = asyncio.run(act.discover_tenants())
    assert out == [{"tenant_id": tid, "tenant_name": "", "category": ""}]


# ── actions: the tenant picker ───────────────────────────────────────────────────────────────────────────

def test_tenant_candidate_pool_shows_no_id(ids, monkeypatch):
    from api import actions
    t1, t2 = ids["tenant id"], ids["second tenant id"]
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{t1},{t2}")
    pool = actions._tenant_candidate_pool()
    assert_no_ids(pool, ids, "tenant candidate pool")
    assert [t["display_name"] for t in pool["tenants"]] == ["Tenant 1 (name not set)", "Tenant 2 (name not set)"]
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1", t2)
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1_NAME", "Fabrikam")
    named = actions._tenant_candidate_pool()
    assert_no_ids(named, ids, "tenant candidate pool (named)")
    assert [t["display_name"] for t in named["tenants"]] == ["Tenant 1 (name not set)", "Fabrikam"]


# ── auth reset errors ────────────────────────────────────────────────────────────────────────────────────

def test_auth_reset_errors_show_no_id(ids, monkeypatch):
    from api import auth_reset
    from fastapi import HTTPException
    tid = ids["tenant id"]
    with pytest.raises(HTTPException) as bad:
        auth_reset._parse_scope(f"pim-tenant:{tid[:-1]}!")
    monkeypatch.setattr(auth_reset, "_known_tenant_ids", lambda: set())
    with pytest.raises(HTTPException) as unknown:
        auth_reset._validate_known_tenant(tid)
    for e in (bad.value, unknown.value):
        assert_no_ids(e.detail, ids, "auth reset error")
        assert "Fix:" in e.detail["message"]


# ── api.tools: the health tile error text ────────────────────────────────────────────────────────────────

def test_tools_describe_error_shows_no_id(ids):
    from api import tools
    tid = ids["tenant id"]
    # Only the formatter's own output is guarded: raw upstream exception text is passed through as the service sent it.
    for text in ("AADSTS700016: app not found", "AADSTS90002: tenant not found",
                 "AADSTS50076: mfa", "AADSTS700011: gone", "plain failure"):
        assert_no_ids(tools._describe_error(RuntimeError(text), tid), ids, "_describe_error")


# ── resolve: source strings and the confirmation line ────────────────────────────────────────────────────

async def _no_token():
    return "t"


def test_resolve_sources_and_confirm_line_show_no_tenant_id(ids, monkeypatch):
    tid = ids["tenant id"]
    for name in (tid, tid.upper(), "", "Contoso Ltd"):
        providers = [
            resolve.make_defender_device_provider(tenant_id=tid, tenant_name=name, get_token=_no_token,
                                                  client_factory=lambda: None),
            resolve.make_graph_user_provider(tenant_id=tid, tenant_name=name, get_token=_no_token,
                                             client_factory=lambda: None),
            resolve.make_falcon_device_provider(hosts_factory=lambda: None, tenant_id=tid, tenant_name=name),
        ]
        sources = [p.source_name for p in providers]
        assert_no_ids(sources, ids, "resolve source")
        ident = resolve.ResolvedIdentity(platform="defender", tenant_id=tid, tenant_name=name, native_id="m1", label="host1")
        assert_no_ids(ident.confirm_line(), ids, "confirm_line")
        assert ("Contoso Ltd" if name == "Contoso Ltd" else config.TENANT_NAME_UNSET) in sources[0]
        assert ("Contoso Ltd" if name == "Contoso Ltd" else config.TENANT_NAME_UNSET) in ident.confirm_line()


def test_resolve_builders_name_tenants_by_configured_name_else_neutral(ids, monkeypatch):
    t1, t2 = ids["tenant id"], ids["second tenant id"]
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", ids["client id"])
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "x")
    monkeypatch.setenv("AZURE_TENANT_IDS", f"{t1},{t2}")
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1", t1)
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_1_NAME", "Contoso Ltd")
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_2", t2)
    monkeypatch.setenv("AZURE_TENANT_ID_MATCHER_2_NAME", t2)            # the id as the name
    providers = resolve.build_device_providers(cfg=MagicMock())
    sources = [p.source_name for p in providers]
    assert sources == ["defender/Contoso Ltd", f"defender/{config.TENANT_NAME_UNSET}"]
    assert_no_ids(sources, ids, "build_device_providers")
    assert resolve._tenant_name_map_from_env() == {t1.lower(): "Contoso Ltd"}


# ── config helpers ───────────────────────────────────────────────────────────────────────────────────────

def test_tenant_display_name_and_phrase(ids):
    tid = ids["tenant id"]
    assert config.TENANT_NAME_UNSET == "tenant name not set"
    assert config.tenant_display_name(tid, {}) is None
    assert config.tenant_display_name(tid, {tid.lower(): "Contoso Ltd"}) == "Contoso Ltd"
    assert config.tenant_display_name(tid.upper(), {tid.lower(): "Contoso Ltd"}) == "Contoso Ltd"
    assert config.tenant_display_name(tid, {tid.lower(): tid.upper()}) is None          # equal to the id, any case
    assert config.tenant_display_name(tid, {tid.lower(): ids["second tenant id"]}) is None   # another id is no name either
    assert config.tenant_display_name("", {"": "x"}) is None
    assert config.tenant_phrase(tid, {tid.lower(): "Contoso Ltd"}) == "tenant Contoso Ltd"
    assert config.tenant_phrase(tid, {}) == "one tenant"
    assert config.tenant_display_name(tid) is None                                      # names=None reads the (empty) env


# ── StructuredReadError through the real /kql route (HTTP 502 detail shown in the UI) ───────────────────────

def test_structured_read_error_text_and_the_kql_route_detail_show_no_id(ids, monkeypatch):
    import sys
    import types
    from fastapi import HTTPException
    from api import hunt
    from shared.errors import StructuredReadError
    tid, wid = ids["tenant id"], ids["workspace id"]
    req = httpx.Request("POST", "https://api.loganalytics.io/v1/workspaces/x/query")
    err = StructuredReadError(response=httpx.Response(403, request=req, text="denied"), error_class="PERMISSION_DENIED",
                              tenant_id=tid, workspace_id=wid, operation="Sentinel query")
    assert (err.tenant_id, err.workspace_id) == (tid, wid)                 # the attributes stay for code
    assert_no_ids([str(err), err.args], ids, "StructuredReadError")

    class Provider:
        def __init__(self, *a, **k):
            pass

        async def __call__(self, kql, timespan=None):
            raise err
    fake = types.ModuleType("query_runner.providers._toolkit")
    fake.ToolkitSentinelProvider = fake.ToolkitDefenderProvider = Provider
    monkeypatch.setitem(sys.modules, "query_runner.providers._toolkit", fake)
    for k, v in {"SENTINEL_WORKSPACE_ID": wid, "SENTINEL_RO_CLIENT_ID": ids["client id"], "SENTINEL_RO_CLIENT_SECRET": "x",
                 "DEFENDER_TENANT_ID": tid, "DEFENDER_RO_CLIENT_ID": ids["client id"], "DEFENDER_RO_CLIENT_SECRET": "x"}.items():
        monkeypatch.setenv(k, v)

    async def no_secrets():
        return None
    monkeypatch.setattr("shared.config.ensure_secrets_loaded", no_secrets)
    for platform in ("sentinel", "defender"):
        with pytest.raises(HTTPException) as ei:
            asyncio.run(hunt.run_kql(hunt.KqlBody(kql="T | take 1"), platform=platform))
        assert ei.value.status_code == 502
        assert_no_ids(ei.value.detail, ids, f"/kql 502 detail ({platform})")


# ── dispatch: a workspace name that is an id is no name ──────────────────────────────────────────────────────

@pytest.mark.parametrize("which", ["guid", "workspace id", "tenant id"])
def test_workspace_name_that_is_an_id_is_not_printed(ids, which):
    ref = _ref(ids, ws_name={"guid": str(uuid.uuid4()), "workspace id": ids["workspace id"].upper(),
                            "tenant id": ids["tenant id"]}[which])
    all_ids = {**ids, "guid-shaped name": ref.name}
    line = dispatch.workspace_phrase(SimpleNamespace(env={}), ref)
    assert_no_ids(line, all_ids, "workspace_phrase")
    assert line == "one tenant workspace"
    assert dispatch.workspace_phrase(SimpleNamespace(env={}), _ref(ids, ws_name="Prod Workspace")) \
        == "one tenant workspace Prod Workspace"


# ── api/tools.py wiring: each must fail when removed ─────────────────────────────────────────────────────────

@pytest.fixture()
def tools_app(monkeypatch, tmp_path):
    import api.secrets as secrets
    import shared.audit as audit
    from api import tools
    monkeypatch.setattr(audit, "_default_log_path", lambda: tmp_path / "audit.jsonl")
    for name, val in (("_AUTO_RUN_FIRED_RO", False), ("_AUTO_RUN_FIRED_RW", False), ("_LAST_HEALTH_CHECK", None),
                      ("_USER_AT", None)):
        monkeypatch.setattr(tools, name, val)
    monkeypatch.setattr(tools, "_HEALTH_CHECK_LOCK", asyncio.Lock())
    monkeypatch.setattr(secrets, "ro_is_unlocked", lambda: True)
    monkeypatch.setattr(secrets, "rw_is_unlocked", lambda: False)
    monkeypatch.setattr(secrets, "recorded_unlocked_bundles", lambda: ("ro",), raising=False)
    return tools


def _row_fake(ids, monkeypatch):
    async def fake_run(env, cfg, products=None, bundles=("ro",)):
        return [hp.ProbeResult("sentinel", ids["tenant id"], ids["workspace id"], "missing-access",
                               "Sentinel workspace probe failed: HTTP 403. Fix: grant access.", 5,
                               (("Log Analytics Reader", "rbac", True),), None, "SENTINEL_RO", "ro", "App", "entra")]
    monkeypatch.setattr(hp, "run_probes", fake_run)


async def test_run_health_check_fills_the_row_tenant_name_from_the_configured_map(tools_app, ids, monkeypatch):
    """Wiring (api/tools.py run_health_check): a row with no tenant name read gets the configured friendly name."""
    tid = ids["tenant id"]
    monkeypatch.setattr(tools_app, "tenant_name_map", lambda env: {tid.lower(): "Contoso Ltd"})
    _row_fake(ids, monkeypatch)
    out = await tools_app.run_health_check(["sentinel"], "manual-platform")
    rows = [r for p in out["platforms"] for r in p["probe"]] if "platforms" in out else out["results"]
    assert rows and {r["tenant_name"] for r in rows} == {"Contoso Ltd"}


async def test_credential_health_passes_the_tenant_names_to_build_view(tools_app, ids, monkeypatch):
    """Wiring (api/tools.py credential_health): the view's fix lines name the tenant, never its id."""
    tid = ids["tenant id"]
    _row_fake(ids, monkeypatch)
    await tools_app.run_health_check(["sentinel"], "manual-platform")
    monkeypatch.setattr(tools_app, "tenant_name_map", lambda env: {tid.lower(): "Contoso Ltd"})
    view = await tools_app.credential_health()
    fixes = [m["fix"] for p in view["platforms"] for m in p["missing"]]
    assert fixes and all(" in tenant Contoso Ltd" in f for f in fixes), fixes
    assert_no_ids(view, ids, "credential_health")


# ── RTR target resolution and close-incidents tenant names ───────────────────────────────────────────────────

def _load_script(name):
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "incident-response" / name
    spec = importlib.util.spec_from_file_location(name.replace("-", "_").removesuffix(".py"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


async def test_rtr_out_of_scope_error_and_candidate_disclosure_show_no_id(ids, monkeypatch):
    from shared.device_identity import IdentityCandidate, TargetResolution
    mod = _load_script("defender-rtr-script.py")
    in_t, out_t = ids["tenant id"], ids["second tenant id"]

    def cand(tid, name):
        return IdentityCandidate(platform="defender", tenant_id=tid, tenant_name=name, native_id="m1", label="host1",
                                 last_seen="2026-01-01T00:00:00Z")
    res = TargetResolution("host1", "hostname", (cand(out_t, out_t), cand(in_t, "Contoso Ltd")),
                           (cand(in_t, in_t),), (), ())

    async def fake(tokens, **kw):
        return [res]
    monkeypatch.setattr(mod, "resolve_targets", fake)
    targets, disclosure, errors, *_ = await mod._resolve_targets_file(("host1",), tenant_ids=[in_t], mode="most-recent")
    assert targets and errors and disclosure
    assert_no_ids([errors[0].detail, list(disclosure.values()), mod._candidate_line(cand(out_t, out_t))], ids, "RTR resolve")
    assert errors[0].detail == "resolved to a tenant outside the selected scope. Fix: add that tenant to the selection"
    assert "Contoso Ltd" in mod._candidate_line(cand(in_t, "Contoso Ltd"))


async def test_close_incidents_tenant_name_never_degrades_to_the_tenant_id(ids):
    mod = _load_script("close-incidents.py")
    tid = ids["tenant id"]
    resp = MagicMock()
    resp.raise_for_status.side_effect = httpx.HTTPStatusError("403", request=MagicMock(), response=MagicMock())
    client = MagicMock()
    client.get = AsyncMock(return_value=resp)
    assert await mod._resolve_tenant_name(client, "", tid) == ""
    ok = MagicMock()
    ok.raise_for_status.return_value = None
    ok.json.return_value = {"value": []}
    client.get = AsyncMock(return_value=ok)
    assert await mod._resolve_tenant_name(client, "", tid) == ""


# ── the PIM cache key ("<user>:<every tenant id>:<planes>") must never reach an Activity Log line ─────────────────

class _Client:
    async def __aenter__(self):
        return MagicMock()

    async def __aexit__(self, *exc):
        return False


def _cache_key_case(ids, monkeypatch, tmp_path):
    username = f"{uuid.uuid4().hex[:12]}@example.test"
    t1, t2 = ids["tenant id"], ids["second tenant id"]
    key = pim._aggregate_cache_key(username, [t1, t2], ("entra", "arm"))
    monkeypatch.setattr(pim, "make_client", lambda *a, **k: _Client())
    monkeypatch.setattr(pim, "_resolve_session", AsyncMock(return_value=(MagicMock(), username, "b", [t1, t2], {})))
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "pim-eligible-cache.json")
    pim._REFRESH_IN_PROGRESS.discard(key)
    return key, {**ids, "username": username}


@pytest.mark.parametrize("mode", ["raises", "arm-unavailable", "real-gate"])
async def test_background_refresh_failure_lines_show_no_cache_key_parts(ids, ring, monkeypatch, tmp_path, mode):
    key, all_ids = _cache_key_case(ids, monkeypatch, tmp_path)
    if mode == "raises":
        monkeypatch.setattr(pim, "_gated_enumerate", AsyncMock(side_effect=RuntimeError("enumeration failed")))
    elif mode == "arm-unavailable":
        monkeypatch.setattr(pim, "_gated_enumerate", AsyncMock(return_value=(([], "ARM sign-in unavailable", None, []), True)))
    else:
        monkeypatch.setattr(pim, "_enumerate_tenants", AsyncMock(side_effect=RuntimeError("enumeration failed")))
    await pim._refresh_eligible_bg(key, ("entra", "arm"))
    lines = list(ring.since(0))
    assert lines, "the failure is still spoken once"
    assert_no_ids(lines, all_ids, f"background refresh {mode} (Activity Log)")


def test_disk_cache_read_and_write_failures_show_no_cache_key_parts(ids, ring, monkeypatch, tmp_path):
    key, all_ids = _cache_key_case(ids, monkeypatch, tmp_path)
    pim._DISK_CACHE_PATH.write_text('{"entries": {"%s": {"cached_at": "not a date"}}}' % key, encoding="utf-8")
    assert pim._load_disk_cache(key) is None                       # read failure
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", blocker / "cache.json")   # parent is a file: write fails
    pim._save_disk_cache(key, [], None, None)
    lines = list(ring.since(0))
    assert len(lines) == 2, lines
    assert_no_ids(lines, all_ids, "disk cache failures (Activity Log)")


def test_disk_cache_drops_guid_shaped_tenant_names_on_load(ids, monkeypatch, tmp_path):
    import json
    from datetime import datetime, timezone
    tid = ids["tenant id"]
    monkeypatch.setattr(pim, "_DISK_CACHE_PATH", tmp_path / "pim-eligible-cache.json")
    entry = {"cached_at": datetime.now(timezone.utc).isoformat(), "arm_error": None, "arm_incomplete": None,
             "roles": [{"tenant_id": tid, "tenant_name": tid}, {"tenant_id": tid, "tenant_name": "Contoso Ltd"}],
             "tenant_notes": [{"tenant_id": tid, "tenant_name": tid.upper(), "note": "skipped"}]}
    pim._DISK_CACHE_PATH.write_text(json.dumps({"entries": {"k": entry}}), encoding="utf-8")
    _at, roles, _e, _i, notes = pim._load_disk_cache("k")
    assert [r["tenant_name"] for r in roles] == ["", "Contoso Ltd"] and notes[0]["tenant_name"] == ""


def test_malformed_probe_rows_show_no_id(ids):
    """A shape-violating row that carries ids in its fields is replaced by a fixed line: no id reaches the view."""
    from api import tools
    tid, wid = ids["tenant id"], ids["workspace id"]
    good = dataclasses.asdict(hp.ProbeResult("graph", tid, None, "ok", "read succeeded.", 1, (), None, "DEFENDER_RO", "ro",
                                             "Defender app", "configured label"))
    bad = [{**good, "status": tid, "detail": wid, "via": None}, {**good, "product": wid, "required": [[tid]]}, tid,
           {**good, "detail": 5, "tenant_id": tid, "tenant_name": tid}]
    view = tools._health_view([*bad, good], "manual-all", "t", up=("ro",))
    assert_no_ids({k: v for k, v in view.items() if k != "results"}, ids, "_health_view, malformed rows")
    assert_no_ids([r for r in view["results"] if r["credential"] == hv.UNREADABLE_CREDENTIAL], ids,
                  "malformed rows, replaced")
    run = {"ran": True, "trigger": "manual-all", "at": "t", "results": [*bad, good], "credentials": {"X": tid},
           "tiers": {"ro": "tested"}}
    out = hv.build_view([], [], run)
    assert_no_ids(out["credentials"], ids, "credential_cards, malformed entries")
    assert_no_ids(out["o365"], ids, "o365_view, malformed rows")


def test_loop_stall_recovery_line_shows_no_id(ids, ring):
    """The loop-stall line names the blocking frame by a short path: a path carrying an id never reaches the log."""
    import traceback
    from shared.loop_watchdog import recovery_message
    frame = traceback.FrameSummary(chr(92).join(["C:", "Users", ids["tenant id"], "pkg", "y.py"]), 72, "_resolve_pac_proxy")
    logging.getLogger("shared.loop_watchdog").warning(recovery_message(3.1, frame, "20:26:16"))
    assert ring.since(0), "the recovery line must reach the Activity Log"
    assert_no_ids(list(ring.since(0)), ids, "loop stall recovery line")


def test_toast_text_shows_no_id(ids, tmp_path):
    """The desktop toast carries the failure prose only: a whole id and a truncated one (msg[:120] can cut a GUID) are hidden."""
    from shared.troubleshooter import ErrorClass, Escalation, EscalatorConfig, ToastEscalator
    cut = ids["second tenant id"][:20]
    esc = Escalation(ErrorClass.SCOPE_MISSING, f"Insufficient privileges for {ids['tenant id']} and {cut}",
                     f"Check the role in {ids['tenant id']}", tenant_id=ids["tenant id"])
    text = ToastEscalator(EscalatorConfig(log_file=tmp_path / "t.log")).toast_text(esc)
    assert_no_ids(list(text), ids, "desktop toast")


def test_transport_failure_line_shows_no_id(ids, ring):
    """A transport failure (empty ReadError) logs a cause and a Fix clause; the per-call detail stays on disk."""
    from shared.pim_engine import log_pim_failure
    log_pim_failure("Per-tenant eligible enumeration", httpx.ReadError(""), detail=f"tenant={ids['tenant id']}")
    assert ring.since(0), "the transport failure must reach the Activity Log"
    assert_no_ids(list(ring.since(0)), ids, "transport failure line")
