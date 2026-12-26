"""The panel model: every expiry row, exact missing permission names with one-line fixes, UNVERIFIED kept
apart, and no token content ever."""
from __future__ import annotations

import base64
import json
import re
from datetime import date
from pathlib import Path

from shared import credential_expiry as ce
from shared import health_view as hv
from shared import token_claims as tc
from shared.platform import health_probes
from shared.platform import scope_manifest as sm

LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
T1 = "22222222-bbbb-4bbb-8bbb-000000000001"
C1 = "11111111-aaaa-4aaa-8aaa-000000000001"
GRAPH = "https://graph.microsoft.com"
M = (
    sm.ScopeRequirement("graph", GRAPH, "ThreatHunting.Read.All", "role", "", True, "/microsoftdocs/x", ("DEFENDER_RO",)),
    sm.ScopeRequirement("graph", GRAPH, "SecurityAlert.Read.All", "role", "g1", True, "/microsoftdocs/x", ("DEFENDER_RO",)),
    sm.ScopeRequirement("graph", GRAPH, "SecurityAlert.ReadWrite.All", "role", "g1", True, "/microsoftdocs/x", ("DEFENDER_RO",)),
    sm.ScopeRequirement("graph", GRAPH, "Maybe.Read.All", "role", "", False, "docs/SETUP-azure-admin.md"),
    sm.ScopeRequirement("sentinel", "", "Log Analytics Reader", "rbac", "", True, "/microsoftdocs/y"),
    sm.ScopeRequirement("crowdstrike", "", "Hosts: Read", "vendor-scope", "", False, "docs/SETUP.md"),
)
NOT_RUN = {"ran": False, "trigger": None, "at": None, "products": [], "results": [], "detail": "x: y. Fix: z."}


def _jwt(payload):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'none'})}.{enc(payload)}.sig"


def _platform(view, product):
    return next(p for p in view["platforms"] if p["product"] == product)


def test_every_known_expiry_is_in_the_model_with_a_label():
    view = hv.build_view(ce.expiry_statuses({"DEFENDER_RO_EXPIRES": "2026-10-20"}, date(2026, 10, 17)), [], NOT_RUN, M)
    rows = {r["key"]: r for r in view["expiry"]}
    assert set(rows) == set(ce.KNOWN_EXPIRY_KEYS)
    assert rows["DEFENDER_RO_EXPIRES"]["state"] == "due-7" and "3 day" in rows["DEFENDER_RO_EXPIRES"]["label"]
    assert rows["GRAPH_RO_EXPIRES"]["label"] == "no expiry recorded"
    assert "RW unlock" in rows["GRAPH_RW_EXPIRES"]["label"]          # rw_unlocked defaults to False


def test_every_missing_claim_permission_is_named_with_a_fix():
    tc.clear()
    tc.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": [], "upn": "canary@example.test"}))
    view = hv.build_view([], sm.scope_status(tc.snapshot(), M, client_prefixes={C1.lower(): "DEFENDER_RO"}), NOT_RUN, M)
    g = _platform(view, "graph")
    names = {m["permission"] for m in g["missing"]}
    assert names == {"ThreatHunting.Read.All", "SecurityAlert.Read.All | SecurityAlert.ReadWrite.All"}
    assert all(LINE.match(m["fix"]) and len(m["fix"]) <= 200 and m["tenant_id"] == T1 for m in g["missing"])
    assert [u["permission"] for u in g["unverified"]] == ["Maybe.Read.All"]
    assert "canary" not in json.dumps(view)
    tc.clear()


def test_probe_missing_access_names_the_documented_roles():
    run = {"ran": True, "trigger": "manual-all", "at": "t", "products": ["sentinel", "crowdstrike"], "results": [
        {"product": "sentinel", "tenant_id": T1, "workspace_id": "w", "status": "missing-access",
         "detail": "Sentinel workspace probe failed: HTTP 403. Fix: grant access.", "latency_ms": 1,
         "required": [["Log Analytics Reader", "rbac", True]]},
        {"product": "crowdstrike", "tenant_id": None, "workspace_id": None, "status": "missing-access",
         "detail": "CrowdStrike probe failed: HTTP 403. Fix: grant access.", "latency_ms": 1,
         "required": [["Hosts: Read", "vendor-scope", False]]}]}
    view = hv.build_view([], sm.scope_status({}, M), run, M)
    s, c = _platform(view, "sentinel"), _platform(view, "crowdstrike")
    assert [(m["permission"], m["source"]) for m in s["missing"]] == [("Log Analytics Reader", "probe 401/403")]
    assert c["missing"] == [] and [u["permission"] for u in c["unverified"]] == ["Hosts: Read"]
    assert view["health_check"]["ran"] is True and len(s["probe"]) == 1


def test_every_manifest_row_reaches_the_model_when_missing():
    """Renderer completeness: for each product, every verified requirement appears in missing and every
    unverified one in unverified when nothing is granted."""
    tc.clear()
    tc.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": []}))
    run = {"ran": True, "trigger": "manual-all", "at": "t", "products": ["sentinel"], "results": [
        {"product": "sentinel", "tenant_id": T1, "workspace_id": None, "status": "missing-access", "detail": "a: b. Fix: c.",
         "latency_ms": 1, "required": [[r.permission, r.kind, r.verified] for r in M if r.product == "sentinel"]}]}
    view = hv.build_view([], sm.scope_status(tc.snapshot(), M, client_prefixes={C1.lower(): "DEFENDER_RO"}), run, M)
    shown = set()
    for p in view["platforms"]:
        for m in p["missing"]:
            shown |= set(m["permission"].split(" | "))
        shown |= {u["permission"] for u in p["unverified"]}
    assert {r.permission for r in M} <= shown
    tc.clear()


def test_fix_line_shape():
    for kind in ("role", "scp", "rbac", "vendor-scope"):
        line = hv.fix_line("graph", "ThreatHunting.Read.All", kind, T1)
        assert LINE.match(line) and len(line) <= 200


def test_credential_cards_name_the_app_the_gaps_and_the_impact():
    creds = {"DEFENDER_RW": {"bundle": "rw", "product": "defender", "app_name": "SOC Responder", "app_name_source": "entra",
                             "status": "missing-access", "detail": "a: b. Fix: c.", "missing": ["Machine.Isolate"],
                             "unverified": [], "impact": "IR: Device isolation unavailable"},
             "FALCON_RO": {"bundle": "ro", "product": "crowdstrike", "app_name": "CrowdStrike read-only API client",
                           "app_name_source": "configured label", "status": "ok", "detail": "read succeeded.",
                           "missing": [], "unverified": [], "impact": ""}}
    run = {"ran": True, "trigger": "manual-all", "at": "t", "results": [], "credentials": creds,
           "tiers": {"ro": "tested", "rw": "locked"}}
    expiry = ce.expiry_statuses({"DEFENDER_RW_EXPIRES": "2026-10-20"}, date(2026, 10, 17))
    view = hv.build_view(expiry, [], run, M, expiry_keys={"DEFENDER_RW": "DEFENDER_RW_EXPIRES"}, rw_unlocked=True)
    ro, rw = view["credentials"]
    assert (ro["credential"], ro["status_label"], ro["app_name_note"] != "") == ("FALCON_RO", "Working", True)
    assert (rw["app_name"], rw["status_label"], rw["missing"], rw["impact"]) == (
        "SOC Responder", "Missing permission", ["Machine.Isolate"], "IR: Device isolation unavailable")
    assert rw["expiry"]["state"] == "due-7" and view["tiers"]["rw"]["label"] == "Locked: unlock to test"


def test_every_status_word_has_a_label():
    assert set(hv.STATUS_LABELS) == set(health_probes.SEVERITY) | {"locked"}
    assert all(hv.STATUS_LABELS[w].strip() for w in hv.STATUS_LABELS)


# ── Additional decisions ──────────────────────────────

def _run(results=(), credentials=None, tiers=None, ran=True):
    return {"ran": ran, "trigger": "manual-all", "at": "t", "results": list(results),
            "credentials": credentials or {}, "tiers": tiers or {}}


def test_sentinel_probe_missing_access_is_unverified_never_missing():
    """Real ProbeResult shape (verified False for the sentinel probe, I5): its names are never missing."""
    row = {"product": "sentinel", "tenant_id": T1, "workspace_id": "w", "status": "missing-access",
           "detail": "Sentinel workspace probe failed: HTTP 403. Fix: grant access. (probe UNVERIFIED).",
           "latency_ms": 1, "required": [["Log Analytics Reader", "rbac", True]], "verified": False,
           "credential": "SENTINEL_RO"}
    view = hv.build_view([], sm.scope_status({}, M), _run([row]), M)
    s = _platform(view, "sentinel")
    assert s["missing"] == []
    assert [(u["permission"], u["source"]) for u in s["unverified"]] == [
        ("Log Analytics Reader", "probe 401/403 (probe UNVERIFIED)")]


def test_unverified_probe_card_lists_its_names_as_unverified():
    creds = {"SENTINEL_RO": {"bundle": "ro", "product": "sentinel", "app_name": "Sentinel reader",
                             "app_name_source": "entra", "status": "missing-access", "detail": "x. (probe UNVERIFIED).",
                             "missing": ["Log Analytics Reader"], "unverified": [], "impact": "",
                             "verified": False}}
    view = hv.build_view([], [], _run(credentials=creds), M, expiry_keys={})
    (card,) = view["credentials"]
    assert card["missing"] == [] and card["unverified"] == ["Log Analytics Reader"] and card["verified"] is False


def test_vacuous_observation_is_not_ok():
    """A second tenant whose observation checked nothing must not make the platform read as "ok"."""
    tc.clear()
    tc.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": ["ThreatHunting.Read.All", "SecurityAlert.Read.All",
                                                            "SecurityAlert.ReadWrite.All"]}))
    other = "33333333-cccc-4ccc-8ccc-000000000003"
    tc.observe(GRAPH + "/.default", other, T1, _jwt({"roles": []}))
    # GRAPH_RO names no graph row in M, so its observation checks nothing (checked False), while DEFENDER_RO checks.
    scopes = sm.scope_status(tc.snapshot(), M, client_prefixes={C1.lower(): "DEFENDER_RO", other.lower(): "GRAPH_RO"})
    assert _platform(hv.build_view([], scopes, NOT_RUN, M), "graph")["claims_status"] == "not-checkable"
    tc.clear()


def test_not_enforced_rows_are_listed_and_never_missing():
    """Defender role rows (research section 7) and informational rows are never missing; they are listed."""
    extra = M + (
        sm.ScopeRequirement("defender", "https://api.security.microsoft.com", "AdvancedQuery.Read.All", "role", "",
                            True, "/microsoftdocs/x", ("DEFENDER_RO",)),
        sm.ScopeRequirement("graph", GRAPH, "AdvancedHunting.Read.All", "role", "informational-not-called", True,
                            "/microsoftdocs/x", ("DEFENDER_RO",)),
    )
    tc.clear()
    tc.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": []}))
    view = hv.build_view([], sm.scope_status(tc.snapshot(), extra, client_prefixes={C1.lower(): "DEFENDER_RO"}),
                         NOT_RUN, extra)
    d, g = _platform(view, "defender"), _platform(view, "graph")
    assert d["missing"] == [] and [(u["permission"], u["state"]) for u in d["unverified"]] == [
        ("AdvancedQuery.Read.All", "not_enforced")]
    assert "AdvancedHunting.Read.All" in {u["permission"] for u in g["unverified"]}
    assert "AdvancedHunting.Read.All" not in {m["permission"] for m in g["missing"]}
    tc.clear()


def test_missing_entries_name_the_credential_they_belong_to():
    tc.clear()
    tc.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": []}))
    view = hv.build_view([], sm.scope_status(tc.snapshot(), M, client_prefixes={C1.lower(): "DEFENDER_RO"}),
                         NOT_RUN, M)
    assert {m["credential"] for m in _platform(view, "graph")["missing"]} == {"DEFENDER_RO"}
    tc.clear()


def test_every_claims_word_has_a_label():
    """Each word scope_status emits, produced from real inputs (ok, missing, not-observed, not-checkable)."""
    prefixes = {C1.lower(): "DEFENDER_RO"}
    tc.clear()
    tc.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": ["ThreatHunting.Read.All", "SecurityAlert.Read.All",
                                                            "SecurityAlert.ReadWrite.All"]}))
    ok = {e["product"]: e["status"] for e in sm.scope_status(tc.snapshot(), M, client_prefixes=prefixes)}
    tc.clear()
    tc.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": []}))
    missing = {e["product"]: e["status"] for e in sm.scope_status(tc.snapshot(), M, client_prefixes=prefixes)}
    tc.clear()
    not_observed = {e["product"]: e["status"] for e in sm.scope_status({}, M, client_prefixes=prefixes)}
    produced = {ok["graph"], missing["graph"], not_observed["graph"], not_observed["sentinel"]}
    assert ok["graph"] == "ok" and missing["graph"] == "missing" and not_observed["graph"] == "not-observed"
    assert not_observed["sentinel"] == "not-checkable"
    assert produced == set(hv.CLAIMS_LABELS) == {"ok", "missing", "not-observed", "not-checkable"}


def test_every_platform_has_a_product_label():
    for product in set(health_probes.platforms()) | {r.product for r in sm.MANIFEST}:
        assert product in hv.PRODUCT_LABEL, product


def test_fix_line_stays_within_one_line_for_long_names():
    long_name = "Identity Protection GraphQL (identity-protection-graphql:write per repo docstring) " + "x" * 120
    for kind in ("role", "scp", "rbac", "vendor-scope"):
        line = hv.fix_line("crowdstrike", long_name, kind, T1)
        assert len(line) <= 200 and LINE.match(line), line


def test_fix_line_names_the_exact_permission_when_it_fits():
    line = hv.fix_line("defender", "Machine.Isolate", "role", T1)
    assert "Machine.Isolate" in line and line.endswith(".") and len(line) <= 200


def test_card_impact_is_never_blank():
    creds = {"FALCON_RO": {"bundle": "ro", "product": "crowdstrike", "app_name": "x", "app_name_source": "entra",
                           "status": "ok", "detail": "read succeeded.", "missing": [], "unverified": [], "impact": ""}}
    (card,) = hv.build_view([], [], _run(credentials=creds), M)["credentials"]
    assert card["impact"] == "none"


def test_invalid_expiry_value_is_never_echoed():
    secret = "sk-pasted-value-not-a-date"
    view = hv.build_view(ce.expiry_statuses({"GRAPH_RO_EXPIRES": secret}, date(2026, 10, 17)), [], NOT_RUN, M)
    row = next(r for r in view["expiry"] if r["key"] == "GRAPH_RO_EXPIRES")
    assert "not a valid YYYY-MM-DD date" in row["label"] and secret not in json.dumps(view)


def test_no_token_or_claim_content_in_the_model():
    tc.clear()
    token = _jwt({"roles": ["ThreatHunting.Read.All"], "upn": "canary@example.test", "appid": C1})
    tc.observe(GRAPH + "/.default", C1, T1, token)
    view = hv.build_view([], sm.scope_status(tc.snapshot(), M, client_prefixes={C1.lower(): "DEFENDER_RO"}), NOT_RUN, M)
    assert _platform(view, "graph")["via"]                    # the model carries via, and still no token content
    text = json.dumps(view)
    assert "canary" not in text and "eyJ" not in text and token not in text
    tc.clear()


# ── gate-clean module, (permission, state) keys, static labels, merge, grammar ──────────

def test_severity_is_the_probe_vocabulary_plus_locked():
    """I-1: the module carries its own literal; the test pins it to health_probes.SEVERITY (plus locked)."""
    assert hv._SEVERITY == health_probes.SEVERITY + ("locked",)


def test_module_never_names_the_probe_module():
    """I-1: tests/test_health_probes.py::test_only_the_post_routes_run_probes scans non-test source for these words."""
    text = (Path(hv.__file__)).read_text(encoding="utf-8")
    assert not re.search(r"\b(?:health_probes|run_probes)\b", text)


def test_same_name_in_two_states_keeps_each_state_and_credential_on_the_real_manifest():
    """I-2: Alert.ReadWrite.All is one name in two rows: DEFENDER_RO verified (not enforced for Defender) and
    DEFENDER_RW UNVERIFIED. Each keeps its own state and credential."""
    view = hv.build_view([], [], NOT_RUN)
    entries = [u for u in _platform(view, "defender")["unverified"] if u["permission"] == "Alert.ReadWrite.All"]
    assert {(u["state"], tuple(u["credentials"])) for u in entries} == {
        ("unverified", ("DEFENDER_RW",)), ("not_enforced", ("DEFENDER_RO",))}


def test_same_name_same_state_unions_its_credentials():
    m = (sm.ScopeRequirement("graph", GRAPH, "X.Read.All", "role", "", False, "docs/a.md", ("A_RO",)),
         sm.ScopeRequirement("graph", GRAPH, "X.Read.All", "role", "", False, "docs/b.md", ("B_RO",)))
    (u,) = _platform(hv.build_view([], [], NOT_RUN, m), "graph")["unverified"]
    assert u["state"] == "unverified" and u["credentials"] == ["A_RO", "B_RO"]


def test_static_requirements_are_labelled_and_never_missing():
    """I-3: a locked bundle's static names stay, labelled as static requirements; no result is ever invented."""
    view = hv.build_view([], [], NOT_RUN)
    assert all(p["missing"] == [] for p in view["platforms"])
    entries = [u for p in view["platforms"] for u in p["unverified"]]
    assert entries and all(u["static"] is True and u["wording"].startswith("needs ") for u in entries)
    machine = [u for u in _platform(view, "defender")["unverified"] if u["permission"] == "Machine.Isolate"]
    assert machine and machine[0]["credentials"] == ["DEFENDER_RW"] and machine[0]["state"] == "not_enforced"


def test_claim_and_probe_for_the_same_name_merge_into_one_entry():
    """M-1: one name, tenant and credential reported by token claims and by a 401/403 is one entry listing both."""
    tc.clear()
    tc.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": []}))
    run = {"ran": True, "trigger": "manual-all", "at": "t", "products": ["graph"], "results": [
        {"product": "graph", "tenant_id": T1, "workspace_id": None, "status": "missing-access", "detail": "a: b. Fix: c.",
         "latency_ms": 1, "required": [["ThreatHunting.Read.All", "role", True]], "credential": "DEFENDER_RO",
         "verified": True}]}
    view = hv.build_view([], sm.scope_status(tc.snapshot(), M, client_prefixes={C1.lower(): "DEFENDER_RO"}), run, M)
    hits = [m for m in _platform(view, "graph")["missing"] if m["permission"] == "ThreatHunting.Read.All"]
    assert len(hits) == 1 and hits[0]["sources"] == ["token claims", "probe 401/403"]
    assert hits[0]["source"] == "token claims and probe 401/403"
    tc.clear()


def test_unknown_status_word_is_named_not_defaulted():
    """M-5: a word with no label shows "Unknown status: <word>" everywhere a label is shown."""
    creds = {"FALCON_RO": {"bundle": "ro", "product": "crowdstrike", "app_name": "x", "app_name_source": "entra",
                           "status": "throttled", "detail": "d.", "missing": [], "unverified": [], "impact": ""}}
    scope = {"product": "graph", "status": "throttled", "observations": []}
    view = hv.build_view([], [scope], {"ran": True, "credentials": creds, "tiers": {"ro": "throttled"}}, M)
    assert view["credentials"][0]["status_label"] == "Unknown status: throttled"
    assert _platform(view, "graph")["claims_label"] == "Unknown status: throttled"
    assert view["tiers"]["ro"]["label"] == "Unknown status: throttled"


def test_fix_line_grammar_names_the_article():
    """M-6: the article follows the kind; the clipped form keeps the same grammar."""
    assert "lacks an application permission " in hv.fix_line("graph", "ThreatHunting.Read.All", "role", T1)
    assert "lacks a delegated permission " in hv.fix_line("graph", "ThreatHunting.Read.All", "scp", T1)
    assert "lacks an Azure RBAC role " in hv.fix_line("sentinel", "Log Analytics Reader", "rbac", T1)
    assert "lacks an API scope " in hv.fix_line("crowdstrike", "Hosts: Read", "vendor-scope", T1)
    long_name = "N" * 190
    for kind, article in (("role", "an application permission"), ("rbac", "an Azure RBAC role")):
        line = hv.fix_line("graph", long_name, kind, T1)
        assert article in line and "a an " not in line and "a application" not in line and "a Azure" not in line


def test_every_real_manifest_row_reaches_the_model_when_nothing_is_granted():
    """M-8, on the REAL manifest: every row is shown. Token rows are missing only where a token grants nothing;
    the rest are unverified or not_enforced; rbac and vendor-scope rows come through a probe's 401/403."""
    from shared.platform.health_probes import UNVERIFIED_PRODUCTS
    tc.clear()
    manifest = sm.MANIFEST
    creds = sorted({c for r in manifest for c in r.credentials})
    cids = {p: f"{i + 1:08x}-0000-4000-8000-{i + 1:012x}" for i, p in enumerate(creds)}
    audiences = {r.audience for r in manifest if r.kind in ("role", "scp") and r.audience.startswith("https://")}
    for p, cid in cids.items():
        for aud in audiences:
            tc.observe(aud + "/.default", cid, T1, _jwt({"roles": []}))
    scopes = sm.scope_status(tc.snapshot(), manifest, client_prefixes={cid: p for p, cid in cids.items()})
    results = []
    for r in manifest:
        if r.kind in ("role", "scp") or not r.credentials:
            continue
        for p in r.credentials:
            req = sm.grants_for(p, r.product, manifest)
            if req:
                results.append({"product": r.product, "tenant_id": T1, "workspace_id": None, "status": "missing-access",
                                "detail": "a: b. Fix: c.", "latency_ms": 1, "credential": p, "bundle": "ro",
                                "verified": r.product not in UNVERIFIED_PRODUCTS,
                                "required": [list(x) for x in req]})
    run = {"ran": True, "trigger": "manual-all", "at": "t", "products": sorted({x["product"] for x in results}),
           "results": results}
    view = hv.build_view([], scopes, run, manifest)
    shown = set()
    for p in view["platforms"]:
        for m in p["missing"]:
            shown |= set(m["permission"].split(" | "))
        shown |= {u["permission"] for u in p["unverified"]}
    assert {r.permission for r in manifest if not r.optional} <= shown
    assert "Mail.ReadWrite" not in shown      # optional: no indicator anywhere
    tc.clear()


def test_every_manifest_row_still_reaches_the_health_model():
    """Each MAIL/O365 row (role, scp, verified and UNVERIFIED) is shown, none dropped or merged away."""
    tc.clear()
    mail = [r for r in sm.MANIFEST if r.credentials == ("MAIL",)]
    cid = "0000000a-0000-4000-8000-00000000000a"
    tc.observe(GRAPH + "/.default", cid, T1, _jwt({"roles": []}))
    scopes = sm.scope_status(tc.snapshot(), sm.MANIFEST, client_prefixes={cid: "MAIL"})
    view = hv.build_view([], scopes, NOT_RUN, sm.MANIFEST)
    graph = _platform(view, "graph")
    shown = {u["permission"] for u in graph["unverified"]}
    for m in graph["missing"]:
        shown |= set(m["permission"].split(" | "))
    assert {r.permission for r in mail if r.verified and not r.optional} <= shown, "verified MAIL rows must be shown (missing)"
    assert "Mail.ReadWrite" not in shown, "the optional write permission shows nowhere"
    assert {r.permission for r in mail if not r.verified} <= shown, "UNVERIFIED MAIL rows must be shown (unverified)"
    assert {u["permission"] for u in graph["unverified"]} >= {"Mail.Send.Shared", "Mail.ReadWrite.Shared", "User.Read",
                                                              "Files.ReadWrite.All", "Sites.Selected"}
    tc.clear()


# ── W2 fail-back: cards and platforms list which key reaches each permission ───────────────────────

CRED = {"bundle": "ro", "product": "graph", "app_name": "SOC Reader", "app_name_source": "entra", "status": "ok",
        "detail": "read succeeded.", "missing": [], "unverified": [], "impact": ""}
_TH = "ThreatHunting.Read.All"


def _card(**over):
    run = _run(credentials={"DEFENDER_RO": {**CRED, **over}})
    return hv.build_view([], [], run, M)["credentials"][0]


def test_card_and_platform_carry_via():
    card = _card(via=[{"permission": _TH, "key": "GRAPH_RO", "audience": GRAPH}])
    assert card["via"] == [{"permission": _TH, "key": "GRAPH_RO", "audience": GRAPH,
                            "flow": "", "audience_label": "Microsoft Graph", "also_missing": False}]
    assert _card()["via"] == []                                  # a summary without via (older rows): empty, not absent
    tc.clear()
    tc.observe(GRAPH + "/.default", C1, T1, _jwt({"roles": [_TH]}))
    scopes = sm.scope_status(tc.snapshot(), M, client_prefixes={C1.lower(): "DEFENDER_RO"})
    g = _platform(hv.build_view([], scopes, NOT_RUN, M), "graph")
    tc.clear()
    assert g["via"] == [{"permission": _TH, "key": "DEFENDER_RO", "audience": GRAPH,
                         "flow": "", "audience_label": "Microsoft Graph", "also_missing": False}]
    assert _platform(hv.build_view([], [], NOT_RUN, M), "sentinel")["via"] == []


def test_via_has_labels_for_every_manifest_audience():
    audiences = {r.audience for r in sm.MANIFEST if r.audience.startswith("https://")}
    assert audiences and audiences <= set(hv.AUDIENCE_LABEL)
    assert hv.AUDIENCE_LABEL["https://api.securitycenter.microsoft.com"] == "Defender for Endpoint API"


def test_unknown_audience_renders_the_audience_string():
    card = _card(via=[{"permission": _TH, "key": "GRAPH_RO", "audience": "https://example.test/x"}])
    assert card["via"][0]["audience_label"] == "https://example.test/x"


def test_top_level_keys_unchanged():
    view = hv.build_view([], [], _run(credentials={"DEFENDER_RO": CRED}), M)
    assert set(view) == {"expiry", "platforms", "health_check", "credentials", "tiers", "o365"}


def test_via_is_not_held_everywhere_when_a_tenant_still_misses_it():
    """T1 holds the name, T2 does not: the summary lists it in missing AND via, so via says 'held in some tenant'."""
    other = _TH + ".Other"
    card = _card(status="missing-access", missing=[_TH], via=[{"permission": _TH, "key": "DEFENDER_RO", "audience": GRAPH},
                                                             {"permission": other, "key": "DEFENDER_RO", "audience": GRAPH}])
    assert {v["permission"]: v["also_missing"] for v in card["via"]} == {_TH: True, other: False}


def test_observed_ok_row_with_no_via_is_carried_unchanged():
    """'read succeeded': ok, nothing missing, via empty: the model invents no via entry for it."""
    card = _card(via=[])
    assert (card["status"], card["missing"], card["via"], card["detail"]) == ("ok", [], [], "read succeeded.")


# ── Flow states (untested pairs and via flow come from the probe summary) ───────────────────────

_MAIL_SKIP = dict(product="mail", status="skipped", missing=[], impact="", verified=True,
                  unverified=["Files.ReadWrite.All", "Mail.ReadWrite.Shared", "Mail.Send.Shared",
                              "Sites.Selected", "User.Read"],
                  untested=[{"permission": "Mail.Send", "kind": "scp"}],
                  detail="Mail.Send token: Mail.Send is not tested.")


def test_mail_card_lists_untested_with_reason_and_no_missing():
    card = _card(**_MAIL_SKIP)
    assert card["untested"] == [{"permission": "Mail.Send", "kind": "scp", "reason": "needs a signed-in user"}]
    names = {u["permission"] for u in card["untested"]}
    assert not names & {"Mail.Send.Shared", "Mail.ReadWrite.Shared", "User.Read", "Files.ReadWrite.All", "Sites.Selected"}
    assert not names & set(card["missing"])
    assert card["unverified"] == _MAIL_SKIP["unverified"], "unverified is unchanged (T36 de-duplicates)"
    assert card["detail"] == _MAIL_SKIP["detail"], "the observed-token sentence is carried, not dropped"
    role = _card(**dict(_MAIL_SKIP, untested=[{"permission": "Mail.Send", "kind": "role"}]))["untested"]
    assert role == [{"permission": "Mail.Send", "kind": "role", "reason": "no application role held"}]


def test_skipped_card_has_no_email_impact():
    assert _card(**{**_MAIL_SKIP, "impact": "email"})["impact"] == hv.NO_IMPACT
    assert _card(status="missing-access", missing=[_TH], impact="x", untested=[{"permission": "A", "kind": "scp"}])[
        "untested"] == [], "only a skipped card lists untested"
    assert _card(status="missing-access", missing=[_TH], impact="x")["impact"] == "x"
    assert _card()["untested"] == []


def test_mixed_ok_and_skipped_defender_card_is_unchanged():
    """Defender ok tenant + skipped Lighthouse tenant: summary status skipped, not-enforced names in unverified, no untested."""
    card = _card(product="defender", status="skipped", unverified=["AdvancedQuery.Read.All", "Alert.Read.All"],
                 untested=[])
    assert card["untested"] == [] and card["unverified"] == ["AdvancedQuery.Read.All", "Alert.Read.All"]


def test_via_carries_flow():
    card = _card(via=[{"permission": "Mail.Send", "key": "MAIL", "audience": GRAPH, "flow": "app"},
                      {"permission": "Mail.Send", "key": "OTHER", "audience": GRAPH, "flow": "user"},
                      {"permission": "X", "key": "MAIL", "audience": GRAPH}])
    assert [v["flow"] for v in card["via"]] == ["app", "user", ""]
    tc.clear()
    cid = "0000000a-0000-4000-8000-00000000000a"
    tc.observe(GRAPH + "/.default", cid, T1, _jwt({"roles": ["Mail.Send"]}))
    scopes = sm.scope_status(tc.snapshot(), sm.MANIFEST, client_prefixes={cid: "MAIL"}, by_flow=tc.snapshot_by_flow())
    g = _platform(hv.build_view([], scopes, NOT_RUN, sm.MANIFEST), "graph")
    tc.clear()
    assert [v["flow"] for v in g["via"] if v["permission"] == "Mail.Send"] == ["app"]


def test_every_manifest_row_still_reaches_the_model():
    """A skipped card keeps every name it was given: dropping the untested pair or an unverified name fails."""
    card = _card(**_MAIL_SKIP)
    shown = {u["permission"] for u in card["untested"]} | set(card["unverified"]) | set(card["missing"])
    assert shown == {"Files.ReadWrite.All", "Mail.Send", "Mail.ReadWrite.Shared", "Mail.Send.Shared",
                     "Sites.Selected", "User.Read"}
    assert len(card["untested"]) == len(_MAIL_SKIP["untested"])


# ── The signed-in user's rows are one credential card (flow "user") ────────────────────────────────

def test_signed_in_user_rows_make_a_credential_card():
    from dataclasses import asdict
    hp = health_probes
    user = hp.ProbeResult("signed_in_user", "t", None, "ok", "Signed-in user token: ok.", None, (), None,
                          "SIGNED_IN_USER", "user", "FORGE sign-in app", "configured label",
                          via=(("Mail.Send", "SIGNED_IN_USER", GRAPH), ("User.Read", "SIGNED_IN_USER", GRAPH)))
    app = hp.ProbeResult("graph", "t", None, "ok", "read succeeded.", 5, (), None, "GRAPH_RO", "ro", "SOC Graph",
                         "entra", via=(("Organization.Read.All", "GRAPH_RO", GRAPH),))
    summary = hp.credential_summary([asdict(user), asdict(app)])
    cards = {c["credential"]: c for c in hv.credential_cards(summary, [], {})}
    card = cards["SIGNED_IN_USER"]
    assert (card["bundle"], card["app_name"], card["status"]) == ("user", "FORGE sign-in app", "ok")
    assert [(v["permission"], v["flow"]) for v in card["via"]] == [("Mail.Send", "user"), ("User.Read", "user")]
    assert [v["flow"] for v in cards["GRAPH_RO"]["via"]] == ["app"]     # F5: only the signed-in user's names are user-flow


# ── The signed-in user's observed O365 section (pure; reads the stored rows, no GET-time cache read) ──

from dataclasses import asdict  # noqa: E402

from shared.platform import user_probes as up  # noqa: E402

APP = "SOC Sign-in App"
SU = up.SIGNED_IN_USER


def _urow(status="ok", detail="Microsoft Graph via signed-in user (SOC Sign-in App): ok.", names=(), required=(),
          untested=(), key=SU, app=APP):
    r = health_probes.ProbeResult("signed_in_user", "t", None, status, detail, None, tuple(required), None, SU, "user",
                                  app, "configured label", via=tuple((n, key, GRAPH) for n in names),
                                  untested=tuple(untested))
    return asdict(r)


def _mail_line(delegated, roles, name="Mail Sender"):
    return up.app_facts_line("mail", up.AppFacts(name, delegated, roles), name)


def _mail_row(delegated=frozenset({"Mail.Send"}), roles=0, name="Mail Sender", **over):
    return _urow(detail=_mail_line(delegated, roles, name), names=sorted(delegated or ()), key="MAIL_CLIENT_ID", **over)


def _good_rows():
    return [_urow(names=["User.Read"]),
            _urow(detail="Office 365 via signed-in user (SOC Sign-in App): ok.", names=["Mail.Send", "Mail.ReadWrite", "User.Read"],
                  required=[("Sites.Selected", "scp", True)])]


def _o365(rows, app_names=None, at="2026-10-24T01:00:00+00:00"):
    run = {"ran": True, "trigger": "manual-all", "at": at, "results": rows, "credentials": {}, "tiers": {}}
    return hv.build_view([], [], run, M, mail_app_names=app_names)["o365"]


def _feature(o365, perm):
    return next(f for f in o365["features"] if f["permission"] == perm)


def test_no_user_rows_everything_delegated_is_not_tested():
    o = hv.build_view([], [], NOT_RUN, M)["o365"]
    assert o["delegated"]["state"] == "not-tested" and o["delegated"]["reason"] == "run the health check"
    assert [f["permission"] for f in o["features"]] == [p for _n, p in hv.O365_FEATURES if p != "Mail.ReadWrite"]
    assert {f["delegated"] for f in o["features"]} == {"not-tested"} == {f["application"] for f in o["features"]}
    assert o["flow_used"] == "none" and "sign in to FORGE" in o["flow_note"]
    assert o["mail_app"]["delegated_grants"] is None and o["mail_app"]["application_permissions"] == "not-tested"


def test_no_cached_account_row_gives_not_tested_sign_in_to_forge():
    rows = [_urow("skipped", up._NO_CACHED_SIGN_IN)] * 2
    o = _o365(rows)
    assert o["delegated"]["state"] == "not-tested" and o["delegated"]["reason"] == "sign in to FORGE"
    assert {f["delegated"] for f in o["features"]} == {"not-tested"}
    assert o["mail_app"]["delegated_grants"] is None, "no Graph sign-in means no grant rows: not tested"


def test_user_row_via_marks_held_and_required_marks_absent_and_names_the_app_label():
    o = _o365(_good_rows())
    assert o["delegated"] == {"state": "observed", "reason": "", "app_label": APP, "at": "2026-10-24T01:00:00+00:00"}
    assert [(f["permission"], f["delegated"]) for f in o["features"]] == [
        ("Mail.Send", "held"), ("Mail.ReadWrite", "held"), ("Mail.Send.Shared", "not-tested"),
        ("Mail.ReadWrite.Shared", "not-tested"), ("Files.ReadWrite.All", "not-tested"), ("Sites.Selected", "absent"),
        ("User.Read", "held")]
    manifest_only = [_urow(names=["User.Read"])]        # a manifest name is a label, never a result (decision 7)
    assert _feature(_o365(manifest_only), "Mail.Send")["delegated"] == "not-tested"


def test_optional_mail_readwrite_feature_shows_only_when_held_delegated_or_application():
    absent = [_urow(names=["User.Read"], required=[("Mail.ReadWrite", "scp", True)])]    # even if a row said refused
    assert "Mail.ReadWrite" not in {f["permission"] for f in _o365(absent)["features"]}
    assert "Mail.ReadWrite" not in {f["permission"] for f in _o365(_good_rows()[:1], app_names=frozenset({"Mail.Send"}))["features"]}
    assert _feature(_o365(_good_rows()), "Mail.ReadWrite")["delegated"] == "held"
    assert _feature(_o365(_good_rows()[:1], app_names=frozenset({"Mail.ReadWrite"})), "Mail.ReadWrite")["application"] == "held"
    o = hv.build_view([], [], _run(results=_good_rows()[:1]), M, mail_app_names=frozenset({"Mail.Send"}),
                      mail_app_some=frozenset({"Mail.Send", "Mail.ReadWrite"}))["o365"]
    assert _feature(o, "Mail.ReadWrite")["application"] == "partial"


def test_a_held_name_outside_O365_FEATURES_is_still_listed():
    rows = [_urow(names=["User.Read", "Calendars.Read"])]
    o = _o365(rows)
    extra = _feature(o, "Calendars.Read")
    assert extra["feature"] == "Calendars.Read" and extra["delegated"] == "held"
    other = [_urow(names=["AdvancedQuery.Read"])]
    other[0]["via"] = [("AdvancedQuery.Read", SU, "https://api.security.microsoft.com")]    # another audience: not O365
    assert "AdvancedQuery.Read" not in {f["permission"] for f in _o365(other)["features"]}


def test_application_state_comes_from_the_mail_app_flow_observation():
    o = _o365(_good_rows(), app_names=frozenset({"Mail.Send", "Sites.Selected"}))
    assert (_feature(o, "Mail.Send")["application"], _feature(o, "Sites.Selected")["application"],
            _feature(o, "Mail.ReadWrite")["application"]) == ("held", "held", "absent")
    assert {f["application_key"] for f in o["features"]} == {"MAIL_CLIENT_ID"}
    assert {f["application"] for f in _o365(_good_rows(), app_names=None)["features"]} == {"not-tested"}


def test_line_format_is_permission_via_delegated_signed_in_user_token_client_or_application_key():
    f = _feature(_o365(_good_rows()), "Mail.Send")
    assert f["line"] == f"Mail.Send via delegated: signed-in user token ({APP}) | application: MAIL_CLIENT_ID"


def test_flow_used_application_when_the_app_holds_mail_send():
    o = _o365(_good_rows(), app_names=frozenset({"Mail.Send"}))
    assert o["flow_used"] == "application" and "decided at send time by the call result" in o["flow_note"]


def test_flow_used_delegated_when_only_the_user_rows_hold_it():
    o = _o365(_good_rows(), app_names=frozenset({"Mail.ReadWrite"}))
    assert o["flow_used"] == "delegated" and "decided at send time by the call result" in o["flow_note"]


def test_flow_used_none_names_the_fix_and_says_the_send_decides():
    never = _o365([_urow("skipped", up._NO_CACHED_SIGN_IN)])
    assert never["flow_used"] == "none" and "sign in to FORGE" in never["flow_note"]
    refused = _o365([_urow(names=["User.Read"], required=[("Mail.Send", "scp", True)])])
    assert refused["flow_used"] == "none" and f"ask an admin to consent Mail.Send on {APP}" in refused["flow_note"]
    for o in (never, refused, hv.build_view([], [], NOT_RUN, M)["o365"]):
        assert "decided at send time by the call result" in o["flow_note"] and "\n" not in o["flow_note"]


def test_model_has_no_token_or_secret_content():
    view = hv.build_view([], [], _run(results=_good_rows() + [_mail_row()]), M, mail_app_names=frozenset({"Mail.Send"}))
    text = json.dumps(view)
    assert "eyJ" not in text and not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text)
    assert "client_id" not in json.dumps(view["o365"]), "no new client-id text in the section"


def test_signed_in_user_card_is_built_from_the_user_rows():
    rows = _good_rows()
    summary = health_probes.credential_summary(rows)
    run = _run(results=rows, credentials=summary)
    card = next(c for c in hv.build_view([], [], run, M)["credentials"] if c["credential"] == SU)
    assert (card["bundle"], card["app_name"], card["status"]) == ("user", APP, "ok")
    assert {v["permission"] for v in card["via"]} == {"User.Read", "Mail.Send", "Mail.ReadWrite"}
    assert {v["flow"] for v in card["via"]} == {"user"}


def test_mail_app_line_says_no_application_permission_granted_delegated_grants_exist_app_only_unavailable():
    o = _o365(_good_rows() + [_mail_row(frozenset({"Mail.Send"}), 0)])
    m = o["mail_app"]
    assert "no application permission granted; delegated grants exist; app-only send unavailable" in m["line"]
    assert (m["application_permissions"], m["delegated_grants"]) == ("none-granted", ["Mail.Send"])
    assert o["flow_used"] == "delegated"
    granted = _o365(_good_rows() + [_mail_row(frozenset({"Mail.Send"}), 3)])["mail_app"]
    assert granted["application_permissions"] == "granted"
    spoof = _mail_row(frozenset(), 2, name="no application permission granted")      # a tenant-controlled name labels, never decides
    assert _o365(_good_rows() + [spoof])["mail_app"]["application_permissions"] == "granted"


def test_mail_app_not_read_is_not_tested_and_invents_nothing():
    m = _o365(_good_rows())["mail_app"]                    # Graph signed in, but no MAIL app row was recorded
    assert m["delegated_grants"] is None and m["application_permissions"] == "not-tested"
    assert "not tested" in m["line"] and "no delegated grants" not in m["line"].lower()
    # a failed delegated-grants read is marked on the row (untested "Delegated grants"): None, never an empty list
    failed = _urow("skipped", _mail_line(frozenset(), 0), key="MAIL_CLIENT_ID", untested=[("Delegated grants", "scp")])
    f = _o365(_good_rows() + [failed])["mail_app"]
    assert f["delegated_grants"] is None and "not tested" in f["line"] and "no delegated grants" not in f["line"].lower()
    assert f["application_permissions"] == "none-granted"
    read_empty = _o365(_good_rows() + [_mail_row(frozenset(), 0)])["mail_app"]
    assert read_empty["delegated_grants"] == []


def test_mail_client_credential_summary_entry_is_presented_as_delegated_grants_on_the_mail_app():
    rows = _good_rows() + [_mail_row(frozenset({"Mail.Send", "Mail.ReadWrite"}), 0)]
    via = health_probes.credential_summary(rows)[SU]["via"]
    assert {v["flow"] for v in via if v["key"] == "MAIL_CLIENT_ID"} == {"app"} and {v["flow"] for v in via if v["key"] == SU} == {"user"}
    o = _o365(rows)
    assert o["mail_app"]["delegated_grants"] == ["Mail.ReadWrite", "Mail.Send"]
    assert o["flow_used"] == "delegated", "MAIL_CLIENT_ID grants are the MAIL app's, not the signed-in user's token"
    only_mail = _o365([_urow("skipped", up._NO_CACHED_SIGN_IN), _mail_row()])
    assert _feature(only_mail, "Mail.Send")["delegated"] == "not-tested"


def test_the_signed_in_user_is_not_a_permissions_platform():
    """M-1: the rows are shown by the credential card and the O365 section, never as a 'Permissions by platform' box."""
    rows = _good_rows()
    run = _run(results=rows, credentials=health_probes.credential_summary(rows))
    view = hv.build_view([], [], run, M)
    assert "signed_in_user" not in {p["product"] for p in view["platforms"]}
    assert any(c["credential"] == SU for c in view["credentials"])


# ── Follow-up ──────────────────────────────────────────────────────────────────────────────────────

def test_signed_in_but_mail_send_not_observed_does_not_say_sign_in_to_forge():
    o = _o365([_urow(names=["User.Read"])])          # the sign-in worked; no Mail.Send call result either way
    assert o["delegated"]["state"] == "observed" and o["flow_used"] == "none"
    assert "sign in to FORGE" not in o["flow_note"] and "could not be confirmed" in o["flow_note"]
    assert "run the health check" in o["flow_note"] and "decided at send time by the call result" in o["flow_note"]


def test_an_unverified_required_name_is_not_shown_as_absent():
    o = _o365([_urow(names=["User.Read"], required=[("Files.ReadWrite.All", "scp", False), ("Sites.Selected", "scp", True)])])
    assert _feature(o, "Files.ReadWrite.All")["delegated"] == "not-tested"
    assert _feature(o, "Sites.Selected")["delegated"] == "absent"


def test_observed_app_names_beat_the_mail_row_text_for_application_permissions():
    rows = _good_rows() + [_mail_row(frozenset({"Mail.Send"}), 0)]       # the row text says none granted
    assert _o365(rows)["mail_app"]["application_permissions"] == "none-granted"
    assert _o365(rows, app_names=frozenset({"Mail.ReadWrite"}))["mail_app"]["application_permissions"] == "granted"
    assert _o365(_good_rows(), app_names=frozenset({"Mail.ReadWrite"}))["mail_app"]["application_permissions"] == "granted"


def test_an_ok_row_without_names_still_counts_as_an_observed_sign_in():
    o = _o365([_urow("ok", names=[])])
    assert o["delegated"]["state"] == "observed" and o["delegated"]["reason"] == ""
    assert {f["delegated"] for f in o["features"]} == {"not-tested"}


# ── The Graph row decides the O365 section, not any other audience's row ───────────────────────

_GRAPH_EXPIRED = ("Microsoft Graph via signed-in user: sign-in expired (Conditional Access sign-in frequency). "
                  "Fix: sign in to FORGE again")
_ARM_OK = "Azure Resource Manager via signed-in user (SOC Sign-in App): silent sign-in succeeded; 3 permission names in the token."


def test_an_expired_graph_row_wins_over_another_audience_that_is_ok():
    o = _o365([_urow("auth_error", _GRAPH_EXPIRED), _urow("ok", _ARM_OK)])
    assert o["delegated"]["state"] == "not-tested" and o["delegated"]["reason"] == "sign in to FORGE"
    assert o["flow_used"] == "none" and "sign in to FORGE" in o["flow_note"]
    assert "run the health check again" not in o["flow_note"]


def test_a_working_graph_row_stays_observed_when_another_audience_expired():
    arm_expired = "Azure Resource Manager via signed-in user: sign-in expired (Conditional Access sign-in frequency). Fix: sign in to FORGE again"
    o = _o365([_urow("ok", names=["User.Read"]), _urow("auth_error", arm_expired)])
    assert o["delegated"]["state"] == "observed" and "run the health check again" in o["flow_note"]


def test_rows_without_a_graph_row_still_count_by_any_ok_audience_row():
    assert _o365([_urow("ok", _ARM_OK)])["delegated"]["state"] == "observed"


def test_mail_application_partial_when_only_some_tenants_hold_the_name():
    o = hv.o365_view(_good_rows(), frozenset({"Mail.ReadWrite"}), "t",
                     mail_app_some=frozenset({"Mail.Send", "Mail.ReadWrite"}))
    states = {f["permission"]: f["application"] for f in o["features"]}
    assert states["Mail.Send"] == "partial" and states["Mail.ReadWrite"] == "held" and states["Sites.Selected"] == "absent"
    assert o["flow_used"] == "delegated"          # the user token holds Mail.Send; the partial app never claims the flow
    assert hv.o365_view(_good_rows(), frozenset({"Mail.Send"}), "t")["flow_used"] == "application"
