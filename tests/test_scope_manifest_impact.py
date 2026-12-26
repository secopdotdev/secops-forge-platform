"""Credential-aware manifest helpers: exact missing names per credential, what a 403 points at, and the
impact on FORGE features; every row has an impact and every capability exists in the code."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from shared.platform import scope_manifest as sm
from tests._repo_files import repo_files

pytestmark = pytest.mark.repo_guard

ROOT = Path(__file__).resolve().parent.parent
AUD = "https://api.example.test"
SEC = "https://api.security.microsoft.com"
SC = "https://api.securitycenter.microsoft.com"
LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
M = (
    sm.ScopeRequirement("graph", AUD, "Need.All", "role", "", True, "/x", ("P_RO", "P_RW"), ("cap-a",)),
    sm.ScopeRequirement("graph", AUD, "Alt.One", "role", "g1", True, "/x", ("P_RO",), ("cap-b",)),
    sm.ScopeRequirement("graph", AUD, "Alt.Two", "role", "g1", True, "/x", ("P_RO",), ("cap-b",)),
    sm.ScopeRequirement("graph", AUD, "Write.All", "role", "", True, "/x", ("P_RW",), ("cap-c",)),
    sm.ScopeRequirement("graph", AUD, "Maybe.All", "role", "", False, "docs/x.md", ("P_RO",), ("cap-a",)),
    sm.ScopeRequirement("graph", "", "Reader", "rbac", "", True, "/x", ("P_RO",), ("cap-a",)),
)
CAPS = {"cap-a": ("Hunt", "Advanced hunting"), "cap-b": ("KPI", "Alert export"), "cap-c": ("IR", "Device isolation")}


def test_missing_for_is_per_credential_and_honours_groups():
    assert sm.missing_for("P_RO", AUD, frozenset(), M) == (("Alt.One | Alt.Two", "role", True), ("Need.All", "role", True))
    assert sm.missing_for("P_RO", AUD, frozenset({"Need.All", "Alt.Two"}), M) == ()
    assert sm.missing_for("P_RW", AUD, frozenset({"Need.All"}), M) == (("Write.All", "role", True),)
    assert sm.missing_for("P_RO", "https://other", frozenset(), M) == ()


def test_grants_for_lists_only_what_tokens_cannot_show():
    assert sm.grants_for("P_RO", "graph", M) == (("Reader", "rbac", True),)
    assert sm.grants_for("P_RW", "graph", M) == ()


def test_impact(monkeypatch):
    monkeypatch.setattr(sm, "CAPABILITIES", CAPS)
    assert sm.impact_for("P_RW", ["Write.All"], M) == ("cap-c",)
    assert sm.impact_for("P_RO", ["Alt.One | Alt.Two"], M) == ("cap-b",)
    assert sm.impact_for("P_RO", None, M) == ("cap-a", "cap-b")
    assert sm.impact_summary(("cap-c", "cap-a")) == "IR: Device isolation unavailable; Hunt: Advanced hunting unavailable"
    many = {f"c{i}": ("Hunt", "x" * 60) for i in range(9)}
    monkeypatch.setattr(sm, "CAPABILITIES", many)
    text = sm.impact_summary(list(many))
    assert len(text) <= 200 and text.endswith("more")


def test_missing_line_is_one_line_within_200():
    for names in (["A.Read.All"], ["A.Read.All", "B", "C"], ["X" * 150]):
        line = sm.missing_line("Defender read-only app", "DEFENDER_RO", names, "22222222-bbbb-4bbb-8bbb-000000000001")
        assert LINE.match(line) and len(line) <= 200, line


def test_scope_status_applies_rows_only_to_their_credentials():
    obs = {(AUD, "c-rw", "t"): frozenset({"Need.All"}), (AUD, "c-unknown", "t"): frozenset()}
    (p,) = sm.scope_status(obs, M, client_prefixes={"c-rw": "P_RW"})
    assert [(o["credential"], o["missing"]) for o in p["observations"]] == [("P_RW", ["Write.All"])]


def _build_category() -> str | None:
    """category= that shared/hunt/addons/_common.py build() passes to AddonSpec (a constant)."""
    tree = ast.parse((ROOT / "shared" / "hunt" / "addons" / "_common.py").read_text(encoding="utf-8"))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build")
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "AddonSpec":
            kw = {k.arg: k.value for k in node.keywords}
            if isinstance(kw.get("category"), ast.Constant):
                return kw["category"].value
    return None


def _addons() -> dict:
    """{addon id: category} from AddonSpec(...) calls, and from build("<id>", ...) calls (shared/hunt/addons/
    _common.py build() sets the category), in repo *_addon.py files, tracked or untracked-not-ignored (no import)."""
    files = repo_files(ROOT, "*_addon.py")
    out = {}
    build_category = _build_category()
    for rel in filter(None, files):
        for node in ast.walk(ast.parse((ROOT / rel).read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", "")
            if name == "AddonSpec":
                kw = {k.arg: k.value for k in node.keywords}
                if isinstance(kw.get("id"), ast.Constant):
                    cat = kw.get("category")
                    out[kw["id"].value] = cat.value if isinstance(cat, ast.Constant) else None
            elif name == "build" and node.args and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str):
                out[node.args[0].value] = build_category
    return out


def test_every_manifest_row_has_an_impact_that_exists():
    assert all(r.impact for r in sm.MANIFEST), [r.permission for r in sm.MANIFEST if not r.impact]
    assert {i for r in sm.MANIFEST for i in r.impact} <= set(sm.CAPABILITIES)


def test_capabilities_equal_the_research_table():
    research = ROOT / "docs" / "api-permissions.md"
    sec = research.read_text(encoding="utf-8").split("## Capability rows", 1)[1].split("\n## ", 1)[0]
    rows = {}
    for line in sec.splitlines():
        if not line.startswith("| ") or line.startswith("| capability") or not (set(line.replace("|", "").strip()) - set("-: ")):
            continue
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        rows[c[0].strip("`")] = (c[1], c[2])
    assert rows == sm.CAPABILITIES and rows


def test_every_capability_exists_in_the_code():
    addons = _addons()
    tracked = set(repo_files(ROOT))
    for cid, (area, title) in sm.CAPABILITIES.items():
        assert title and len(title) <= 60, cid
        if cid in addons:
            assert area == sm.AREAS.get(addons[cid]), (cid, area, addons[cid])
        else:
            path, _, line = cid.partition(":")
            assert path in tracked, f"{cid}: neither an addon id nor a tracked file"
            if line:
                assert int(line) <= len((ROOT / path).read_text(encoding="utf-8").splitlines()), cid


def test_addon_scan_sees_the_build_declared_hunt_ids():
    """D2: the seven hunt-* addons are declared with build("<id>", ...), not AddonSpec(id=...)."""
    addons = _addons()
    for cid in ("hunt-alerts-rollup", "hunt-hash", "hunt-host", "hunt-identity", "hunt-ip",
                "hunt-lateral-movement", "hunt-url"):
        assert addons.get(cid) == "hunt", cid


# D1: a row yields a missing verdict only when its markers are all verified. These run on the real table.

def test_defender_role_rows_never_yield_missing():
    """Empty roles claim on a DEFENDER_RW token: Machine.Isolate / Scan / RestrictExecution are not reported."""
    assert sm.missing_for("DEFENDER_RW", SC, frozenset(), sm.MANIFEST) == ()
    assert sm.missing_for("DEFENDER_RO", SEC, frozenset(), sm.MANIFEST) == ()


def test_unverified_markers_never_reported_missing_on_the_real_table():
    never = {r.permission for r in sm.MANIFEST
             if not r.verified or "UNVERIFIED" in (r.audience, r.permission)
             or (r.kind == "role" and r.product == "defender") or r.group.startswith("informational")}
    audiences = {r.audience for r in sm.MANIFEST}
    creds = {c for r in sm.MANIFEST for c in r.credentials}
    reported = {n for p in creds for a in audiences
                for name, _kind, _v in sm.missing_for(p, a, frozenset(), sm.MANIFEST) for n in name.split(" | ")}
    assert reported, "vacuous: no enforced row was checked"
    assert not (reported & never), sorted(reported & never)


def test_alert_list_alone_never_reports_alert_readwrite_missing():
    """Alert.Read.All-only token (the UNVERIFIED member of defender-alerts-list): no missing verdict."""
    assert "Alert.ReadWrite.All" not in {n for name, _, _ in sm.missing_for(
        "DEFENDER_RO", SEC, frozenset({"Alert.Read.All"}), sm.MANIFEST) for n in name.split(" | ")}


def test_scope_status_defender_only_is_not_checkable_not_missing():
    """D1 through scope_status: unverified Defender rows are listed as unverified, never as missing."""
    obs = {(SC, "c-rw", "t"): frozenset()}
    entries = {e["product"]: e for e in sm.scope_status(obs, sm.MANIFEST, client_prefixes={"c-rw": "DEFENDER_RW"})}
    d = entries["defender"]
    assert d["status"] == "not-checkable"
    assert all(o["missing"] == [] for o in d["observations"])
    # M-2: unverified lists only verified=False rows; an enforcement-blocked verified row is in not_enforced
    assert "Machine.Isolate" in d["not_enforced"] and "Machine.Isolate" not in d["unverified"]
    assert "Alert.Read.All" in entries["defender"]["unverified"]


# D4: informational* groups are never enforced, add no impact, and satisfy nothing.

def test_informational_rows_add_no_impact_and_enforce_nothing():
    assert sm.impact_for("DEFENDER_RO", ["AdvancedHunting.Read.All"], sm.MANIFEST) == ()
    assert sm.missing_for("DEFENDER_RO", SEC, frozenset({"AdvancedQuery.Read.All"}), sm.MANIFEST) == ()
    fixture = M + (sm.ScopeRequirement("graph", AUD, "Info.Read.All", "role", "informational-x", True,
                                       "/x", ("P_RO",), ("cap-z",)),)
    assert sm.impact_for("P_RO", None, fixture) == ("cap-a", "cap-b")
    assert ("Need.All", "role", True) in sm.missing_for("P_RO", AUD, frozenset({"Info.Read.All"}), fixture)


# D5: no row applies without a credential; the fixed behaviour is checked on the real table as well.

def test_scope_status_without_prefixes_never_reports_missing_on_the_real_table():
    GRAPH = "https://graph.microsoft.com"  # enforced Graph role rows live here, so an empty token would be short
    obs = {(GRAPH, "c", "t"): frozenset(), (SC, "c", "t"): frozenset(), (SEC, "c", "t"): frozenset(), (AUD, "c", "t"): frozenset()}
    entries = {e["product"]: e for e in sm.scope_status(obs, sm.MANIFEST)}
    assert entries["graph"]["observations"], "vacuous: no graph observation"
    for entry in entries.values():
        assert entry["status"] != "missing", entry["product"]
        assert all(o["credential"] is None and o["missing"] == [] for o in entry["observations"])


# scope_status builds `others` from sibling observations on the same (audience, tenant) and adds "via".
GRAPH = "https://graph.microsoft.com"
SIX = frozenset({"IdentityRiskEvent.Read.All", "IdentityRiskyUser.Read.All", "Organization.Read.All",
                 "SecurityAlert.Read.All", "SecurityIncident.Read.All", "ThreatHunting.Read.All"})
CP = {"c-d": "DEFENDER_RO", "c-g": "GRAPH_RO"}


def _graph(obs, prefixes=CP):
    (g,) = [e for e in sm.scope_status(obs, sm.MANIFEST, client_prefixes=prefixes) if e["product"] == "graph"]
    return g


def test_scope_status_via_for_graph_ro_holding_the_six_roles():
    g = _graph({(GRAPH, "c-d", "t"): frozenset(), (GRAPH, "c-g", "t"): SIX})
    d = next(o for o in g["observations"] if o["credential"] == "DEFENDER_RO")
    assert d["missing"] == [] and d["checked"] is True
    assert sorted((v["permission"], v["key"]) for v in d["via"]) == sorted((n, "GRAPH_RO") for n in SIX)
    alone = _graph({(GRAPH, "c-d", "t"): frozenset()})["observations"][0]
    assert alone["missing"] == sorted(SIX) and alone["via"] == []


def test_scope_status_different_tenant_still_missing():
    g = _graph({(GRAPH, "c-d", "t1"): frozenset(), (GRAPH, "c-g", "t2"): SIX})
    d = next(o for o in g["observations"] if o["credential"] == "DEFENDER_RO")
    assert d["missing"] == sorted(SIX) and d["via"] == [] and g["status"] == "missing"
    other = _graph({(GRAPH, "c-d", "t"): frozenset(), ("https://api.example.test", "c-g", "t"): SIX})
    assert other["observations"][0]["missing"] == sorted(SIX)      # same name on another audience satisfies nothing


def test_scope_status_shared_client_id_unattributed():
    g = _graph({(GRAPH, "c-d", "t"): frozenset(), (GRAPH, "c-shared", "t"): SIX})   # c-shared maps to no prefix
    assert [o["client_id"] for o in g["observations"]] == ["c-d"]
    assert g["observations"][0]["missing"] == sorted(SIX) and g["observations"][0]["via"] == []


def test_scope_status_mail_app_never_satisfied_by_a_sibling():
    g = _graph({(GRAPH, "c-m", "t"): frozenset(), (GRAPH, "c-g", "t"): frozenset({"Mail.Send", "Mail.ReadWrite"})},
               {"c-m": "MAIL", "c-g": "GRAPH_RO"})
    m = next(o for o in g["observations"] if o["credential"] == "MAIL")
    assert m["missing"] == ["Mail.Send"] and m["via"] == []


# flow-aware evaluator. A row whose kind's flow (role -> app, scp -> user) is not evidenced is never missing.
def _row(perm, kind, group="", creds=("P_MAIL",), verified=True):
    return sm.ScopeRequirement("graph", AUD, perm, kind, group, verified, "/x", creds, ("cap-a",))


TWINS = (_row("Mail.Send", "role", "mail"), _row("Mail.Send", "scp", "mail"))
APP, USER, BOTH = frozenset({"app"}), frozenset({"user"}), frozenset({"app", "user"})
NONE = frozenset()


def test_app_flow_with_empty_names_mail_group_is_not_tested_not_missing():
    assert sm.missing_for("P_MAIL", AUD, NONE, TWINS, flows=APP) == ()
    assert sm.untested_for("P_MAIL", AUD, NONE, TWINS, flows=APP) == (("Mail.Send", "scp", False),)
    assert sm.missing_for("P_MAIL", AUD, NONE, TWINS, flows=USER) == ()
    assert sm.untested_for("P_MAIL", AUD, NONE, TWINS, flows=USER) == (("Mail.Send", "role", False),)
    assert sm.missing_for("P_MAIL", AUD, NONE, TWINS, flows=NONE) == ()      # nothing evidenced: nothing judged


def test_app_flow_with_mail_send_role_is_granted():
    names = frozenset({"Mail.Send"})
    assert sm.missing_for("P_MAIL", AUD, names, TWINS, flows=APP) == ()
    assert sm.untested_for("P_MAIL", AUD, names, TWINS, flows=APP) == ()


def test_user_flow_with_scp_is_granted():
    names = frozenset({"Mail.Send"})
    assert sm.missing_for("P_MAIL", AUD, names, TWINS, flows=USER) == ()
    assert sm.untested_for("P_MAIL", AUD, names, TWINS, flows=USER) == ()


def test_group_missing_only_when_both_flows_evidenced_and_absent():
    assert sm.missing_for("P_MAIL", AUD, NONE, TWINS, flows=BOTH) == (("Mail.Send", "role", True),)
    assert sm.untested_for("P_MAIL", AUD, NONE, TWINS, flows=BOTH) == ()
    assert sm.missing_for("P_MAIL", AUD, NONE, TWINS + TWINS, flows=BOTH) == (("Mail.Send", "role", True),)  # duplicate rows
    differ = (_row("Role.A", "role", "g"), _row("Scp.B", "scp", "g"))       # members with different permission names
    assert sm.missing_for("P_MAIL", AUD, NONE, differ, flows=BOTH) == (("Role.A | Scp.B", "role", True),)
    assert sm.missing_for("P_MAIL", AUD, NONE, differ, flows=APP) == ()
    assert sm.untested_for("P_MAIL", AUD, NONE, differ, flows=APP) == (("Scp.B", "scp", False),)
    # held only in the flow its kind belongs to: the scp name under the app flow is not evidence for the group
    assert sm.missing_for("P_MAIL", AUD, frozenset({"Scp.B"}), differ, flows=APP) == ()
    assert sm.untested_for("P_MAIL", AUD, frozenset({"Scp.B"}), differ, flows=APP) == (("Scp.B", "scp", False),)
    assert sm.untested_for("P_MAIL", AUD, frozenset({"Scp.B"}), differ, flows=BOTH) == ()


def test_scp_name_under_app_flow_does_not_satisfy_a_role_only_row():
    rows = (_row("Role.Only", "role"), _row("Scp.Only", "scp"))
    assert sm.missing_for("P_MAIL", AUD, frozenset({"Scp.Only"}), rows, flows=APP) == (("Role.Only", "role", True),)
    assert sm.untested_for("P_MAIL", AUD, frozenset({"Scp.Only"}), rows, flows=APP) == (("Scp.Only", "scp", False),)
    # the role name alone under the user flow: the role row is not judged and not held either
    assert sm.missing_for("P_MAIL", AUD, frozenset({"Role.Only"}), rows, flows=USER) == (("Scp.Only", "scp", True),)
    assert sm.untested_for("P_MAIL", AUD, frozenset({"Role.Only"}), rows, flows=USER) == (("Role.Only", "role", False),)


def test_untested_for_lists_the_scp_twins():
    rows = (_row("Need.All", "role"),) + TWINS + (_row("Maybe.All", "scp", verified=False),)
    assert sm.untested_for("P_MAIL", AUD, NONE, rows) == (("Mail.Send", "scp", False),)   # default flows = app; unverified row is no verdict
    assert sm.untested_for("P_MAIL", AUD, NONE, rows, flows=APP) == (("Mail.Send", "scp", False),)
    assert sm.untested_for("P_MAIL", AUD, NONE, rows + rows, flows=APP) == (("Mail.Send", "scp", False),)   # no duplicates
    assert sm.untested_for("P_OTHER", AUD, NONE, rows) == ()


# Frozen from the code at base 68cbbf6c, before the flow change: missing_for for every real non-O365 prefix.
# (prefix, audience) -> the permission names missing when `names` is empty; omitting exactly one of the credential's
# names from an otherwise full set reports that name alone when it is in this tuple, else nothing.
G, SEC_A, SC_A = "https://graph.microsoft.com", "https://api.security.microsoft.com", "https://api.securitycenter.microsoft.com"
FROZEN = {
    ("DEFENDER_RO", SEC_A): (), ("DEFENDER_RO", SC_A): (),
    ("DEFENDER_RO", G): ("IdentityRiskEvent.Read.All", "IdentityRiskyUser.Read.All", "Organization.Read.All",
                         "SecurityAlert.Read.All", "SecurityIncident.Read.All", "ThreatHunting.Read.All"),
    ("DEFENDER_RW", "UNVERIFIED"): (), ("DEFENDER_RW", SEC_A): (), ("DEFENDER_RW", SC_A): (),
    ("DEFENDER_RW", G): ("SecurityIncident.ReadWrite.All",),
    ("GRAPH_RO", G): ("User.Read.All",),
    ("GRAPH_RW", G): ("CustomDetection.ReadWrite.All", "User.EnableDisableAccount.All", "User.Read.All"),
}
# others={GRAPH_RO: {User.Read.All, SecurityAlert.Read.All}, DEFENDER_RO: {ThreatHunting.Read.All}}, names empty, GRAPH audience.
FROZEN_OTHERS = {
    "DEFENDER_RO": ("IdentityRiskEvent.Read.All", "IdentityRiskyUser.Read.All", "Organization.Read.All",
                    "SecurityIncident.Read.All", "ThreatHunting.Read.All"),
    "DEFENDER_RW": ("SecurityIncident.ReadWrite.All",), "GRAPH_RO": ("User.Read.All",),
    "GRAPH_RW": ("CustomDetection.ReadWrite.All", "User.EnableDisableAccount.All", "User.Read.All")}


def _role(names):
    return tuple((n, "role", True) for n in names)


def test_role_only_rows_unchanged_with_default_flows():
    token_rows = [r for r in sm.MANIFEST if r.kind in ("role", "scp")]
    keys = {(p, r.audience) for r in token_rows for p in r.credentials if p != "MAIL"}
    assert keys == set(FROZEN)                                  # the snapshot covers every real non-O365 prefix
    for (p, aud), frozen in FROZEN.items():
        every = frozenset(r.permission for r in token_rows if p in r.credentials and r.audience == aud)
        for flows in ({}, {"flows": APP}):                       # explicit default flows == omitted
            assert sm.missing_for(p, aud, NONE, **flows) == _role(frozen), (p, aud)
            assert sm.missing_for(p, aud, every, **flows) == (), (p, aud)
            assert sm.untested_for(p, aud, NONE, **flows) == (), (p, aud)
            for n in every:
                assert sm.missing_for(p, aud, every - {n}, **flows) == (_role((n,)) if n in frozen else ()), (p, aud, n)
    others = {"GRAPH_RO": frozenset({"User.Read.All", "SecurityAlert.Read.All"}), "DEFENDER_RO": frozenset({"ThreatHunting.Read.All"})}
    for p, frozen in FROZEN_OTHERS.items():
        assert sm.missing_for(p, G, NONE, others=others, flows=APP) == _role(frozen), p
