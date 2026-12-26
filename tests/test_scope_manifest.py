"""The scope manifest equals the vendor-cited research table; the comparator never invents a verdict."""
from __future__ import annotations

from pathlib import Path

import pytest

from shared.platform import scope_manifest as sm

ROOT = Path(__file__).resolve().parent.parent
RESEARCH = ROOT / "docs" / "api-permissions.md"


def research_rows() -> list[tuple]:
    sec = RESEARCH.read_text(encoding="utf-8").split("## Manifest rows", 1)[1].split("\n## ", 1)[0]
    rows = []
    for line in sec.splitlines():
        if not line.startswith("| ") or line.startswith("| product") or not (set(line.replace("|", "").strip()) - set("-: ")):
            continue
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        rows.append((c[0], c[1], c[2].strip("`"), c[3], c[4], c[8] == "yes", c[6],
                     tuple(filter(None, c[9].split(", "))), tuple(filter(None, c[10].split(", ")))))
    return rows


def test_manifest_equals_the_research_table():
    mine = [(r.product, r.audience, r.permission, r.kind, r.group, r.verified, r.source, r.credentials, r.impact)
            for r in sm.MANIFEST]
    assert sorted(mine) == sorted(research_rows()) and len(mine) == len(set(mine)) > 0


def test_every_manifest_row_is_cited():
    """Vendor citation when verified; the repo doc the candidate came from when UNVERIFIED. Never blank."""
    assert all(r.source.strip() for r in sm.MANIFEST)


def test_products_are_validated():
    """D3: product must be in PRODUCTS, which accepts sentinel_ingest; there is no Enum."""
    assert "sentinel_ingest" in sm.PRODUCTS
    with pytest.raises(ValueError, match="not in PRODUCTS"):
        sm.ScopeRequirement("not-a-product", "x", "X.Read.All", "role", "", True)


AUD = "https://api.example.test"
P_RO = ("P_RO",)
# Fixture rows use real PRODUCTS names (D3); "graph" carries the token-checkable rows.
M = (
    sm.ScopeRequirement("graph", AUD, "Need.All", "role", "", True, credentials=P_RO),
    sm.ScopeRequirement("graph", AUD, "Alt.One", "role", "g1", True, credentials=P_RO),
    sm.ScopeRequirement("graph", AUD, "Alt.Two", "role", "g1", True, credentials=P_RO),
    sm.ScopeRequirement("graph", AUD, "Maybe.All", "role", "", False, credentials=P_RO),
    sm.ScopeRequirement("graph", "https://management.azure.com", "Reader", "rbac", "", True, credentials=P_RO),
    sm.ScopeRequirement("crowdstrike", "", "Some RBAC role", "rbac", "", True, credentials=P_RO),
)


def test_ok_when_required_and_one_alternative_present():
    (p, q) = sm.scope_status({(AUD, "c", "t"): frozenset({"Need.All", "Alt.Two"})}, M,
                             client_prefixes={"c": "P_RO"})
    assert p["status"] == "ok" and p["observations"][0]["missing"] == []
    assert p["unverified"] == ["Maybe.All"] and p["not_checkable"] == ["Reader (rbac)"]
    assert q["status"] == "not-checkable"


def test_missing_lists_required_and_unmet_groups():
    (p, _q) = sm.scope_status({(AUD, "c", "t"): frozenset()}, M, client_prefixes={"c": "P_RO"})
    assert p["status"] == "missing" and p["observations"][0]["missing"] == ["Alt.One | Alt.Two", "Need.All"]


def test_not_observed_without_a_token():
    (p, _q) = sm.scope_status({}, M, client_prefixes={"c": "P_RO"})
    assert p["status"] == "not-observed" and p["observations"] == []


def test_no_client_prefix_applies_no_row():
    """D5: with no credential attribution no row applies, so the verdict is never ok or missing."""
    (p, _q) = sm.scope_status({(AUD, "c", "t"): frozenset()}, M)
    assert p["status"] == "not-checkable"
    assert p["observations"][0]["credential"] is None and p["observations"][0]["missing"] == []


def test_group_with_an_unverified_member_yields_no_missing_verdict():
    """D4: a non-blank group holding an UNVERIFIED member never yields missing, so a token holding only the
    verified-or-unverified alternative is not reported short."""
    rows = (
        sm.ScopeRequirement("graph", AUD, "Alert.Read.All", "role", "g", False, credentials=P_RO),
        sm.ScopeRequirement("graph", AUD, "Alert.ReadWrite.All", "role", "g", True, credentials=P_RO),
    )
    assert sm.missing_for("P_RO", AUD, frozenset({"Alert.Read.All"}), rows) == ()
    assert sm.missing_for("P_RO", AUD, frozenset(), rows) == ()


def test_any_one_suffices_only_among_fully_verified_members():
    rows = (
        sm.ScopeRequirement("graph", AUD, "Alt.One", "role", "g1", True, credentials=P_RO),
        sm.ScopeRequirement("graph", AUD, "Alt.Two", "role", "g1", True, credentials=P_RO),
    )
    assert sm.missing_for("P_RO", AUD, frozenset({"Alt.Two"}), rows) == ()
    assert sm.missing_for("P_RO", AUD, frozenset(), rows) == (("Alt.One | Alt.Two", "role", True),)


def test_defender_scp_row_yields_no_verdict():
    """M-1: the Defender no-verdict rule keys on product for token kinds, so an scp row is covered too."""
    rows = (sm.ScopeRequirement("defender", AUD, "Scoped.Read.All", "scp", "", True, credentials=P_RO),)
    assert sm.missing_for("P_RO", AUD, frozenset(), rows) == ()


def test_unverified_audience_on_a_non_defender_row_yields_no_verdict():
    """(e): audience UNVERIFIED with verified=True is a marker; the row never yields a missing verdict."""
    rows = (sm.ScopeRequirement("graph", "UNVERIFIED", "Some.Read.All", "role", "", True, credentials=P_RO),)
    assert sm.missing_for("P_RO", "UNVERIFIED", frozenset(), rows) == ()


def test_names_as_a_str_are_refused():
    """M-6: a str would make membership a substring test; both entry points refuse it."""
    with pytest.raises(TypeError):
        sm.missing_for("P_RO", AUD, "Need.All", M)
    with pytest.raises(TypeError):
        sm.scope_status({(AUD, "c", "t"): "Need.All"}, M, client_prefixes={"c": "P_RO"})


def test_product_ok_needs_a_checked_observation_and_no_missing():
    """M-4: ok only when at least one observation checked rows and none is missing; an observation that checked
    nothing is visible as checked=False."""
    (p, _q) = sm.scope_status({(AUD, "c", "t"): frozenset({"Need.All", "Alt.One"})}, M, client_prefixes={"c": "P_RO"})
    assert p["status"] == "ok" and p["observations"][0]["checked"] is True
    (p, _q) = sm.scope_status({(AUD, "c", "t"): frozenset()}, M, client_prefixes={"c": "P_RW"})
    assert p["status"] == "not-checkable" and p["observations"][0]["checked"] is False


# Fail-back relation. `others` = permission names held by sibling apps on the SAME audience and tenant
# (None = not loaded). The manifest only says what MAY satisfy a row; the live result stays the arbiter.
GRAPH = "https://graph.microsoft.com"
ARM = "https://management.azure.com"
SIX = ("IdentityRiskEvent.Read.All", "IdentityRiskyUser.Read.All", "Organization.Read.All",
       "SecurityAlert.Read.All", "SecurityIncident.Read.All", "ThreatHunting.Read.All")
NONE = frozenset()


def _short(*names):
    return tuple((n, "role", True) for n in sorted(names))


def test_graph_row_for_defender_ro_is_satisfied_by_graph_ro_names():
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE) == _short(*SIX)
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, others={"GRAPH_RO": frozenset(SIX)}) == ()
    held = frozenset(SIX) - {"ThreatHunting.Read.All"}      # the argument under test decides: one stays missing
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, others={"GRAPH_RO": held}) == _short("ThreatHunting.Read.All")
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, others={"GRAPH_RW": frozenset(SIX)}) == ()
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, others={"DEFENDER_RW": frozenset(SIX)}) == ()


def test_not_satisfied_by_mail_names():
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, others={"MAIL": frozenset(SIX)}) == _short(*SIX)
    mail = frozenset({"Mail.Send", "Mail.ReadWrite"})
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, others={"GRAPH_RO": mail}) == _short(*SIX)
    assert "MAIL" not in sm.AUDIENCE_SATISFIERS[GRAPH]


def test_group_member_held_by_a_satisfier_satisfies_the_group():
    rows = tuple(sm.ScopeRequirement("graph", GRAPH, n, "role", "g1", True, credentials=("DEFENDER_RO",))
                 for n in ("Alt.One", "Alt.Two"))
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, rows, others={"GRAPH_RO": frozenset({"Alt.Two"})}) == ()
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, rows, others={"GRAPH_RO": NONE}) == (
        ("Alt.One | Alt.Two", "role", True),)


def test_write_rows_are_never_satisfied_by_another_app():
    write = [r for r in sm.MANIFEST if r.credentials and all(c.endswith("_RW") for c in r.credentials)]
    assert write and all(sm.satisfiers(r) == () for r in write)
    held = frozenset({"CustomDetection.ReadWrite.All", "User.EnableDisableAccount.All", "User.Read.All"})
    want = _short(*held)
    assert sm.missing_for("GRAPH_RW", GRAPH, NONE, others={"GRAPH_RO": held}) == want
    assert sm.missing_for("GRAPH_RW", GRAPH, NONE, others={"DEFENDER_RW": held, "DEFENDER_RO": held}) == want
    assert sm.missing_for("DEFENDER_RW", GRAPH, NONE, others={"GRAPH_RW": frozenset({"SecurityIncident.ReadWrite.All"})}) \
        == _short("SecurityIncident.ReadWrite.All")


def test_none_other_means_not_loaded_and_unconsulted_for_names_it():
    others = {"DEFENDER_RW": NONE, "GRAPH_RO": None, "GRAPH_RW": NONE}
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, others=others) == _short(*SIX)      # None holds nothing
    assert sm.unconsulted_for("DEFENDER_RO", GRAPH, others) == ("GRAPH_RO",)
    assert sm.unconsulted_for("DEFENDER_RO", GRAPH, {**others, "GRAPH_RO": NONE}) == ()
    assert sm.unconsulted_for("GRAPH_RW", GRAPH, {"GRAPH_RO": None}) == ()               # write rows consult nobody


def test_held_via_reports_own_key_before_sibling():
    th = "ThreatHunting.Read.All"
    others = {"DEFENDER_RW": frozenset({th}), "GRAPH_RO": frozenset(SIX)}
    via = dict(sm.held_via("DEFENDER_RO", GRAPH, frozenset({th}), others))
    assert via[th] == "DEFENDER_RO" and via["Organization.Read.All"] == "GRAPH_RO" and len(via) == 6
    assert dict(sm.held_via("DEFENDER_RO", GRAPH, NONE, others))[th] == "DEFENDER_RW"     # satisfier order
    assert sm.held_via("DEFENDER_RO", GRAPH, NONE) == () and sm.held_via("DEFENDER_RO", GRAPH, NONE, {"GRAPH_RO": None}) == ()


def test_default_others_none_equals_current_output_on_the_real_manifest():
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE) == _short(*SIX)                    # golden: today's output
    assert sm.missing_for("GRAPH_RW", GRAPH, NONE) == _short(
        "CustomDetection.ReadWrite.All", "User.EnableDisableAccount.All", "User.Read.All")
    creds = {c for r in sm.MANIFEST for c in r.credentials}
    auds = {r.audience for r in sm.MANIFEST}
    for p in creds:
        for a in auds:
            assert sm.missing_for(p, a, NONE) == sm.missing_for(p, a, NONE, others={}) == \
                sm.missing_for(p, a, NONE, others={k: None for k in creds})


def test_satisfiers_attacks_wrong_audience_empty_credentials_and_self():
    arm = sm.ScopeRequirement("arm", ARM, "Arm.Read.All", "role", "", True, credentials=("DEFENDER_RO",))
    assert sm.satisfiers(arm) == ()
    assert sm.missing_for("DEFENDER_RO", ARM, NONE, (arm,), others={"GRAPH_RO": frozenset({"Arm.Read.All"})}) == _short("Arm.Read.All")
    other = sm.ScopeRequirement("graph", "https://api.example.test", "ThreatHunting.Read.All", "role", "", True,
                                credentials=("DEFENDER_RO",))                           # same name, unlisted audience
    assert sm.missing_for("DEFENDER_RO", other.audience, NONE, (other,), others={"GRAPH_RO": frozenset(SIX)}) == _short(other.permission)
    assert sm.satisfiers(sm.ScopeRequirement("graph", GRAPH, "X.Read.All", "role", "", True)) == ()
    own = sm.ScopeRequirement("graph", GRAPH, "X.Read.All", "role", "", True, credentials=("DEFENDER_RO",))
    assert "DEFENDER_RO" not in sm.satisfiers(own) and sm.satisfiers(own) == ("DEFENDER_RW", "GRAPH_RO", "GRAPH_RW")
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, (own,), others={"DEFENDER_RO": frozenset({"X.Read.All"})}) == _short("X.Read.All")
    explicit = sm.ScopeRequirement("graph", GRAPH, "X.Read.All", "role", "", True, credentials=("DEFENDER_RO",),
                                   satisfied_by=("DEFENDER_RO", "GRAPH_RO"))
    assert sm.satisfiers(explicit) == ("GRAPH_RO",)               # an explicit chain subset overrides the default
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, (explicit,), others={"GRAPH_RW": frozenset({"X.Read.All"})}) == _short("X.Read.All")
    off_chain = sm.ScopeRequirement("graph", GRAPH, "X.Read.All", "role", "", True, credentials=("DEFENDER_RO",),
                                    satisfied_by=("ONLY_THIS",))
    assert sm.satisfiers(off_chain) == sm.satisfiers(own)         # a non-chain key makes satisfied_by ignored


def test_others_values_as_a_str_are_refused():
    with pytest.raises(TypeError):
        sm.missing_for("DEFENDER_RO", GRAPH, NONE, others={"GRAPH_RO": "ThreatHunting.Read.All"})


def test_non_chain_credentials_get_no_satisfiers_mail_files_and_mixed():
    """The MAIL app is never merged with the sign-in app; a row is satisfiable only when EVERY
    credential it names is in the audience chain."""
    held = {"GRAPH_RO": frozenset({"Mail.Send", "Mail.ReadWrite", "Files.Read.All", "Sites.Read.All"}),
            "GRAPH_RW": frozenset({"Mail.Send"}), "DEFENDER_RO": frozenset({"Mail.Send"})}
    mail = [r for r in sm.MANIFEST if "MAIL" in r.credentials]
    assert {r.permission for r in mail} >= {"Mail.Send", "Mail.ReadWrite"} and all(sm.satisfiers(r) == () for r in mail)
    both = frozenset({"app", "user"})          # the O365 groups hold an scp twin, judged only when a user token was seen
    assert sm.missing_for("MAIL", GRAPH, NONE, others=held, flows=both) == _short("Mail.Send")
    extra = tuple(sm.ScopeRequirement("graph", GRAPH, n, "role", "", True, credentials=("MAIL",))
                  for n in ("Files.Read.All", "Sites.Read.All"))
    assert all(sm.satisfiers(r) == () for r in extra)
    assert sm.missing_for("MAIL", GRAPH, NONE, extra, others=held) == _short("Files.Read.All", "Sites.Read.All")
    assert sm.held_via("MAIL", GRAPH, NONE, held) == () and sm.unconsulted_for("MAIL", GRAPH, {}) == ()
    mixed = sm.ScopeRequirement("graph", GRAPH, "X.Read.All", "role", "", True, credentials=("DEFENDER_RO", "MAIL"))
    assert sm.satisfiers(mixed) == ()
    assert sm.missing_for("DEFENDER_RO", GRAPH, NONE, (mixed,), others={"GRAPH_RO": frozenset({"X.Read.All"})}) == _short("X.Read.All")


def test_an_absent_key_counts_as_unconsulted():
    """A satisfier missing from `others` is unconsulted exactly like one mapped to None."""
    assert sm.unconsulted_for("DEFENDER_RO", GRAPH, {}) == ("DEFENDER_RW", "GRAPH_RO", "GRAPH_RW")


def test_scope_status_none_flow_is_never_judged():
    """With by_flow a role row is judged only from an app observation and an scp row only from a user one;
    an unknown (or absent) flow is not-checkable, never ok and never missing."""
    key = (AUD, "c", "t")
    pre = {"c": "P_RO"}

    def run(by_flow):
        (p, _q) = sm.scope_status({key: frozenset()}, M, client_prefixes=pre, by_flow=by_flow)
        return p, p["observations"][0]

    for by_flow in ({key: {"unknown": frozenset()}}, {key: {}}, {}):
        p, o = run(by_flow)
        assert p["status"] == "not-checkable" and o["missing"] == [] and o["checked"] is False, by_flow
    p, o = run({key: {"user": frozenset()}})              # role rows are not judged from a user-flow token
    assert p["status"] == "not-checkable" and o["missing"] == []
    p, o = run({key: {"app": frozenset()}})
    assert p["status"] == "missing" and o["missing"] == ["Alt.One | Alt.Two", "Need.All"] and o["checked"] is True
    p, o = run({key: {"app": frozenset({"Need.All", "Alt.One"}), "unknown": frozenset()}})
    assert p["status"] == "ok" and o["missing"] == []
    twin = (sm.ScopeRequirement("graph", AUD, "Mail.Send", "role", "m", True, credentials=P_RO),
            sm.ScopeRequirement("graph", AUD, "Mail.Send", "scp", "m", True, credentials=P_RO))
    (p,) = sm.scope_status({key: frozenset()}, twin, client_prefixes=pre, by_flow={key: {"app": frozenset()}})
    # scp twin untested: the group is not missing, but nothing was judged either, so an app token with no role is
    # not-checkable (never ok): the carried requirement.
    assert p["status"] == "not-checkable" and p["observations"][0]["missing"] == [] and p["observations"][0]["checked"] is False
    (p,) = sm.scope_status({key: frozenset()}, twin, client_prefixes=pre, by_flow={key: {"app": frozenset({"Mail.Send"})}})
    assert p["status"] == "ok" and p["observations"][0]["checked"] is True      # the role is held: judged and satisfied
    (p,) = sm.scope_status({key: frozenset()}, twin, client_prefixes=pre,
                           by_flow={key: {"app": frozenset(), "user": frozenset()}})
    assert p["status"] == "missing" and p["observations"][0]["missing"] == ["Mail.Send"]
    assert sm.scope_status({key: frozenset()}, M, client_prefixes=pre)[0]["status"] == "missing"   # by_flow=None: as before


def test_untested_group_with_no_member_held_is_not_ok_whatever_the_member_names():
    """The exclusion is keyed on the GROUP, not the permission name (A role | B scp), and a group
    with no evidenced member held keeps the observation from reading ok even when another group is held."""
    key = (AUD, "c", "t")
    pre = {"c": "P_RO"}
    rows = (sm.ScopeRequirement("graph", AUD, "A.Role", "role", "g", True, credentials=P_RO),
            sm.ScopeRequirement("graph", AUD, "B.Scp", "scp", "g", True, credentials=P_RO))
    for held in (frozenset(), frozenset({"Other"})):
        (p,) = sm.scope_status({key: held}, rows, client_prefixes=pre, by_flow={key: {"app": held}})
        o = p["observations"][0]
        assert p["status"] == "not-checkable" and o["checked"] is False and o["missing"] == [], held
    (p,) = sm.scope_status({key: frozenset({"A.Role"})}, rows, client_prefixes=pre,
                           by_flow={key: {"app": frozenset({"A.Role"})}})
    assert p["status"] == "ok" and p["observations"][0]["checked"] is True
    other = rows + (sm.ScopeRequirement("graph", AUD, "C.Role", "role", "h", True, credentials=P_RO),)
    held = frozenset({"C.Role"})                       # another group held: still not ok
    (p,) = sm.scope_status({key: held}, other, client_prefixes=pre, by_flow={key: {"app": held}})
    assert p["status"] == "not-checkable" and p["observations"][0]["checked"] is False
    (p,) = sm.scope_status({key: frozenset()}, other + (sm.ScopeRequirement("graph", AUD, "D.Role", "role", "", True, credentials=P_RO),),
                           client_prefixes=pre, by_flow={key: {"app": frozenset()}})
    assert p["status"] == "missing" and p["observations"][0]["missing"] == ["C.Role", "D.Role"]   # a real gap still shows


# MAIL/O365 rows accept delegated (scp) or application (role) permissions.
_O365_UNVERIFIED = {("Mail.Send.Shared", "scp"), ("Mail.ReadWrite.Shared", "scp"), ("User.Read", "scp"),
                    ("Files.ReadWrite.All", "role"), ("Files.ReadWrite.All", "scp"),
                    ("Sites.Selected", "role"), ("Sites.Selected", "scp")}
_BOTH = frozenset({"app", "user"})


def _mail_rows():
    return [r for r in sm.MANIFEST if r.credentials == ("MAIL",)]


def test_unverified_o365_rows_are_never_enforced():
    """OQ-6: the candidate rows are listed (so the view shows them) but never yield a missing/untested verdict."""
    rows = [r for r in _mail_rows() if not r.verified]
    assert {(r.permission, r.kind) for r in rows} == _O365_UNVERIFIED and len(rows) == len(_O365_UNVERIFIED)
    for r in rows:
        assert not sm._enforced(r) and r.audience == GRAPH and r.impact == ("emailer",), (r.permission, r.kind)
        assert r.source.startswith("candidate: docs/handoff/2026-10-22-health-fallback-intent.md item 5"), r.permission
    names = {r.permission for r in rows}
    for held in (NONE, frozenset({"Mail.Send", "Mail.ReadWrite"})):          # unverified names never appear in a verdict
        for fn in (sm.missing_for, sm.untested_for):
            assert not names & {n for n, *_ in fn("MAIL", GRAPH, held, flows=_BOTH)}, fn.__name__
    assert sm.missing_for("MAIL", GRAPH, frozenset({"Mail.Send", "Mail.ReadWrite"}), flows=_BOTH) == ()


def test_mail_scp_twins_share_the_group_with_the_role_rows():
    groups = {"Mail.Send": "o365-mail-send", "Mail.ReadWrite": "o365-mail-write"}
    for name, group in groups.items():
        twins = [r for r in _mail_rows() if r.permission == name]
        assert sorted(r.kind for r in twins) == ["role", "scp"], name
        assert all(r.group == group and r.verified and r.impact == ("emailer",) and r.audience == GRAPH for r in twins)
    unv = [r for r in _mail_rows() if r.permission in ("Files.ReadWrite.All", "Sites.Selected")]
    assert {(r.permission, r.group) for r in unv} == {("Files.ReadWrite.All", "o365-files"), ("Sites.Selected", "o365-sites")}
    # either flow satisfies the group; the group is reported once when both flows were seen and neither holds it
    # Mail.ReadWrite is optional: Mail.Send alone is complete and the write twins are never judged or listed
    assert sm.missing_for("MAIL", GRAPH, frozenset({"Mail.Send"}), flows=_BOTH) == ()
    assert sm.missing_for("MAIL", GRAPH, frozenset({"Mail.ReadWrite"}), flows=_BOTH) == (("Mail.Send", "role", True),)
    assert sm.missing_for("MAIL", GRAPH, NONE, flows=_BOTH) == (("Mail.Send", "role", True),)
    assert sm.missing_for("MAIL", GRAPH, NONE) == ()                                    # default flows = app: scp twin unevidenced
    assert sm.untested_for("MAIL", GRAPH, NONE) == (("Mail.Send", "scp", False),)
    assert sm.untested_for("MAIL", GRAPH, frozenset({"Mail.Send"})) == ()
    assert sm.missing_for("MAIL", GRAPH, NONE, flows=frozenset({"user"})) == ()           # roles unevidenced from a user token
    assert sm.impact_for("MAIL", ["Mail.Send"]) == ("emailer",)


def test_mail_readwrite_rows_are_optional_and_show_no_indicator_anywhere():
    rw = [r for r in sm.MANIFEST if r.permission == "Mail.ReadWrite"]
    assert sorted(r.kind for r in rw) == ["role", "scp"] and all(r.optional for r in rw)
    assert not any(r.optional for r in sm.MANIFEST if r.permission != "Mail.ReadWrite")
    for held in (NONE, frozenset({"Mail.Send"}), frozenset({"Mail.Send", "Mail.ReadWrite"})):
        assert "Mail.ReadWrite" not in {n for fn in (sm.missing_for, sm.untested_for)
                                        for n, *_ in fn("MAIL", GRAPH, held, flows=_BOTH)}
    assert "Mail.ReadWrite" not in dict(sm.held_via("MAIL", GRAPH, frozenset({"Mail.ReadWrite"})))
    mail = next(e for e in sm.scope_status({}) if e["product"] == "graph")
    assert "Mail.ReadWrite" not in mail["unverified"] + mail["not_enforced"]
    ok = sm.scope_status({(GRAPH, "c-m", "t"): frozenset({"Mail.Send"})}, client_prefixes={"c-m": "MAIL"},
                         by_flow={(GRAPH, "c-m", "t"): {"app": frozenset({"Mail.Send"})}})
    obs = next(e for e in ok if e["product"] == "graph")["observations"][0]
    assert obs["missing"] == [] and obs["checked"] is True
