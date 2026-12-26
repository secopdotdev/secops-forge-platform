"""Signed-in user observation, part 1: types, data-derived audiences, outcome lines. Pure module."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from shared import msal_outcome as mo
from shared.platform import scope_manifest as sm
from shared.platform import user_probes as up
from shared.platform.health_probes import CREDENTIALS, CredentialSpec

LINE = re.compile(r"^[^\n]+: [^\n]+(\.|…) Fix: [^\n]+$")
GRAPH = "https://graph.microsoft.com/.default"
APP = "FORGE sign-in app"
LABEL = "Microsoft Graph"
SRC = Path(up.__file__)


def _obs(kind, code=None, names=(), requested="", audience=GRAPH):
    return up.UserObservation(audience, mo.SilentOutcome(kind, code), frozenset(names), requested)


def _failures():
    return [_obs("not-consented", 65001, requested="Mail.Send"), _obs("not-consented", 65001),
            _obs("sign-in-expired", 70043), _obs("needs-interactive", 50076), _obs("unclassified", 1234),
            _obs("unclassified", None)]


def test_ok_line_counts_names():
    line = up.outcome_line(_obs("ok", names=("User.Read", "openid", "profile")), LABEL, APP)
    assert line == f"{LABEL} via signed-in user ({APP}): silent sign-in succeeded; 3 permission names in the token."


def test_not_consented_line_names_the_app_label_and_asks_an_admin():
    line = up.outcome_line(_obs("not-consented", 65001, requested="Mail.Send"), LABEL, APP)
    assert line == f"not consented: Mail.Send on {APP}. Fix: ask an admin to consent it"
    assert up.outcome_line(_obs("not-consented", 65001), LABEL, APP).startswith(f"not consented: {LABEL} on {APP}.")


def test_needs_interactive_line_never_says_consent():
    line = up.outcome_line(_obs("needs-interactive", 50076), LABEL, APP)
    assert "consent" not in line.lower()
    assert line == (f"{LABEL} via signed-in user: needs interactive sign-in (MFA or Conditional Access). "
                    "Fix: sign in to FORGE again")


def test_arm_sign_in_expired_line_says_sign_in_expired_and_never_missing_or_not_consented():
    line = up.outcome_line(_obs("sign-in-expired", 70043, audience="https://management.azure.com/.default"),
                           "Azure Resource Manager", APP)
    assert line == ("Azure Resource Manager via signed-in user: sign-in expired (Conditional Access sign-in "
                    "frequency). Fix: sign in to FORGE again")
    assert "missing" not in line.lower() and "consent" not in line.lower()


def test_failure_lines_match_LINE_and_are_at_most_200_chars():
    for label, app in ((LABEL, APP), ("L" * 500, "A" * 500)):
        for obs in _failures():
            line = up.outcome_line(obs, label, app)
            assert LINE.match(line), line
            assert len(line) <= 200, (len(line), line)
    unclassified = up.outcome_line(_obs("unclassified", 1234), LABEL, APP)
    assert unclassified == (f"{LABEL} via signed-in user: silent sign-in failed (AADSTS1234). "
                            "Fix: sign in to FORGE again, then rerun the check")
    assert "no AADSTS code" in up.outcome_line(_obs("unclassified", None), LABEL, APP)


def test_error_text_trace_id_tenant_guid_and_upn_never_reach_a_line():
    desc = ("AADSTS65001: consent. Trace ID: 1a2b3c4d-aaaa-bbbb-cccc-0123456789ab Correlation ID: "
            "11111111-2222-3333-4444-555555555555 Tenant 99999999-8888-7777-6666-555555555555 user user@example.com")
    outcome = mo.classify_silent_result({"error": "invalid_grant", "error_description": desc})
    for requested in ("", "Mail.Send"):
        line = up.outcome_line(up.UserObservation(GRAPH, outcome, frozenset(), requested), LABEL, APP)
        for leak in ("Trace", "Correlation", "0b1c2d3e", "99999999", "example.com", "consent."):
            assert leak not in line
    assert not any(f.name == "error_description" for f in up.UserObservation.__dataclass_fields__.values())


def _spec(prefix, kind, *audiences):
    return CredentialSpec(prefix, "ro", kind, "read", "x", prefix, tuple(audiences))


def test_audiences_are_derived_from_credentials_data():
    base = up.user_audiences(CREDENTIALS)
    assert len(base) == len(set(base)) and base
    extra = _spec("FAKE_RO", "entra", "https://fake.example/.default")
    assert up.user_audiences(CREDENTIALS + (extra,)) == base + ("https://fake.example/.default",)
    only_graph = tuple(c for c in CREDENTIALS if not any(a != GRAPH for a in c.audiences))
    assert up.user_audiences(only_graph) == (GRAPH,)
    assert up.user_audiences((_spec("NOAUD", "entra"),)) == ()
    assert up.user_audiences(()) == ()
    assert up.user_audiences((_spec("K", "falcon", "https://x/.default"),)) == ()


def test_key_vault_monitor_and_devops_are_not_in_the_audiences():
    joined = " ".join(up.user_audiences(CREDENTIALS)).lower()
    for absent in ("vault.azure.net", "monitor.azure.com", "management.core", "00000000-0000-4000-8000-0000000000d1"):
        assert absent not in joined
    for present in ("loganalytics.io", "api.security.microsoft.com", "graph.microsoft.com", "management.azure.com"):
        assert present in joined


def test_o365_scope_names_come_from_manifest_scp_rows_and_are_labels_only():
    names = up.o365_scope_names()
    assert "Mail.Send" in names and "Mail.ReadWrite" in names and len(names) == len(set(names))
    assert all(isinstance(n, str) and "/" not in n for n in names)
    mk = lambda perm, kind, cred: sm.ScopeRequirement("graph", "https://graph.microsoft.com", perm, kind, "", True,
                                                      "t", (cred,), ())
    fake = (mk("A.One", "scp", "MAIL"), mk("B.Role", "role", "MAIL"), mk("C.Other", "scp", "GRAPH_RO"),
            mk("A.One", "scp", "MAIL"), mk("D.Two", "scp", "MAIL"))
    assert up.o365_scope_names(fake) == ("A.One", "D.Two")
    assert up.o365_scope_names(()) == ()
    assert up.o365_scope_names(tuple(r for r in sm.MANIFEST if r.kind != "scp")) == ()


def test_module_imports_no_msal_httpx_or_health_probes_and_defines_no_classifier():
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    mods = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods.update(a.name for a in n.names)
        elif isinstance(n, ast.ImportFrom):
            mods.add(n.module or "")
            mods.update(f"{n.module}.{a.name}" for a in n.names)
    assert not [m for m in mods if m.split(".")[0] in ("msal", "httpx") or m.endswith("health_probes")]
    assert "shared.msal_outcome" in mods
    assert not [n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                and "classify" in n.name.lower()]


# ---- The cache guard (pure) --------------------------------------------------------------------------------

T, C = "tenant-x", "client-x"
_NO_CONFIG = "not tested: the FORGE sign-in app is not configured. Fix: set AZURE_CLIENT_ID and AZURE_TENANT_ID"
_NO_CACHE = "not tested: no cached sign-in for the signed-in user. Fix: sign in to FORGE"
_AMBIGUOUS = "not tested: more than one cached sign-in and none recorded. Fix: sign in to FORGE"


def _guard(cached=(), recorded=None, has=None, tenant=T, client=C):
    return up.user_probe_guard(tenant=tenant, client_id=client,
                               has_cached_account=(lambda: bool(cached)) if has is None else has,
                               cached_usernames=lambda: list(cached), recorded_username=recorded)


def _boom():
    raise RuntimeError("cache exploded")


def test_guard_no_cached_account_gives_the_sign_in_reason():
    g = _guard(cached=(), has=lambda: False)
    assert (g.username, g.reason) == (None, _NO_CACHE)
    # the readers are NOT trusted for a pick when has_cached_account says no
    g = up.user_probe_guard(tenant=T, client_id=C, has_cached_account=lambda: False,
                            cached_usernames=lambda: ["a@x.com"], recorded_username="a@x.com")
    assert (g.username, g.reason) == (None, _NO_CACHE)


def test_guard_unconfigured_app_gives_the_config_reason():
    for tenant, client in (("", C), (T, ""), ("", ""), (None, C), (T, None)):
        g = _guard(cached=("a@x.com",), tenant=tenant, client=client)
        assert (g.username, g.reason) == (None, _NO_CONFIG)


def test_guard_picks_the_recorded_username_case_insensitively_never_position():
    g = _guard(cached=("first@x.com", "Second@X.com", "third@x.com"), recorded="SECOND@x.COM")
    assert (g.username, g.reason) == ("Second@X.com", None)   # the cached spelling, not the recorded one
    g = _guard(cached=("first@x.com", "second@x.com"), recorded="third@x.com")   # recorded but not cached
    assert (g.username, g.reason) == (None, _AMBIGUOUS)


def test_guard_two_cached_and_none_recorded_is_not_tested():
    for recorded in (None, ""):
        g = _guard(cached=("a@x.com", "b@x.com"), recorded=recorded)
        assert (g.username, g.reason) == (None, _AMBIGUOUS)


def test_guard_one_cached_and_none_recorded_uses_it():
    for recorded in (None, ""):
        g = _guard(cached=("only@x.com",), recorded=recorded)
        assert (g.username, g.reason) == ("only@x.com", None)


def test_guard_a_stale_recorded_username_never_falls_back_to_the_single_cached_account():
    g = _guard(cached=("only@x.com",), recorded="stale@x.com")
    assert (g.username, g.reason) == (None, _AMBIGUOUS)


def test_guard_a_non_string_recorded_username_is_not_tested_and_never_raises():
    for recorded in (5, 1.5, ("a@x.com",), b"a@x.com"):
        for cached in (("only@x.com",), ("a@x.com", "b@x.com")):
            g = _guard(cached=cached, recorded=recorded)
            assert (g.username, g.reason) == (None, _AMBIGUOUS)


def test_guard_reasons_never_contain_an_account_or_the_tenant_or_client_id():
    tenant, client = "11111111-2222-3333-4444-555555555555", "99999999-8888-7777-6666-000000000000"
    guards = [_guard(cached=(), has=lambda: False, tenant=tenant, client=client),
              _guard(cached=("a@x.com", "b@x.com"), tenant=tenant, client=client),
              _guard(cached=("only@x.com",), recorded="stale@x.com", tenant=tenant, client=client),
              _guard(cached=("a@x.com",), tenant="", client=client), _guard(cached=("a@x.com",), tenant=tenant, client="")]
    for g in guards:
        assert g.reason and "@" not in g.reason and tenant not in g.reason and client not in g.reason


def test_guard_never_calls_the_other_readers_when_the_app_is_unconfigured():
    calls = []
    g = up.user_probe_guard(tenant="", client_id=C, has_cached_account=lambda: calls.append("has") or True,
                            cached_usernames=lambda: calls.append("names") or ["a@x.com"], recorded_username="a@x.com")
    assert g.reason == _NO_CONFIG and calls == []


def test_guard_reasons_match_LINE_and_are_at_most_200_chars():
    reasons = {_guard(cached=(), has=lambda: False).reason, _guard(tenant="").reason,
               _guard(cached=("a@x.com", "b@x.com")).reason, _guard(has=_boom).reason}
    assert reasons == {_NO_CACHE, _NO_CONFIG, _AMBIGUOUS}
    for reason in reasons:
        assert LINE.match(reason), reason
        assert len(reason) <= 200


def test_guard_a_reader_that_raises_is_not_tested_never_a_pick():
    assert _guard(has=_boom, cached=("a@x.com",)).reason == _NO_CACHE
    g = up.user_probe_guard(tenant=T, client_id=C, has_cached_account=lambda: True, cached_usernames=_boom,
                            recorded_username="a@x.com")
    assert (g.username, g.reason) == (None, _NO_CACHE)


def test_guard_an_empty_username_in_the_cache_is_never_a_pick():
    g = _guard(cached=("", "only@x.com"))
    assert (g.username, g.reason) == ("only@x.com", None)
    g = _guard(cached=("",), recorded="")
    assert (g.username, g.reason) == (None, _NO_CACHE)
    g = _guard(cached=("", "a@x.com", "b@x.com"), recorded="")
    assert (g.username, g.reason) == (None, _AMBIGUOUS)


# ---- Further guard cases ---------------------------------------------------------------------------------------

def test_label_newlines_collapse_to_a_single_line():
    line = up.outcome_line(_obs("needs-interactive", 50076), "Micro\nsoft\r\n  Graph", "FORGE\napp")
    assert "\n" not in line and "\r" not in line and line.startswith("Micro soft Graph via signed-in user")


def test_not_tested_line_carries_a_fix():
    line = up.outcome_line(_obs("not-tested"), LABEL, APP)
    assert "Fix:" in line and LINE.match(line)


def test_sign_in_expired_for_a_non_arm_audience_uses_the_same_wording():
    line = up.outcome_line(_obs("sign-in-expired", 70043), LABEL, APP)
    assert line == (f"{LABEL} via signed-in user: sign-in expired (Conditional Access sign-in frequency). "
                    "Fix: sign in to FORGE again")


# ---- App-grant facts (pure) --------------------------------------------------------------------

SP_ID, APP_ID = "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000001"
QUOTED_APP_ID = APP_ID[:22] + "'" + APP_ID[22:]      # a quote inside the third group: must never re-form a GUID
MAIL_NAME = "SOC - O365 SharePoint Email - Collaborator RW"
MAIL_SCOPES = ("Mail.Send Mail.ReadWrite Mail.Send.Shared Mail.ReadWrite.Shared Files.ReadWrite.All "
               "Sites.Selected User.Read ChannelMessage.ReadWrite ChatMessage.Send")
NOT_TESTED_FIX = "Fix: none needed; the sender result still decides"


def _sp(name=MAIL_NAME):
    return {"value": [{"id": SP_ID, "appId": APP_ID, "displayName": name}]}


def _grants(*scopes):
    return {"value": [{"id": "g-1", "clientId": SP_ID, "resourceId": "9999aaaa-0000-0000-0000-000000000001",
                       "consentType": "AllPrincipals", "scope": s} for s in scopes]}


def _roles(n):
    return {"value": [{"id": f"r{i}", "principalId": SP_ID, "appRoleId": f"role-{i}"} for i in range(n)]}


def _mail(roles=0, name=MAIL_NAME):
    return up.parse_app_facts(_sp(name), _grants(MAIL_SCOPES), _roles(roles))


def test_is_guid_accepts_guids_and_rejects_filter_injection():
    assert up.is_guid(APP_ID) and up.is_guid(APP_ID.upper())
    for bad in ("", "x", APP_ID + "'", APP_ID + "\n", f"{APP_ID}' or appId ne '", "' or 1 eq 1 or '", APP_ID[:-1],
                " " + APP_ID, None, 5, APP_ID.encode()):
        assert not up.is_guid(bad), bad


def test_mail_app_with_zero_role_assignments_and_delegated_grants_says_the_observed_sentence():
    facts = _mail(0)
    assert facts.app_role_count == 0 and "Mail.Send" in facts.delegated and len(facts.delegated) == 9
    assert facts.display_name == MAIL_NAME
    line = up.app_facts_line("mail", facts, "MAIL")
    assert len(MAIL_NAME) == 45
    assert line == ('MAIL app "%s" (home tenant): no application permission granted; delegated grants exist; '
                    'app-only send unavailable. Fix: if wanted, add application Mail.Send' % MAIL_NAME)
    assert len(line) <= 200


def test_mail_app_with_roles_says_the_count_and_not_unavailable():
    line = up.app_facts_line("mail", _mail(3), "MAIL")
    assert line == 'MAIL app "%s" (home tenant): 3 application permissions granted; 9 delegated scopes.' % MAIL_NAME
    assert "unavailable" not in line and "no application permission" not in line


def test_sign_in_app_with_no_o365_scope_says_none():
    scopes = "Directory.Read.All RoleManagement.Read.Directory User.Read offline_access openid"
    facts = up.parse_app_facts(_sp("Cybersec - Azure PIM Role Resource API"), _grants(scopes), _roles(11))
    assert up.app_facts_line("signin", facts, "FORGE sign-in app") == (
        'FORGE sign-in app "Cybersec - Azure PIM Role Resource API" (home tenant): delegated scopes '
        'consented: 5; O365 scopes consented: none.')
    both = up.parse_app_facts(_sp("A"), _grants("User.Read Mail.Send Files.ReadWrite.All Zeta.Mail"), _roles(0))
    assert up.app_facts_line("signin", both, "x").endswith("O365 scopes consented: Files.ReadWrite.All, Mail.Send.")


def test_a_none_read_is_not_tested_and_asserts_nothing():
    for kind in ("mail", "signin"):
        for facts in (up.parse_app_facts(_sp(), _grants(MAIL_SCOPES), None) if kind == "mail"
                      else up.parse_app_facts(_sp(), None, _roles(0)), up.parse_app_facts(None, None, None)):
            line = up.app_facts_line(kind, facts, "label")
            assert "not tested: " in line and line.endswith(NOT_TESTED_FIX) and LINE.match(line), line
            for claim in ("no application permission", "unavailable", "consented: none", "granted;", "consented:"):
                assert claim not in line
    unread = up.parse_app_facts(_sp(), _grants(MAIL_SCOPES), None)
    assert (unread.delegated is not None, unread.app_role_count) == (True, None)
    # malformed bodies are "not read", never "zero"
    for junk in ({}, {"value": "x"}, [], "x", 5, {"value": None}):
        facts = up.parse_app_facts(_sp(), junk, junk)
        assert facts.delegated is None and facts.app_role_count is None, junk


def test_display_name_is_sanitised_and_capped():
    dirty = "Evil\x00\x1b[31m\r\napp\t<script>alert(1)</script>‮" + "X" * 300
    facts = _mail(0, dirty)
    assert len(facts.display_name) <= 120
    for ch in facts.display_name:
        assert ch.isprintable(), repr(ch)
    for kind in ("mail", "signin"):
        line = up.app_facts_line(kind, facts, "L")
        assert len(line) <= 200 and "\n" not in line and "\r" not in line and "\x1b" not in line
        assert "<" not in line.split("(home tenant)")[0] and ">" not in line.split("(home tenant)")[0]
    assert up.parse_app_facts(_sp(12345), None, None).display_name == ""


def test_no_object_ids_tokens_or_secrets_in_lines():
    ids = (SP_ID, APP_ID, "9999aaaa-0000-0000-0000-000000000001")
    jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"  # gitleaks:allow (synthetic, unsigned)
    named = f"{APP_ID} app {jwt} {SP_ID}"
    for name in (MAIL_NAME, named, APP_ID):
        for roles in (0, 2):
            for kind in ("mail", "signin"):
                line = up.app_facts_line(kind, _mail(roles, name), APP_ID)
                for leak in ids + (jwt, "eyJ", "g-1", "role-0", "AllPrincipals", "'"):
                    assert leak not in line, (leak, line)
    assert APP_ID not in up.app_facts_line("mail", _mail(0, ""), APP_ID)   # a guid label is never printed either
    with pytest.raises(ValueError, match="Fix:"):
        up.app_facts_line("other", _mail(0), "L")


def test_lines_match_LINE_where_they_carry_a_fix_and_are_at_most_200_chars():
    fix_lines = []
    for name in (MAIL_NAME, "", "N" * 500):
        for label in ("MAIL", "L" * 500):
            fix_lines.append(up.app_facts_line("mail", _mail(0, name), label))
            fix_lines.append(up.app_facts_line("mail", up.parse_app_facts(None, None, None), label))
            fix_lines.append(up.app_facts_line("signin", up.parse_app_facts(None, None, None), label))
            for roles in (0, 4):
                line = up.app_facts_line("mail", _mail(roles, name), label)
                assert len(line) <= 200, (len(line), line)
                if "Fix:" in line:
                    fix_lines.append(line)
            many = up.parse_app_facts(_sp(name), _grants(" ".join(f"Mail.Scope{i}.Long.Name" for i in range(40))),
                                      _roles(0))
            sign_in = up.app_facts_line("signin", many, label)
            assert len(sign_in) <= 200 and sign_in.endswith("."), sign_in
    assert any("add application Mail.Send" in line for line in fix_lines)
    for line in fix_lines:
        assert LINE.match(line), line
        assert len(line) <= 200, (len(line), line)


def test_a_45_char_name_prints_whole_in_the_e2_sentence():
    line = up.app_facts_line("mail", _mail(0), "MAIL")
    assert f'"{MAIL_NAME}"' in line and len(line) <= 200
    assert len(up.app_facts_line("mail", _mail(0, "N" * 46), "MAIL")) <= 200
    assert f'"{"N" * 46}"' in up.app_facts_line("mail", _mail(0, "N" * 46), "MAIL")


# ---- Splice attacks (removing a character must never re-form an id or a token) ------------------

def _spliced_clean(line):
    assert not re.search(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-", line), line
    assert "eyJ" not in line and "\x1b" not in line, line


def test_a_quote_or_nested_guid_inside_a_guid_in_the_name_never_reforms_a_guid():
    quote = QUOTED_APP_ID
    nested = APP_ID
    nested = nested[:12] + nested + nested[12:]
    for name in (f"A {quote} B", f"A {nested}", f'A <{quote}> "{nested}`'):
        facts = _mail(0, name)
        _spliced_clean(facts.display_name)
        for kind in ("mail", "signin"):
            _spliced_clean(up.app_facts_line(kind, facts, "L"))


def test_a_quote_inside_an_eyJ_token_never_reforms_a_token():
    for name in ("eyJ'abc.def.ghi", 'eyJ"abc.def.ghi', "eyJ`a.b`c.d", "x eyJe'yJabc.def.ghi y"):
        facts = _mail(0, name)
        _spliced_clean(facts.display_name)
        _spliced_clean(up.app_facts_line("signin", facts, "L"))


def test_a_guid_label_with_a_quote_is_never_printed():
    for label in (QUOTED_APP_ID, f"<{APP_ID}>", f"x{APP_ID}y"):
        for kind in ("mail", "signin"):
            _spliced_clean(up.app_facts_line(kind, _mail(0, ""), label))
    assert 'app "unknown"' in up.app_facts_line("mail", _mail(0, ""), QUOTED_APP_ID)


def test_a_scope_that_contains_a_guid_or_a_token_is_dropped():
    scopes = f"Mail.{APP_ID} Mail.eyJabc.def.ghi Files.Good Mail.Send"
    facts = up.parse_app_facts(_sp(), _grants(scopes), _roles(0))
    assert facts.delegated == frozenset({"Files.Good", "Mail.Send"})
    _spliced_clean(up.app_facts_line("signin", facts, "L"))


def test_a_directly_built_appfacts_is_sanitised_by_the_line_function():
    bad = "Evil\x1b[31m\nX" + APP_ID + " eyJabc.def.ghi"
    for kind, facts in (("signin", up.AppFacts(bad, frozenset({"Mail.Send"}), 0)),
                        ("mail", up.AppFacts(bad, frozenset({"Mail.Send"}), 0)),
                        ("mail", up.AppFacts(APP_ID, frozenset(), 2))):
        line = up.app_facts_line(kind, facts, "L")
        _spliced_clean(line)
        assert "\n" not in line and len(line) <= 200 and "(home tenant)" in line


def test_an_empty_service_principal_lookup_is_not_read_and_asserts_nothing():
    facts = up.parse_app_facts({"value": []}, _grants(MAIL_SCOPES), _roles(0))
    assert facts == up.AppFacts("", None, None)
    for kind in ("mail", "signin"):
        line = up.app_facts_line(kind, facts, "MAIL")
        assert "not tested: " in line and "no application permission" not in line and "consented:" not in line
