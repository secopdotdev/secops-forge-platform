"""ONE classifier for an MSAL silent result: interaction_required is never a consent gap,
65001 wins, no description/GUID/UPN survives, hostile inputs never raise or backtrack."""
from __future__ import annotations

import ast
import dataclasses
import time
from pathlib import Path

import pytest

from shared import msal_outcome as mo
from shared.msal_outcome import SilentOutcome, classify_silent_result as classify
from shared.platform.aadsts import AADSTS_CODE

SRC = Path(mo.__file__)


def _err(error, desc):
    return {"error": error, "error_description": desc}


def test_result_with_access_token_is_ok():
    assert classify({"access_token": "tok", "expires_in": 3600}) == SilentOutcome("ok", None)


def test_invalid_grant_aadsts65001_is_not_consented():
    assert classify(_err("invalid_grant", "AADSTS65001: The user has not consented.")) == SilentOutcome("not-consented", 65001)


def test_interaction_required_with_aadsts65001_is_still_not_consented():
    assert classify(_err("interaction_required", "AADSTS65001: consent needed")).kind == "not-consented"


def test_aadsts70043_is_sign_in_expired():
    assert classify(_err("invalid_grant", "AADSTS70043: The refresh token has expired")) == SilentOutcome("sign-in-expired", 70043)


def test_interaction_required_with_mfa_aadsts50076_is_needs_interactive_and_never_not_consented():
    out = classify(_err("interaction_required", "AADSTS50076: MFA required"))
    assert out == SilentOutcome("needs-interactive", 50076)
    assert out.kind != "not-consented"


def test_bare_interaction_required_is_needs_interactive_and_never_not_consented():
    out = classify({"error": "interaction_required"})
    assert out == SilentOutcome("needs-interactive", None)
    assert out.kind != "not-consented"


def test_bare_invalid_grant_is_unclassified_with_no_code():
    assert classify({"error": "invalid_grant"}) == SilentOutcome("unclassified", None)


def test_consent_required_without_65001_is_unclassified():
    assert classify(_err("consent_required", "AADSTS65004: user declined")) == SilentOutcome("unclassified", 65004)
    assert classify({"error": "consent_required"}) == SilentOutcome("unclassified", None)


def test_none_is_not_tested():
    assert classify(None) == SilentOutcome("not-tested", None)


def test_description_with_trace_id_tenant_guid_and_upn_is_discarded():
    desc = ("AADSTS65001: consent. Trace ID: 1a2b3c4d-aaaa-bbbb-cccc-111122223333 Correlation ID: "
            "99999999-8888-7777-6666-555544443333 Tenant 22222222-bbbb-4bbb-8bbb-000000000001 user alice@contoso.com")
    out = classify(_err("invalid_grant", desc))
    assert [f.name for f in dataclasses.fields(out)] == ["kind", "code"]
    blob = repr(out) + repr(vars(out) if hasattr(out, "__dict__") else "") + repr(getattr(out, "__slots__", ""))
    for secret in ("0b1c2d3e", "99999999", "22222222", "alice", "contoso", "Trace"):
        assert secret not in blob
    assert out.kind in mo.KINDS and out.code == 65001


def test_aadsts_pattern_equals_the_platform_pattern_and_the_module_imports_no_msal_or_httpx():
    assert mo.AADSTS_PATTERN == AADSTS_CODE.pattern
    banned = {"msal", "httpx"}
    for node in ast.walk(ast.parse(SRC.read_text(encoding="utf-8"))):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
            [node.module or ""] if isinstance(node, ast.ImportFrom) else []
        for n in names:
            assert n.split(".")[0] not in banned and not n.startswith("shared.platform"), n


# ---- attacks -------------------------------------------------------------------------------------------

def test_aadsts_code_inside_a_longer_digit_run_is_never_read_as_65001():
    # 7 digits is a legal code but is not 65001; 8+ digits yield no code at all.
    assert classify(_err("invalid_grant", "AADSTS1650012: x")) == SilentOutcome("unclassified", 1650012)
    assert classify(_err("invalid_grant", "AADSTS65001234: x")) == SilentOutcome("unclassified", None)
    assert classify(_err("invalid_grant", "AADSTS650012")).kind == "unclassified"
    assert classify(_err("invalid_grant", "xAADSTS65001: x")).kind == "not-consented"   # prefix text is fine


def test_first_aadsts_code_wins():
    assert classify(_err("invalid_grant", "AADSTS70043 then AADSTS65001")).kind == "sign-in-expired"
    assert classify(_err("invalid_grant", "AADSTS16500123 AADSTS70043")).code == 70043   # skips the over-long run


@pytest.mark.parametrize("bad", ["AADSTS65001", ["AADSTS65001"], 65001, b"AADSTS65001", ("error", "x"), True, 0, ""])
def test_non_mapping_input_never_raises_and_is_unclassified(bad):
    assert classify(bad) == SilentOutcome("unclassified", None)


def test_empty_mapping_is_unclassified():
    assert classify({}) == SilentOutcome("unclassified", None)


@pytest.mark.parametrize("tok", [None, "", 0, b"", [], 123])
def test_falsy_or_non_string_access_token_is_not_ok(tok):
    assert classify({"access_token": tok, "error": "invalid_grant", "error_description": "AADSTS65001"}).kind == "not-consented"
    assert classify({"access_token": tok}).kind == "unclassified"


@pytest.mark.parametrize("desc", [None, 65001, b"AADSTS65001", ["AADSTS65001"], {"a": "AADSTS65001"}])
def test_non_string_description_yields_no_code(desc):
    assert classify(_err("invalid_grant", desc)) == SilentOutcome("unclassified", None)
    assert classify(_err("interaction_required", desc)) == SilentOutcome("needs-interactive", None)


@pytest.mark.parametrize("err", [None, 5, ["interaction_required"], b"interaction_required", "Interaction_Required"])
def test_non_string_or_miscased_error_is_not_needs_interactive(err):
    assert classify({"error": err}).kind == "unclassified"


def test_unicode_digits_never_parse_as_a_code():
    arabic = "".join(chr(0x0660 + int(d)) for d in "65001")
    assert classify(_err("invalid_grant", "AADSTS" + arabic)) == SilentOutcome("unclassified", None)
    assert classify(_err("invalid_grant", "AADSTS65001" + chr(0x0663))) == SilentOutcome("unclassified", None)
    fullwidth = "".join(chr(0xFF10 + int(d)) for d in "65001")
    assert classify(_err("invalid_grant", "AADSTS" + fullwidth)).code is None


_MB10 = 10 * 1024 * 1024
_HUGE = {"no-marker": lambda: "A" * _MB10, "bare-prefix": lambda: "AADSTS" * (_MB10 // 6),
         "short-digit-runs": lambda: "AADSTS650" * (_MB10 // 9), "one-endless-digit-run": lambda: "AADSTS" + "9" * _MB10}


@pytest.mark.parametrize("name", sorted(_HUGE))
def test_huge_description_is_linear_and_never_a_code_it_should_not_be(name):
    payload = _HUGE[name]()
    t0 = time.perf_counter()
    out = classify(_err("invalid_grant", payload))
    assert time.perf_counter() - t0 < 2.0
    assert out == SilentOutcome("unclassified", None)


def test_huge_description_with_a_real_code_at_the_end_is_found():
    out = classify(_err("invalid_grant", "x" * (10 * 1024 * 1024) + "AADSTS65001"))
    assert out == SilentOutcome("not-consented", 65001)


def test_65001_wins_over_every_needs_interactive_signal():
    assert classify(_err("interaction_required", "AADSTS50076 AADSTS65001")).kind == "needs-interactive"   # first code wins
    assert classify(_err("interaction_required", "AADSTS65001 AADSTS50076")).kind == "not-consented"


_LITERAL_CODES = frozenset({50074, 50076, 50079, 53000, 53001, 53003})


def test_needs_interactive_code_set_is_pinned_and_every_literal_code_maps():
    assert mo.NEEDS_INTERACTIVE_CODES == _LITERAL_CODES
    for c in sorted(_LITERAL_CODES):
        assert classify(_err("invalid_grant", f"AADSTS{c}")) == SilentOutcome("needs-interactive", c)
    assert not ({65001, 70043} & _LITERAL_CODES)


def test_pattern_flags_equal_the_platform_flags_and_lower_case_is_not_a_code():
    assert mo._AADSTS.flags == AADSTS_CODE.flags
    assert classify(_err("invalid_grant", "aadsts65001")) == SilentOutcome("unclassified", None)
    assert classify(_err("invalid_grant", "Aadsts65001")) == SilentOutcome("unclassified", None)


def test_every_outcome_kind_is_declared_and_the_outcome_is_frozen():
    assert {classify(r).kind for r in (None, {"access_token": "t"}, _err("invalid_grant", "AADSTS65001"),
                                         _err("invalid_grant", "AADSTS70043"), {"error": "interaction_required"}, {})} == set(mo.KINDS)
    with pytest.raises(dataclasses.FrozenInstanceError):
        classify(None).kind = "ok"
