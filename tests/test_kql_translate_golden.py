"""Golden-pair offline gate for the Sentinel ↔ XDR KQL translator.

Loads every JSON fixture from tests/fixtures/kql_pairs/ and asserts:
  1. The translator verdict matches ``expected_verdict``.
  2. Every string in ``expected_substrings`` appears in ``result.text``.
  3. Lexer-safety: identifiers that appear only inside string literals or
     ``//`` comments in the *input* are NEVER rewritten in the *output*.

All tests are hermetic (offline) — no network, no credentials.

Fixture schema
--------------
Each ``*.json`` in the directory must be a JSON object with these keys:

  id (str):               unique fixture identifier (for test naming)
  description (str):      human-readable purpose of the fixture
  from (str):             "sentinel" | "xdr"  — source dialect
  to (str):               "sentinel" | "xdr"  — target dialect
  input (str):            KQL query to translate
  expected_verdict (str): "EXACT" | "APPROXIMATE" | "UNSUPPORTED"
  expected_substrings (list[str]):  strings that must appear in result.text
  runnable (bool):        whether this fixture is eligible for live compare
                          (unused by offline gate; consumed by --validate-live)
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

# ---------------------------------------------------------------------------
# Fixture loader
# ---------------------------------------------------------------------------

_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "kql_pairs"


def _load_fixtures() -> list[dict[str, Any]]:
    """Return all golden-pair fixtures sorted by id for stable test ordering."""
    if not _FIXTURE_DIR.is_dir():
        raise FileNotFoundError(
            f"Fixture directory not found: {_FIXTURE_DIR}\n"
            "Create tests/fixtures/kql_pairs/*.json to populate the golden gate."
        )
    fixtures: list[dict[str, Any]] = []
    for path in sorted(_FIXTURE_DIR.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        # Validate required schema keys
        required = {"id", "from", "to", "input", "expected_verdict", "expected_substrings"}
        missing = required - data.keys()
        if missing:
            raise ValueError(
                f"Fixture {path.name} is missing required keys: {missing}"
            )
        fixtures.append(data)
    return fixtures


_ALL_FIXTURES = _load_fixtures()


def _fixture_ids() -> list[str]:
    return [f["id"] for f in _ALL_FIXTURES]


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def _translate(kql: str, frm: str, to: str):  # type: ignore[return]
    from shared.kql_translate.translate import translate
    return translate(kql, frm=frm, to=to)


# ---------------------------------------------------------------------------
# Golden-pair tests
# ---------------------------------------------------------------------------

class TestGoldenPairs:
    """Each fixture is parameterized as a separate test case."""

    @pytest.mark.parametrize("fixture", _ALL_FIXTURES, ids=_fixture_ids())
    def test_verdict_matches(self, fixture: dict[str, Any]) -> None:
        """Translator verdict must match expected_verdict from the fixture."""
        result = _translate(fixture["input"], frm=fixture["from"], to=fixture["to"])
        assert result.verdict == fixture["expected_verdict"], (
            f"[{fixture['id']}] Expected verdict {fixture['expected_verdict']!r}, "
            f"got {result.verdict!r}.\n"
            f"Full output:\n{result.text}"
        )

    @pytest.mark.parametrize("fixture", _ALL_FIXTURES, ids=_fixture_ids())
    def test_expected_substrings_present(self, fixture: dict[str, Any]) -> None:
        """Every expected_substring must appear somewhere in result.text."""
        result = _translate(fixture["input"], frm=fixture["from"], to=fixture["to"])
        for substring in fixture["expected_substrings"]:
            assert substring in result.text, (
                f"[{fixture['id']}] Expected substring {substring!r} not found in output.\n"
                f"Full output:\n{result.text}"
            )


# ---------------------------------------------------------------------------
# Lexer-safety tests
# ---------------------------------------------------------------------------

class TestLexerSafety:
    """Identifiers inside string literals or // comments must never be rewritten."""

    def test_table_name_in_string_literal_not_rewritten(self) -> None:
        """'SigninLogs' inside a string value must not be replaced by EntraIdSignInEvents."""
        kql_in = "T | where Note == 'SigninLogs is the source table'"
        result = _translate(kql_in, frm="sentinel", to="xdr")
        # The string content must be preserved verbatim in the output
        lines = result.text.split("\n")
        kql_lines = [ln for ln in lines if not ln.startswith("//")]
        kql_out = "\n".join(kql_lines)
        assert "'SigninLogs is the source table'" in kql_out, (
            f"String literal was modified by the translator.\nOutput KQL: {kql_out}"
        )
        # And it must NOT have been replaced by the renamed table
        assert "EntraIdSignInEvents" not in kql_out, (
            "Table identifier inside string literal was incorrectly rewritten."
        )

    def test_column_name_in_string_literal_not_rewritten(self) -> None:
        """'UserPrincipalName' inside a string value must not become 'AccountUpn'."""
        kql_in = "SigninLogs | where Note == 'UserPrincipalName is the UPN field'"
        result = _translate(kql_in, frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        kql_lines = [ln for ln in lines if not ln.startswith("//")]
        kql_out = "\n".join(kql_lines)
        assert "'UserPrincipalName is the UPN field'" in kql_out, (
            f"String literal content was modified.\nOutput KQL: {kql_out}"
        )
        # And the renamed XDR column must NOT appear — proving the identifier wasn't rewritten
        assert "AccountUpn" not in kql_out, (
            "Column identifier inside string literal was incorrectly rewritten."
        )

    def test_table_name_in_comment_not_rewritten(self) -> None:
        """'SigninLogs' in a // comment must be preserved verbatim."""
        kql_in = "T | where A == 1 // was SigninLogs before migration"
        result = _translate(kql_in, frm="sentinel", to="xdr")
        assert "// was SigninLogs before migration" in result.text, (
            f"Comment content was modified by the translator.\nOutput:\n{result.text}"
        )
        # Confirm the comment text did NOT get EntraIdSignInEvents substituted in
        comment_lines = [ln for ln in result.text.split("\n")
                         if "was SigninLogs" in ln]
        for line in comment_lines:
            assert "EntraIdSignInEvents" not in line, (
                f"Identifier inside comment was incorrectly rewritten: {line!r}"
            )

    def test_column_name_in_comment_not_rewritten(self) -> None:
        """'UserPrincipalName' in a // comment must not be replaced by AccountUpn."""
        kql_in = "SigninLogs | where A == 1 // filter on UserPrincipalName later"
        result = _translate(kql_in, frm="sentinel", to="xdr")
        assert "// filter on UserPrincipalName later" in result.text, (
            f"Comment was modified by the translator.\nOutput:\n{result.text}"
        )
        # Confirm the comment text did NOT get AccountUpn substituted in — mirror pattern from
        # test_table_name_in_comment_not_rewritten: check only the line containing the user comment
        comment_lines = [ln for ln in result.text.split("\n")
                         if "filter on UserPrincipalName" in ln]
        for line in comment_lines:
            assert "AccountUpn" not in line, (
                f"Column identifier inside comment was incorrectly rewritten: {line!r}"
            )

    def test_value_inside_nested_string_not_rewritten(self) -> None:
        """A mapped value ('0' -> 0 for ResultType) inside a string must not change."""
        kql_in = "SigninLogs | where Note == '\"0\" means success'"
        result = _translate(kql_in, frm="sentinel", to="xdr")
        # The outer string with the nested quote must be preserved
        assert "'\"0\" means success'" in result.text, (
            f"String literal containing quoted value was modified.\nOutput:\n{result.text}"
        )
