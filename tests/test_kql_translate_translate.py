"""Tests for shared.kql_translate.translate — bidirectional KQL translator."""
from __future__ import annotations

import pytest


def translate(kql: str, frm: str, to: str) -> "TranslateResult":  # type: ignore[name-defined]
    from shared.kql_translate.translate import translate as _translate
    return _translate(kql, frm=frm, to=to)


# ── Verdict header tests ──────────────────────────────────────────────────────

class TestVerdictHeader:
    def test_verdict_header_present(self) -> None:
        result = translate("SigninLogs | where ResultType == 0", frm="sentinel", to="xdr")
        assert result.text.startswith("// VERDICT:")

    def test_exact_verdict_for_passthrough(self) -> None:
        """A table with no mapping and no changes is EXACT."""
        result = translate("Heartbeat | where TimeGenerated > ago(1d)", frm="sentinel", to="xdr")
        assert "EXACT" in result.text.split("\n")[0]
        assert result.verdict == "EXACT"

    def test_approximate_verdict_for_rename(self) -> None:
        """SigninLogs -> EntraIdSignInEvents is a non-identity rename → APPROXIMATE."""
        result = translate("SigninLogs | where ResultType == 0", frm="sentinel", to="xdr")
        assert result.verdict == "APPROXIMATE"

    def test_unsupported_verdict_for_xdr_native_to_sentinel(self) -> None:
        """An XDR-native-only table with no sentinel equiv is UNSUPPORTED."""
        result = translate("DeviceFileEvents | where FileName == 'evil.exe'", frm="xdr", to="sentinel")
        assert result.verdict == "UNSUPPORTED"


class TestWarningLines:
    def test_warnings_emitted_for_approximate(self) -> None:
        result = translate("SigninLogs | where ResultType == 0", frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        warning_lines = [l for l in lines if l.startswith("// WARNING:")]
        assert len(warning_lines) >= 1

    def test_no_warnings_for_exact(self) -> None:
        result = translate("Heartbeat | where TimeGenerated > ago(1d)", frm="sentinel", to="xdr")
        assert not any(l.startswith("// WARNING:") for l in result.text.split("\n"))

    def test_closest_equivalent_warning(self) -> None:
        """SecurityEvent -> DeviceLogonEvents (closest_equiv=True) must emit WARNING."""
        result = translate("SecurityEvent | where EventID == 4625", frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        warning_lines = [l for l in lines if "// WARNING:" in l]
        assert len(warning_lines) >= 1

    def test_type_change_warning_emitted(self) -> None:
        """ResultType (str) -> ErrorCode (int): type-change WARNING expected."""
        result = translate("SigninLogs | where ResultType == 0", frm="sentinel", to="xdr")
        assert any("type" in w.lower() or "str" in w.lower() or "int" in w.lower()
                   or "ResultType" in w or "ErrorCode" in w
                   for w in result.warnings)

    def test_scope_warning_on_reverse_entra(self) -> None:
        """EntraIdSignInEvents -> SigninLogs reverse: scope // WARNING required."""
        result = translate("EntraIdSignInEvents | where AccountUpn == 'user@test.com'",
                           frm="xdr", to="sentinel")
        assert any("scope" in w.lower() or "interactive" in w.lower() or "non-interactive" in w.lower()
                   for w in result.warnings)


# ── Table rewrite tests ───────────────────────────────────────────────────────

class TestTableRewrite:
    def test_signinlogs_rewrites_to_entra(self) -> None:
        result = translate("SigninLogs | where A == 1", frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        assert "EntraIdSignInEvents" in kql
        assert "SigninLogs" not in kql

    def test_heartbeat_no_rewrite(self) -> None:
        result = translate("Heartbeat | where TimeGenerated > ago(1d)", frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        assert "Heartbeat" in kql

    def test_securityevent_rewrites_to_device_logon(self) -> None:
        """SecurityEvent (logon EventIDs) -> DeviceLogonEvents (closest equiv)."""
        result = translate("SecurityEvent | where EventID == 4625", frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        assert "DeviceLogonEvents" in kql

    def test_table_in_string_not_rewritten(self) -> None:
        """Table name inside a string literal must NOT be rewritten."""
        kql_in = "T | where Note == 'SigninLogs is the source'"
        result = translate(kql_in, frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql_out = "\n".join(kql_lines).strip()
        assert "'SigninLogs is the source'" in kql_out

    def test_table_in_comment_not_rewritten(self) -> None:
        """Table name inside a // comment must NOT be rewritten."""
        kql_in = "T | where A == 1 // was SigninLogs"
        result = translate(kql_in, frm="sentinel", to="xdr")
        assert "// was SigninLogs" in result.text


# ── Column rewrite tests ──────────────────────────────────────────────────────

class TestColumnRewrite:
    def test_upn_rewritten(self) -> None:
        """UserPrincipalName -> AccountUpn when translating SigninLogs -> EntraId."""
        result = translate(
            "SigninLogs | where UserPrincipalName == 'user@test.com'",
            frm="sentinel", to="xdr"
        )
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        assert "AccountUpn" in kql
        assert "UserPrincipalName" not in kql

    def test_time_column_rewritten(self) -> None:
        """TimeGenerated -> Timestamp in SigninLogs -> EntraIdSignInEvents."""
        result = translate(
            "SigninLogs | where TimeGenerated > ago(1h)",
            frm="sentinel", to="xdr"
        )
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        assert "Timestamp" in kql

    def test_column_in_string_not_rewritten(self) -> None:
        """Column name inside a string literal must NOT be rewritten."""
        kql_in = "SigninLogs | where Note == 'UserPrincipalName is the UPN field'"
        result = translate(kql_in, frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql_out = "\n".join(kql_lines).strip()
        assert "'UserPrincipalName is the UPN field'" in kql_out

    def test_reverse_accountupn_to_upn(self) -> None:
        """AccountUpn -> UserPrincipalName when translating XDR -> Sentinel."""
        result = translate(
            "EntraIdSignInEvents | where AccountUpn == 'user@test.com'",
            frm="xdr", to="sentinel"
        )
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        assert "UserPrincipalName" in kql


# ── Exact case ────────────────────────────────────────────────────────────────

class TestExactCase:
    def test_heartbeat_exact_no_warnings_no_rewrites(self) -> None:
        """Heartbeat is not in the map — EXACT, no warnings, query unchanged."""
        kql_in = "Heartbeat | where TimeGenerated > ago(1d)"
        result = translate(kql_in, frm="sentinel", to="xdr")
        assert result.verdict == "EXACT"
        assert result.warnings == []
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql_out = "\n".join(kql_lines).strip()
        assert kql_out == kql_in

    def test_identical_table_name_exact(self) -> None:
        """SecurityIncident is the same in both universes — EXACT (identity mapping)."""
        kql_in = "SecurityIncident | where Status == 'Active'"
        result = translate(kql_in, frm="sentinel", to="xdr")
        assert result.verdict == "EXACT"


# ── Text reconstruction ───────────────────────────────────────────────────────

class TestTextReconstruction:
    def test_original_whitespace_preserved(self) -> None:
        """Spacing is preserved in the rewritten query."""
        kql_in = "SigninLogs  |  where  ResultType == 0"
        result = translate(kql_in, frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql_out = "\n".join(kql_lines).strip()
        # Double spaces in original must be preserved
        assert "  |  where  " in kql_out

    def test_comment_preserved_in_output(self) -> None:
        """Inline // comments appear unchanged in the output."""
        kql_in = "SigninLogs | where ResultType == 0 // success filter"
        result = translate(kql_in, frm="sentinel", to="xdr")
        assert "// success filter" in result.text

    def test_multiline_query_preserved(self) -> None:
        """Multiline queries keep their line breaks."""
        kql_in = "SigninLogs\n| where ResultType == 0\n| project UserPrincipalName"
        result = translate(kql_in, frm="sentinel", to="xdr")
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql_out = "\n".join(kql_lines).strip()
        assert "\n" in kql_out  # multi-line structure preserved


# ── TranslateResult fields ─────────────────────────────────────────────────────

class TestTranslateResultFields:
    def test_result_has_text_verdict_warnings(self) -> None:
        result = translate("SigninLogs | where A == 1", frm="sentinel", to="xdr")
        assert isinstance(result.text, str)
        assert isinstance(result.verdict, str)
        assert isinstance(result.warnings, list)

    def test_warnings_list_contains_strings(self) -> None:
        result = translate("SigninLogs | where ResultType == 0", frm="sentinel", to="xdr")
        assert all(isinstance(w, str) for w in result.warnings)


# ── Value rewriting tests ─────────────────────────────────────────────────────

class TestValueRewriting:
    def test_resulttype_string_zero_becomes_int_zero(self) -> None:
        """ResultType == \"0\" (sentinel) → ErrorCode == 0 (xdr): quote dropped, int literal."""
        result = translate(
            'SigninLogs | where ResultType == "0"',
            frm="sentinel", to="xdr"
        )
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        # Column rename applied
        assert "ErrorCode" in kql
        assert "ResultType" not in kql
        # Value rewrite: "0" (string) → 0 (bare int, no quotes)
        assert "== 0" in kql
        assert '"0"' not in kql

    def test_resulttype_string_zero_verdict_approximate(self) -> None:
        """Value rewrite from str→int always yields at least APPROXIMATE."""
        result = translate(
            'SigninLogs | where ResultType == "0"',
            frm="sentinel", to="xdr"
        )
        assert result.verdict == "APPROXIMATE"

    def test_unquoted_numeric_passes_through(self) -> None:
        """ResultType == 0 (no quotes) has no value-map match; column rewrite still occurs."""
        result = translate(
            "SigninLogs | where ResultType == 0",
            frm="sentinel", to="xdr"
        )
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        assert "ErrorCode" in kql
        # Numeric 0 passes through unchanged
        assert "== 0" in kql

    def test_value_in_string_not_rewritten(self) -> None:
        """Values inside string literals (nested quotes) must not be rewritten."""
        kql_in = "SigninLogs | where Note == '\"0\" means success'"
        result = translate(kql_in, frm="sentinel", to="xdr")
        # The string literal content must be preserved verbatim
        assert "'\"0\" means success'" in result.text

    def test_column_without_value_map_unaffected(self) -> None:
        """A column that has a name mapping but no value mapping passes values through."""
        result = translate(
            "SigninLogs | where UserPrincipalName == 'user@test.com'",
            frm="sentinel", to="xdr"
        )
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        assert "AccountUpn" in kql
        assert "'user@test.com'" in kql


# ── Null-target (no-equivalent) column warning tests ─────────────────────────

class TestNoEquivalentColumnWarning:
    """Finding 1: columns with xdr=null must emit a // WARNING and yield
    APPROXIMATE (or UNSUPPORTED), and the column text must still appear
    in the rewritten query."""

    def test_is_interactive_emits_no_equivalent_warning(self) -> None:
        """IsInteractive has xdr=null in SigninLogs->EntraIdSignInEvents.
        Translating it sentinel->xdr must emit a WARNING that names the column."""
        result = translate(
            "SigninLogs | where IsInteractive == true",
            frm="sentinel", to="xdr",
        )
        warning_lines = [l for l in result.text.split("\n") if l.startswith("// WARNING:")]
        # At least one warning must mention IsInteractive
        assert any("IsInteractive" in w for w in warning_lines), (
            f"Expected a WARNING mentioning IsInteractive; got: {warning_lines}"
        )

    def test_is_interactive_warning_contains_no_equivalent_text(self) -> None:
        """The no-equivalent warning message must clearly state there is no
        equivalent in the target schema."""
        result = translate(
            "SigninLogs | where IsInteractive == true",
            frm="sentinel", to="xdr",
        )
        assert any(
            "no equivalent" in w.lower() or "no xdr equivalent" in w.lower()
            for w in result.warnings
        ), f"Expected 'no equivalent' in warnings; got: {result.warnings}"

    def test_is_interactive_verdict_at_least_approximate(self) -> None:
        """Null-target column must push verdict to at least APPROXIMATE."""
        result = translate(
            "SigninLogs | where IsInteractive == true",
            frm="sentinel", to="xdr",
        )
        assert result.verdict in ("APPROXIMATE", "UNSUPPORTED"), (
            f"Expected APPROXIMATE or UNSUPPORTED; got {result.verdict}"
        )

    def test_is_interactive_column_text_preserved_in_output(self) -> None:
        """The column must still appear in the rewritten query (best-effort)."""
        result = translate(
            "SigninLogs | where IsInteractive == true",
            frm="sentinel", to="xdr",
        )
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        assert "IsInteractive" in kql, (
            f"IsInteractive must be preserved in output; got KQL: {kql}"
        )
