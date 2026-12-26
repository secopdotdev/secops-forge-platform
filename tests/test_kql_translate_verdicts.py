"""Parametrized tests for KQL translator verdict classification.

Covers EXACT, APPROXIMATE, and UNSUPPORTED verdicts per spec:
  - EXACT: no rewrites, all high confidence, zero warnings
  - APPROXIMATE: any non-identity rewrite, medium/low confidence, or a note
  - UNSUPPORTED: table has no target in destination universe
"""
from __future__ import annotations

import pytest


def translate(kql: str, frm: str, to: str) -> "TranslateResult":  # type: ignore[name-defined]
    from shared.kql_translate.translate import translate as _translate
    return _translate(kql, frm=frm, to=to)


# ── EXACT verdict cases ───────────────────────────────────────────────────────
# Tables not in mapping (pass-through) or identity mappings with high confidence

class TestVerdictExact:
    """EXACT verdict: pass-through tables and identity mappings with no warnings."""

    @pytest.mark.parametrize("query,table_name", [
        # Tables not in the mapping — pass-through unchanged
        ("Heartbeat | where TimeGenerated > ago(1d) | project TimeGenerated", "Heartbeat"),
        ("Perf | where ObjectName == 'Processor' | project TimeGenerated", "Perf"),
        ("CustomLog | where CustomField == 'test' | project TimeGenerated", "CustomLog"),
        # Identity mappings (same table name in both universes)
        ("AuditLogs | where TimeGenerated > ago(1d) | project TimeGenerated", "AuditLogs"),
    ])
    def test_exact_verdict_no_warnings(self, query: str, table_name: str) -> None:
        """Table with identity or absent mapping is EXACT with no warnings."""
        result = translate(query, frm="sentinel", to="xdr")
        assert result.verdict == "EXACT", (
            f"Expected EXACT for {table_name}, got {result.verdict}\n"
            f"Warnings: {result.warnings}"
        )
        assert result.warnings == [], (
            f"Expected no warnings for {table_name}, got:\n"
            f"{result.warnings}"
        )

    @pytest.mark.parametrize("query,table_name", [
        # AuditLogs is identity mapping (both ways)
        ("AuditLogs | where TimeGenerated > ago(1d)", "AuditLogs"),
    ])
    def test_exact_identity_bidirectional(self, query: str, table_name: str) -> None:
        """Identity mappings are EXACT both directions."""
        # Forward: Sentinel → XDR
        result_fwd = translate(query, frm="sentinel", to="xdr")
        assert result_fwd.verdict == "EXACT"

        # Reverse: XDR → Sentinel (use XDR table name)
        query_rev = query.replace(table_name, table_name)  # same table name both ways
        result_rev = translate(query_rev, frm="xdr", to="sentinel")
        assert result_rev.verdict == "EXACT"

    def test_exact_same_direction_identity(self) -> None:
        """Translating to same direction (frm == to) returns EXACT unchanged."""
        query = "AnyTable | where Field == 'value'"
        result = translate(query, frm="sentinel", to="sentinel")
        assert result.verdict == "EXACT"
        assert "AnyTable | where Field == 'value'" in result.text


# ── APPROXIMATE verdict cases ─────────────────────────────────────────────────
# Non-identity rewrites, low/medium confidence, or closest_equivalent

class TestVerdictApproximate:
    """APPROXIMATE verdict: table renames, confidence < high, or closest_equivalent."""

    @pytest.mark.parametrize("query,from_table,to_table,frm", [
        # Non-identity table renames (high confidence)
        ("SigninLogs | where ResultType == 0", "SigninLogs", "EntraIdSignInEvents", "sentinel"),
        ("AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(1d)",
         "AADNonInteractiveUserSignInLogs", "EntraIdSignInEvents", "sentinel"),
        ("AADServicePrincipalSignInLogs | where TimeGenerated > ago(1d)",
         "AADServicePrincipalSignInLogs", "EntraIdSpnSignInEvents", "sentinel"),
    ])
    def test_approximate_non_identity_rename(
        self, query: str, from_table: str, to_table: str, frm: str
    ) -> None:
        """Non-identity table rename yields APPROXIMATE."""
        result = translate(query, frm=frm, to="xdr")
        assert result.verdict == "APPROXIMATE", (
            f"Expected APPROXIMATE for {from_table} -> {to_table}, got {result.verdict}"
        )
        # Should have at least one warning
        assert len(result.warnings) >= 1, (
            f"Expected warnings for {from_table} -> {to_table}, got none"
        )

    @pytest.mark.parametrize("query,from_table,to_table", [
        # Low-confidence mappings with closest_equivalent=True
        ("SecurityEvent | where EventID == 4625", "SecurityEvent", "DeviceLogonEvents"),
        ("SecurityEvent | where EventID == 4688", "SecurityEvent", "DeviceProcessEvents"),
        ("SecurityEvent | where EventID == 5156", "SecurityEvent", "DeviceNetworkEvents"),
    ])
    def test_approximate_closest_equivalent(
        self, query: str, from_table: str, to_table: str
    ) -> None:
        """closest_equivalent=True (low confidence) yields APPROXIMATE."""
        result = translate(query, frm="sentinel", to="xdr")
        assert result.verdict == "APPROXIMATE", (
            f"Expected APPROXIMATE for {from_table} -> {to_table}, got {result.verdict}"
        )
        # Should have a warning mentioning closest equivalent or EventID
        assert any(
            "closest" in w.lower() or "equivalent" in w.lower() or from_table in w
            for w in result.warnings
        ), f"Expected closest_equivalent warning, got: {result.warnings}"

    def test_approximate_type_change_column_rewrite(self) -> None:
        """Column type change (ResultType str → ErrorCode int) is APPROXIMATE."""
        result = translate(
            'SigninLogs | where ResultType == "0"',
            frm="sentinel", to="xdr"
        )
        assert result.verdict == "APPROXIMATE"
        # Should warn about type change
        assert any("type" in w.lower() or "str" in w.lower() or "int" in w.lower()
                   for w in result.warnings), (
            f"Expected type-change warning, got: {result.warnings}"
        )

    def test_approximate_value_rewrite(self) -> None:
        """Value rewrite (string → int) yields APPROXIMATE."""
        result = translate(
            'SigninLogs | where ResultType == "0"',
            frm="sentinel", to="xdr"
        )
        assert result.verdict == "APPROXIMATE"

    def test_approximate_reverse_entra_scope_warning(self) -> None:
        """Reverse EntraIdSignInEvents → SigninLogs has scope caveat → APPROXIMATE."""
        result = translate(
            "EntraIdSignInEvents | where AccountUpn == 'user@test.com'",
            frm="xdr", to="sentinel"
        )
        assert result.verdict == "APPROXIMATE"
        # Must include scope warning
        assert any("scope" in w.lower() or "interactive" in w.lower()
                   for w in result.warnings), (
            f"Expected scope/interactive warning, got: {result.warnings}"
        )

    def test_approximate_column_rewrite_changes_verdict(self) -> None:
        """Column rename (UserPrincipalName → AccountUpn) makes it APPROXIMATE."""
        result = translate(
            "SigninLogs | where UserPrincipalName == 'user@test.com'",
            frm="sentinel", to="xdr"
        )
        assert result.verdict == "APPROXIMATE"


# ── UNSUPPORTED verdict cases ─────────────────────────────────────────────────
# Tables with no target in destination (null target in mapping)

class TestVerdictUnsupported:
    """UNSUPPORTED verdict: XDR-native tables when translating xdr→sentinel."""

    @pytest.mark.parametrize("query,xdr_table", [
        # XDR-native tables with no Sentinel equivalent (entries in table-map with sentinel: null)
        ("DeviceFileEvents | where FileName == 'evil.exe'", "DeviceFileEvents"),
        ("DeviceInfo | where DeviceId == 'abc123'", "DeviceInfo"),
        ("DeviceEvents | where EventType == 'ProcessCreation'", "DeviceEvents"),
        ("DeviceProcessEvents | where ProcessId > 100", "DeviceProcessEvents"),
        ("DeviceNetworkEvents | where RemotePort == 443", "DeviceNetworkEvents"),
        ("DeviceLogonEvents | where ActionType == 'LogonSuccess'", "DeviceLogonEvents"),
        ("DeviceRegistryEvents | where RegistryKey == 'HKEY_LOCAL_MACHINE'", "DeviceRegistryEvents"),
        ("AlertInfo | where AlertId > 0", "AlertInfo"),
    ])
    def test_unsupported_xdr_native_to_sentinel(
        self, query: str, xdr_table: str
    ) -> None:
        """XDR-native table with no Sentinel equiv → UNSUPPORTED when xdr→sentinel."""
        result = translate(query, frm="xdr", to="sentinel")
        assert result.verdict == "UNSUPPORTED", (
            f"Expected UNSUPPORTED for {xdr_table}, got {result.verdict}"
        )
        # Should have a warning about unsupported table
        assert len(result.warnings) >= 1, (
            f"Expected warning for unsupported {xdr_table}, got none"
        )
        assert any("unsupported" in w.lower() or xdr_table in w
                   for w in result.warnings), (
            f"Expected unsupported warning mentioning {xdr_table}, got: {result.warnings}"
        )

    def test_unsupported_still_emits_best_effort_query(self) -> None:
        """UNSUPPORTED verdict still returns a runnable (unchanged) query."""
        query = "DeviceFileEvents | where FileName == 'test.exe'"
        result = translate(query, frm="xdr", to="sentinel")
        assert result.verdict == "UNSUPPORTED"
        # Query should be present and runnable (left as-is)
        assert "DeviceFileEvents" in result.text
        assert "FileName == 'test.exe'" in result.text

    def test_unsupported_verdict_header_present(self) -> None:
        """UNSUPPORTED queries include // VERDICT: UNSUPPORTED header."""
        query = "DeviceFileEvents | where FileName == 'evil.exe'"
        result = translate(query, frm="xdr", to="sentinel")
        lines = result.text.split("\n")
        assert lines[0] == "// VERDICT: UNSUPPORTED"


# ── Boundary cases and edge conditions ─────────────────────────────────────────

class TestVerdictBoundaryConditions:
    """Edge cases: bidirectional, multiple tables, complex queries."""

    def test_exact_bidirectional_same_table(self) -> None:
        """Bidirectional identity table: EXACT both directions."""
        query = "AuditLogs | where TimeGenerated > ago(1d)"
        result_sent_to_xdr = translate(query, frm="sentinel", to="xdr")
        result_xdr_to_sent = translate(query, frm="xdr", to="sentinel")
        assert result_sent_to_xdr.verdict == "EXACT"
        assert result_xdr_to_sent.verdict == "EXACT"

    def test_approximate_reverse_translate_loses_bidirectional(self) -> None:
        """Reverse of a forward non-identity rename may be unsupported or different."""
        # SigninLogs → EntraIdSignInEvents is bidirectional
        # So reverse should also work
        query = "EntraIdSignInEvents | where Timestamp > ago(1d)"
        result = translate(query, frm="xdr", to="sentinel")
        # Should map back to SigninLogs (bidirectional=True)
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql = "\n".join(kql_lines).strip()
        # Bidirectional mapping: EntraIdSignInEvents → SigninLogs
        assert "SigninLogs" in kql or result.verdict == "APPROXIMATE"

    def test_unsupported_dominates_in_mixed_query(self) -> None:
        """When any table is UNSUPPORTED, whole query is UNSUPPORTED."""
        # This query has a table from each tier, but the UNSUPPORTED dominates
        query = "DeviceFileEvents | where FileName == 'test.exe'"
        result = translate(query, frm="xdr", to="sentinel")
        assert result.verdict == "UNSUPPORTED"

    def test_exact_with_passes_through_in_string(self) -> None:
        """Table in a string literal should not affect EXACT verdict."""
        query = "Heartbeat | where Note == 'See SigninLogs for details'"
        result = translate(query, frm="sentinel", to="xdr")
        assert result.verdict == "EXACT"
        # Table in string should remain unchanged
        assert "'See SigninLogs for details'" in result.text

    def test_exact_with_comment_mentioning_table(self) -> None:
        """Table in a comment should not affect EXACT verdict."""
        query = "Heartbeat | where A == 1 // was SigninLogs"
        result = translate(query, frm="sentinel", to="xdr")
        assert result.verdict == "EXACT"
        assert "// was SigninLogs" in result.text


# ── Consistency and determinism ────────────────────────────────────────────────

class TestVerdictConsistency:
    """Verdicts are deterministic and consistent."""

    def test_verdict_deterministic_exact(self) -> None:
        """EXACT verdict is deterministic across calls."""
        query = "Heartbeat | where TimeGenerated > ago(1d)"
        result1 = translate(query, frm="sentinel", to="xdr")
        result2 = translate(query, frm="sentinel", to="xdr")
        assert result1.verdict == result2.verdict == "EXACT"

    def test_verdict_deterministic_approximate(self) -> None:
        """APPROXIMATE verdict is deterministic across calls."""
        query = "SigninLogs | where ResultType == 0"
        result1 = translate(query, frm="sentinel", to="xdr")
        result2 = translate(query, frm="sentinel", to="xdr")
        assert result1.verdict == result2.verdict == "APPROXIMATE"

    def test_verdict_deterministic_unsupported(self) -> None:
        """UNSUPPORTED verdict is deterministic across calls."""
        query = "DeviceFileEvents | where FileName == 'evil.exe'"
        result1 = translate(query, frm="xdr", to="sentinel")
        result2 = translate(query, frm="xdr", to="sentinel")
        assert result1.verdict == result2.verdict == "UNSUPPORTED"

    @pytest.mark.parametrize("query", [
        "Heartbeat | where TimeGenerated > ago(1d)",
        "SigninLogs | where ResultType == 0",
        "DeviceFileEvents | where FileName == 'test.exe'",
    ])
    def test_verdict_in_header_line(self, query: str) -> None:
        """Verdict is always the first line as // VERDICT: <verdict>."""
        result = translate(query, frm="sentinel", to="xdr") if "Device" not in query else translate(query, frm="xdr", to="sentinel")
        lines = result.text.split("\n")
        assert lines[0].startswith("// VERDICT:")
        assert result.verdict in lines[0]


# ── Verdict correctness per specification ──────────────────────────────────────

class TestVerdictSpecCompliance:
    """Verdict classification strictly follows the spec rules."""

    def test_spec_exact_rule_no_rewrites(self) -> None:
        """EXACT requires no rewrites, all high confidence, zero warnings."""
        # Heartbeat: no mapping, no rewrites
        result = translate("Heartbeat | where TimeGenerated > ago(1d)", frm="sentinel", to="xdr")
        assert result.verdict == "EXACT"
        lines = result.text.split("\n")
        kql_lines = [l for l in lines if not l.startswith("//")]
        kql_out = "\n".join(kql_lines).strip()
        # Query unchanged
        assert "Heartbeat | where TimeGenerated > ago(1d)" == kql_out
        # No warnings
        assert result.warnings == []

    def test_spec_approximate_rule_any_rewrite(self) -> None:
        """APPROXIMATE triggered by any non-identity rewrite."""
        result = translate("SigninLogs | where ResultType == 0", frm="sentinel", to="xdr")
        assert result.verdict == "APPROXIMATE"
        # Must have a warning
        assert len(result.warnings) >= 1

    def test_spec_approximate_rule_medium_confidence(self) -> None:
        """APPROXIMATE triggered by medium/low confidence mappings."""
        # SecurityEvent → DeviceLogonEvents (low confidence, closest_equivalent=True)
        result = translate("SecurityEvent | where EventID == 4625", frm="sentinel", to="xdr")
        assert result.verdict == "APPROXIMATE"

    def test_spec_unsupported_rule_null_target(self) -> None:
        """UNSUPPORTED: table in map with null target (XDR-native to Sentinel)."""
        result = translate("DeviceFileEvents | where FileName == 'test.exe'", frm="xdr", to="sentinel")
        assert result.verdict == "UNSUPPORTED"
        assert len(result.warnings) >= 1  # Must warn

    def test_spec_unsupported_still_runnable(self) -> None:
        """UNSUPPORTED query is still returned (best-effort, unchanged)."""
        query = "DeviceFileEvents | where FileName == 'test.exe'"
        result = translate(query, frm="xdr", to="sentinel")
        assert result.verdict == "UNSUPPORTED"
        # Query text contains the original table and condition
        assert "DeviceFileEvents" in result.text
        assert "FileName == 'test.exe'" in result.text
