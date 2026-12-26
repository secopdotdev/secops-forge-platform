"""Structural-equivalence test harness for the KQL translator (HUNT-05).

Scoped-down deliverable (see shared/kql_translate/structural_compare.py's module
docstring for the full rationale): NOT a semantic-equivalence prover — a practical
structural comparator that tokenizes translator output against a hand-written reference
query and diffs pipe-stage-by-pipe-stage, catching classes of divergence the existing
golden-pair gate's substring check (tests/test_kql_translate_golden.py) cannot: a missing
stage, a reordered stage, or a stage whose clause differs from the reference.

All hermetic (offline) — no network, no credentials.
"""
from __future__ import annotations

from shared.kql_translate.structural_compare import (
    compare_structural,
    strip_translator_header,
)
from shared.kql_translate.translate import translate


def _translate_bare(kql: str, frm: str, to: str) -> str:
    """Translate and strip the // VERDICT/WARNING header, returning bare KQL."""
    result = translate(kql, frm=frm, to=to)
    return strip_translator_header(result.text)


# ---------------------------------------------------------------------------
# Positive cases: translator output IS structurally equivalent to a hand-written
# reference query — the harness must report zero differences.
# ---------------------------------------------------------------------------

class TestStructuralEquivalenceConfirmed:
    def test_exact_passthrough_table_structurally_identical_to_input(self):
        """Heartbeat is absent from the mapping table (EXACT, pass-through, no rewrites)
        — the output must be structurally IDENTICAL to the input, not just 'contains
        the same substrings'."""
        kql_in = "Heartbeat | where TimeGenerated > ago(1d)"
        actual = _translate_bare(kql_in, frm="sentinel", to="xdr")
        diff = compare_structural(actual, expected=kql_in)
        assert diff.equivalent, diff.differences

    def test_signinlogs_rewrite_matches_hand_written_reference(self):
        """SigninLogs -> EntraIdSignInEvents, ResultType -> ErrorCode: the translator's
        output must structurally match a hand-written reference query using the
        documented target schema (table + column rename), not merely contain the
        substrings 'EntraIdSignInEvents' and 'ErrorCode' somewhere in the text."""
        kql_in = "SigninLogs | where ResultType == 0"
        actual = _translate_bare(kql_in, frm="sentinel", to="xdr")
        expected = "EntraIdSignInEvents | where ErrorCode == 0"
        diff = compare_structural(actual, expected=expected)
        assert diff.equivalent, diff.differences

    def test_unsupported_table_left_unchanged_structurally(self):
        """DeviceFileEvents has no Sentinel equivalent (UNSUPPORTED) — the query is left
        as-is; structurally identical to the input."""
        kql_in = "DeviceFileEvents | where FileName == 'evil.exe'"
        actual = _translate_bare(kql_in, frm="xdr", to="sentinel")
        diff = compare_structural(actual, expected=kql_in)
        assert diff.equivalent, diff.differences

    def test_insignificant_whitespace_differences_do_not_count_as_divergence(self):
        """Multi-line / extra-whitespace formatting of an otherwise-identical query must
        compare equivalent — the comparator normalizes insignificant whitespace."""
        a = "Heartbeat\n|   where   TimeGenerated > ago(1d)"
        b = "Heartbeat | where TimeGenerated > ago(1d)"
        diff = compare_structural(a, b)
        assert diff.equivalent, diff.differences


# ---------------------------------------------------------------------------
# Negative cases: the harness must actually FLAG real divergence — proving this is a
# genuine structural check, not a rubber stamp.
# ---------------------------------------------------------------------------

class TestStructuralDivergenceFlagged:
    def test_wrong_column_name_flagged(self):
        """A hand-written 'expected' query using the WRONG target column must be flagged
        — proves the harness actually inspects stage content, not just stage count."""
        kql_in = "SigninLogs | where ResultType == 0"
        actual = _translate_bare(kql_in, frm="sentinel", to="xdr")
        wrong_expected = "EntraIdSignInEvents | where ResultCode == 0"  # wrong column name
        diff = compare_structural(actual, expected=wrong_expected)
        assert not diff.equivalent
        assert any("stage 1" in d for d in diff.differences)

    def test_missing_stage_flagged(self):
        """A reference query missing a pipe stage present in the actual query must be
        flagged with an explicit stage-count mismatch, not silently pass."""
        actual = "Heartbeat | where TimeGenerated > ago(1d) | summarize count()"
        expected = "Heartbeat | where TimeGenerated > ago(1d)"   # missing the summarize stage
        diff = compare_structural(actual, expected=expected)
        assert not diff.equivalent
        assert any("only in actual" in d for d in diff.differences)

    def test_reordered_stages_flagged(self):
        """Two queries with the same stages in a DIFFERENT order must be flagged as
        divergent — this is the explicit, documented scope-down: the comparator does
        NOT understand KQL semantics (a filter's stage position generally matters for
        KQL performance/correctness in ways a naive set-comparison would miss), so
        reordering is treated as real structural divergence, never silently accepted."""
        actual = "T | where A == 1 | where B == 2"
        expected = "T | where B == 2 | where A == 1"
        diff = compare_structural(actual, expected=expected)
        assert not diff.equivalent
        assert any("stage 1" in d for d in diff.differences)

    def test_extra_table_name_in_actual_flagged_by_stage_count(self):
        actual = "T | where A == 1"
        expected = "T | where A == 1 | where B == 2"
        diff = compare_structural(actual, expected=expected)
        assert not diff.equivalent
        assert any("only in expected" in d for d in diff.differences)


# ---------------------------------------------------------------------------
# strip_translator_header
# ---------------------------------------------------------------------------

def test_strip_translator_header_removes_comment_lines_only():
    translator_output = (
        "// VERDICT: APPROXIMATE\n"
        "// WARNING: something\n"
        "EntraIdSignInEvents | where ErrorCode == 0"
    )
    bare = strip_translator_header(translator_output)
    assert bare == "EntraIdSignInEvents | where ErrorCode == 0"
    assert "//" not in bare
