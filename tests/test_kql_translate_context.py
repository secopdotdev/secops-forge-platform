"""Tests for shared.kql_translate.context — position state machine."""
from __future__ import annotations

import pytest

from shared.kql_translate.context import assign_roles, Role
from shared.kql_translate.lexer import tokenize, TokKind


def _roles_map(kql: str) -> dict[str, Role]:
    """Return {text: role} for every NAME token with a non-COLUMN role, plus first occurrence."""
    toks = tokenize(kql)
    annotated = assign_roles(toks)
    result: dict[str, Role] = {}
    for tok, role in annotated:
        if tok.kind == TokKind.NAME:
            if tok.text not in result:  # first occurrence wins for the mapping
                result[tok.text] = role
    return result


def _role_of(kql: str, name: str) -> Role:
    """Return the role assigned to the first NAME token matching *name*."""
    toks = tokenize(kql)
    annotated = assign_roles(toks)
    for tok, role in annotated:
        if tok.kind == TokKind.NAME and tok.text == name:
            return role
    raise KeyError(f"{name!r} not found as NAME in {kql!r}")


class TestTableRole:
    """Tokens at query-start and after tabular operators get TABLE role."""

    def test_leading_table_name(self) -> None:
        assert _role_of("SigninLogs | where A == 1", "SigninLogs") == Role.TABLE

    def test_table_after_join(self) -> None:
        assert _role_of("T | join (SecurityEvent) on DeviceId", "SecurityEvent") == Role.TABLE

    def test_table_after_union(self) -> None:
        kql = "union SecurityEvent, Syslog"
        roles = _roles_map(kql)
        assert roles["SecurityEvent"] == Role.TABLE
        assert roles["Syslog"] == Role.TABLE

    def test_table_after_join_kind_param(self) -> None:
        """join kind=inner (Table) — table inside parens is TABLE."""
        assert _role_of("T | join kind=inner (SecurityEvent) on DeviceId", "SecurityEvent") == Role.TABLE

    def test_table_after_pipe_starts_new_table_context(self) -> None:
        """After | union, the next names are tables."""
        kql = "T1 | union T2"
        assert _role_of(kql, "T2") == Role.TABLE


class TestColumnRole:
    """Name tokens in filter/expression positions get COLUMN role."""

    def test_where_clause_column(self) -> None:
        assert _role_of("T | where ResultType == '0'", "ResultType") == Role.COLUMN

    def test_extend_column(self) -> None:
        assert _role_of("T | extend X = UserPrincipalName", "UserPrincipalName") == Role.COLUMN

    def test_project_column(self) -> None:
        assert _role_of("T | project TimeGenerated, ResultType", "ResultType") == Role.COLUMN

    def test_summarize_column(self) -> None:
        assert _role_of("T | summarize count() by UserPrincipalName", "UserPrincipalName") == Role.COLUMN

    def test_join_on_column(self) -> None:
        """'on DeviceId' — DeviceId is a join key, i.e. a COLUMN."""
        assert _role_of("T | join (T2) on DeviceId", "DeviceId") == Role.COLUMN

    def test_orderby_column(self) -> None:
        assert _role_of("T | order by TimeGenerated desc", "TimeGenerated") == Role.COLUMN


class TestLetNameRole:
    """Name token immediately after 'let' keyword/name gets LET_NAME role."""

    def test_let_scalar(self) -> None:
        assert _role_of("let threshold = 10; T | where X > threshold", "threshold") == Role.LET_NAME

    def test_let_name_not_column_later(self) -> None:
        """The later use of threshold in the where clause is COLUMN (not LET_NAME)."""
        kql = "let threshold = 10; T | where X > threshold"
        toks = tokenize(kql)
        annotated = assign_roles(toks)
        name_roles = [(t.text, r) for t, r in annotated if t.kind == TokKind.NAME and t.text == "threshold"]
        # First occurrence = LET_NAME, second = COLUMN
        assert name_roles[0][1] == Role.LET_NAME
        assert name_roles[1][1] == Role.COLUMN


class TestRenameTargetRole:
    """Name immediately after project-rename is RENAME_TARGET; the source is COLUMN."""

    def test_rename_target(self) -> None:
        assert _role_of("T | project-rename NewCol = OldCol", "NewCol") == Role.RENAME_TARGET

    def test_rename_source_is_column(self) -> None:
        assert _role_of("T | project-rename NewCol = OldCol", "OldCol") == Role.COLUMN


class TestAmbiguousRole:
    """Function calls and opaque constructs get AMBIGUOUS role."""

    def test_function_call_name_is_ambiguous(self) -> None:
        """ago(1d) — 'ago' is a function call (Name followed by '(')."""
        assert _role_of("T | where TimeGenerated > ago(1d)", "ago") == Role.AMBIGUOUS

    def test_count_function_is_keyword(self) -> None:
        """KustoLexer classifies 'count' as a Keyword, so it has no NAME role."""
        kql = "T | summarize count() by A"
        toks = tokenize(kql)
        # count is a Keyword token, not a Name — so it does not appear in NAME assignments
        kw_texts = [t.text for t in toks if t.kind == TokKind.KEYWORD]
        assert "count" in kw_texts

    def test_join_kind_param_is_ambiguous(self) -> None:
        """'kind' in 'join kind=inner' is a join parameter name, not a table/column."""
        assert _role_of("T | join kind=inner (T2) on DeviceId", "kind") == Role.AMBIGUOUS

    def test_join_kind_value_is_ambiguous(self) -> None:
        """'inner' is a join kind value, not a table/column."""
        assert _role_of("T | join kind=inner (T2) on DeviceId", "inner") == Role.AMBIGUOUS


class TestBracketedColumn:
    """['column name'] constructs — string content parsed as bracketed identifier."""

    def test_bracketed_col_annotated(self) -> None:
        """A bracketed identifier should yield a BRACKETED_COL annotation."""
        kql = "T | where ['my col'] == 1"
        toks = tokenize(kql)
        annotated = assign_roles(toks)
        # The bracketed column is reported as a STRING tok with a BRACKETED_COL role
        bracketed = [
            (t, r) for t, r in annotated
            if r == Role.BRACKETED_COL
        ]
        assert len(bracketed) >= 1


class TestNonNameTokensPassThrough:
    """Non-NAME tokens get NONE role (they are passed through unchanged)."""

    def test_keyword_has_none_role(self) -> None:
        toks = tokenize("T | where A == 1")
        annotated = assign_roles(toks)
        for tok, role in annotated:
            if tok.kind == TokKind.KEYWORD:
                assert role == Role.NONE

    def test_string_has_none_role(self) -> None:
        toks = tokenize("T | where A == '0'")
        annotated = assign_roles(toks)
        for tok, role in annotated:
            if tok.kind == TokKind.STRING:
                assert role == Role.NONE

    def test_comment_has_none_role(self) -> None:
        toks = tokenize("T | where A == 1 // comment")
        annotated = assign_roles(toks)
        for tok, role in annotated:
            if tok.kind == TokKind.COMMENT:
                assert role == Role.NONE
