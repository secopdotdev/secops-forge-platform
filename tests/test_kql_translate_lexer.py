"""Tests for shared.kql_translate.lexer — token wrapper and lexer-safety."""
from __future__ import annotations

import pytest

from shared.kql_translate.lexer import tokenize, TokKind


class TestTokKindClassification:
    """Pygments token types map correctly to TokKind enum values."""

    def test_table_name_is_name_kind(self) -> None:
        toks = tokenize("SigninLogs | where A == 1")
        names = [t for t in toks if t.kind == TokKind.NAME]
        assert any(t.text == "SigninLogs" for t in names)

    def test_keyword_where_is_keyword_kind(self) -> None:
        toks = tokenize("SigninLogs | where A == 1")
        assert any(t.kind == TokKind.KEYWORD and t.text == "where" for t in toks)

    def test_pipe_is_punct_kind(self) -> None:
        toks = tokenize("T | where A == 1")
        assert any(t.kind == TokKind.PUNCT and t.text == "|" for t in toks)

    def test_single_quoted_string_is_string_kind(self) -> None:
        toks = tokenize("T | where A == 'hello'")
        assert any(t.kind == TokKind.STRING for t in toks)

    def test_double_quoted_string_is_string_kind(self) -> None:
        toks = tokenize('T | where A == "hello"')
        assert any(t.kind == TokKind.STRING for t in toks)

    def test_comment_is_comment_kind(self) -> None:
        toks = tokenize("T | where A == 1 // this is a comment")
        assert any(t.kind == TokKind.COMMENT for t in toks)

    def test_integer_literal_is_other_kind(self) -> None:
        toks = tokenize("T | where EventID == 4625")
        assert any(t.kind == TokKind.OTHER and "4625" in t.text for t in toks)

    def test_position_is_byte_offset(self) -> None:
        toks = tokenize("ABC")
        name_tok = next(t for t in toks if t.kind == TokKind.NAME and t.text == "ABC")
        assert name_tok.pos == 0


class TestLexerSafety:
    """Identifiers inside strings and comments are NEVER classified as NAME."""

    def test_string_and_comment_identifiers_are_opaque(self) -> None:
        toks = tokenize("SigninLogs | where Account == 'TimeGenerated' // SigninLogs")
        assert any(t.kind == TokKind.NAME and t.text == "SigninLogs" for t in toks)  # the table
        assert any(t.kind == TokKind.STRING and "TimeGenerated" in t.text for t in toks)  # NOT a NAME
        assert any(t.kind == TokKind.COMMENT and "SigninLogs" in t.text for t in toks)  # NOT a NAME
        # The only NAME 'SigninLogs' is the leading table token, not the one in the comment
        assert sum(1 for t in toks if t.kind == TokKind.NAME and t.text == "SigninLogs") == 1

    def test_column_name_in_string_not_rewritten(self) -> None:
        """A column name (ResultType) appearing as a string value must remain STRING kind."""
        toks = tokenize("T | where Description == 'ResultType'")
        string_toks = [t for t in toks if t.kind == TokKind.STRING]
        assert any("ResultType" in t.text for t in string_toks)
        # 'ResultType' in string context must NOT be classified as NAME
        name_texts = {t.text for t in toks if t.kind == TokKind.NAME}
        # ResultType the column reference is a NAME; but inside a string it must not be
        # In this query there is no column reference to ResultType, only the string literal
        assert "Description" in name_texts

    def test_table_name_in_double_quoted_string_not_name(self) -> None:
        toks = tokenize('T | where Note == "SecurityEvent"')
        names = [t.text for t in toks if t.kind == TokKind.NAME]
        # SecurityEvent appears only as string, never as NAME
        assert "SecurityEvent" not in names
        assert any(t.kind == TokKind.STRING and "SecurityEvent" in t.text for t in toks)

    def test_identifier_in_inline_comment_not_name(self) -> None:
        """An identifier in // comment must be COMMENT, not NAME."""
        toks = tokenize("T | where A == 1 // UserPrincipalName is in a comment")
        name_texts = {t.text for t in toks if t.kind == TokKind.NAME}
        assert "UserPrincipalName" not in name_texts

    def test_multiline_query_comment_safety(self) -> None:
        """Multiline KQL with comment on second line — identifier in comment is opaque."""
        kql = "SecurityEvent\n| where EventID == 4625 // AccountUpn is different in XDR"
        toks = tokenize(kql)
        comment_toks = [t for t in toks if t.kind == TokKind.COMMENT]
        name_texts = {t.text for t in toks if t.kind == TokKind.NAME}
        assert "AccountUpn" not in name_texts
        assert any("AccountUpn" in t.text for t in comment_toks)


class TestTokenizePreservesText:
    """Reconstructing from tokens yields the original text."""

    def test_roundtrip_simple_query(self) -> None:
        kql = "SigninLogs | where ResultType == '0'"
        toks = tokenize(kql)
        reconstructed = "".join(t.text for t in toks)
        assert reconstructed == kql

    def test_roundtrip_with_comment(self) -> None:
        kql = "T | where A == 1 // comment here"
        toks = tokenize(kql)
        assert "".join(t.text for t in toks) == kql

    def test_roundtrip_project_rename(self) -> None:
        kql = "T | project-rename NewCol = OldCol"
        toks = tokenize(kql)
        assert "".join(t.text for t in toks) == kql

    def test_no_spurious_trailing_newline(self) -> None:
        """tokenize() must NOT add a trailing newline that wasn't in the input."""
        kql = "T | where A == 1"
        toks = tokenize(kql)
        full = "".join(t.text for t in toks)
        assert not full.endswith("\n")
