"""KQL context / position state machine.

A single left-to-right pass over the token stream assigns each token a
:class:`Role`, which the translator uses to decide whether a NAME token
should be looked up as a table, column, or left alone.

Key invariants
--------------
* Non-NAME tokens always get ``Role.NONE``.
* An identifier matched by the Pygments lexer as a STRING or COMMENT is
  never seen here as NAME -- that guarantee is upheld by the lexer layer.
* Function calls (NAME immediately followed by ``(``) are classified
  AMBIGUOUS to avoid misrewriting built-in KQL functions (ago, now,
  tostring, etc.).
* ``let X = scalar`` -- *X* is LET_NAME (not rewritten as a table).
  The body after ``=`` may contain further table/column references.
* ``project-rename NewCol = OldCol`` -- NewCol is RENAME_TARGET,
  OldCol is COLUMN.
* Bracketed identifiers ``['col name']`` are reported with
  BRACKETED_COL role on the enclosing STRING tokens.
"""
from __future__ import annotations

from enum import Enum, auto
from typing import Sequence

from shared.kql_translate.lexer import Tok, TokKind


class Role(Enum):
    """Semantic role of a token within the KQL query."""

    NONE = auto()           # non-NAME tokens, or NAME tokens left unclassified for safety
    TABLE = auto()          # table reference (query start, after join/union)
    COLUMN = auto()         # column reference in an expression
    LET_NAME = auto()       # variable name immediately after `let`
    RENAME_TARGET = auto()  # new name in `project-rename new = old`
    AMBIGUOUS = auto()      # cannot safely classify (function call, join param, …)
    BRACKETED_COL = auto()  # string token inside ['...'] column syntax


# ── Constants ────────────────────────────────────────────────────────────────

# KQL keywords that introduce a new tabular expression context; the NAME
# immediately following (after optional whitespace/punct) is a TABLE.
_TABULAR_INTRO_KEYWORDS: frozenset[str] = frozenset(
    {"join", "union", "find", "evaluate", "invoke", "fork"}
)

# KQL keywords that do NOT introduce a table reference; their following NAMEs
# are columns (or AMBIGUOUS if followed by '(').
_COLUMN_CONTEXT_KEYWORDS: frozenset[str] = frozenset(
    {
        "where", "filter", "project", "extend", "summarize",
        "order", "sort", "by", "on", "distinct", "take", "limit",
        "top", "top-nested", "render", "serialize", "mv-expand",
        "mv-apply", "parse", "parse-where", "partition", "as",
        "let",  # after let X =, body is column context
    }
)

# After `join kind=...`, the value of `kind` is a join flavour name (AMBIGUOUS).
_JOIN_KIND_VALUES: frozenset[str] = frozenset(
    {"inner", "innerunique", "leftouter", "rightouter", "fullouter",
     "leftanti", "rightanti", "leftsemi", "rightsemi"}
)


# ── State machine ────────────────────────────────────────────────────────────

def _peek_text(toks: list[Tok], idx: int) -> str:
    """Return text of the next meaningful (non-whitespace) token after idx, or ''."""
    for i in range(idx + 1, len(toks)):
        text = toks[i].text
        if text.strip():
            return text
    return ""


def assign_roles(tokens: Sequence[Tok]) -> list[tuple[Tok, Role]]:
    """Return a parallel list of (token, role) pairs.

    The input *tokens* is the raw output of :func:`~lexer.tokenize`.
    Every token is present in the output in the same order.  Only NAME
    tokens can have a role other than ``Role.NONE``; all others are
    annotated ``Role.NONE``.
    """
    toks = list(tokens)
    n = len(toks)
    roles: list[Role] = [Role.NONE] * n

    # ── Context state variables ──────────────────────────────────────────────
    # We track what the *next* NAME token's role should be.
    _EXPECT_TABLE = "TABLE"
    _EXPECT_TABLE_MULTI = "TABLE_MULTI"   # union/join: multiple tables via commas
    _EXPECT_COLUMN = "COLUMN"
    _EXPECT_LET_NAME = "LET_NAME"
    _EXPECT_RENAME_TARGET = "RENAME_TARGET"
    _EXPECT_RENAME_SOURCE = "RENAME_SOURCE"
    _EXPECT_JOIN_KIND_VALUE = "JOIN_KIND_VALUE"  # 'inner' after kind=
    _EXPECT_JOIN_TABLE = "JOIN_TABLE"

    # At query start, the very first NAME is the leading table.
    expect: str = _EXPECT_TABLE
    in_bracketed_col: bool = False  # inside ['...']

    i = 0
    while i < n:
        tok = toks[i]

        # ── Bracketed column: [ -- marks start ──────────────────────────────
        if tok.kind == TokKind.PUNCT and tok.text == "[":
            in_bracketed_col = True
            i += 1
            continue

        if in_bracketed_col:
            if tok.kind == TokKind.STRING:
                roles[i] = Role.BRACKETED_COL
                i += 1
                continue
            if tok.kind == TokKind.PUNCT and tok.text == "]":
                in_bracketed_col = False
                i += 1
                continue
            i += 1
            continue

        # ── Whitespace / non-meaningful tokens ──────────────────────────────
        if tok.kind == TokKind.OTHER or (tok.kind == TokKind.OTHER and not tok.text.strip()):
            i += 1
            continue

        # ── Comments and strings: always NONE, never consume state ──────────
        if tok.kind in (TokKind.COMMENT, TokKind.STRING):
            roles[i] = Role.NONE
            i += 1
            continue

        # ── Punctuation ──────────────────────────────────────────────────────
        if tok.kind == TokKind.PUNCT:
            if tok.text == "|":
                # Pipe resets to column context; the keyword after | sets finer context
                expect = _EXPECT_COLUMN
            elif tok.text == "(":
                # After join keyword (TABLE or TABLE_MULTI), the NAME inside ( is the table
                if expect in (_EXPECT_JOIN_TABLE, _EXPECT_TABLE, _EXPECT_TABLE_MULTI):
                    expect = _EXPECT_JOIN_TABLE
                # else: ( in other contexts: subquery or function — don't change
            elif tok.text == ")" :
                # Closing a join's subquery — switch back to column context
                if expect in (_EXPECT_JOIN_TABLE, _EXPECT_TABLE):
                    expect = _EXPECT_COLUMN
            elif tok.text == ";":
                # Statement terminator ends a `let X = …` statement.  After `;`
                # the next bare identifier is the leading table of the real query
                # (or another `let` keyword, which the NAME handler re-overrides).
                expect = _EXPECT_TABLE
            elif tok.text == ",":
                # In TABLE_MULTI context (union), commas separate additional table names
                # stay in TABLE_MULTI so subsequent NAMEs are also TABLE
                if expect in (_EXPECT_TABLE_MULTI,):
                    pass  # keep expecting TABLE
            elif tok.text == "=":
                # After `project-rename NewCol =`, next NAME is source (COLUMN)
                if expect == _EXPECT_RENAME_TARGET:
                    expect = _EXPECT_RENAME_SOURCE
                elif expect == _EXPECT_JOIN_KIND_VALUE:
                    pass  # still waiting for the value
                # `let X =` -- after the let-name we hit `=`, body is columns
                elif expect == _EXPECT_COLUMN:
                    pass  # already in column context
            i += 1
            continue

        # ── Keywords ─────────────────────────────────────────────────────────
        if tok.kind == TokKind.KEYWORD:
            kw = tok.text.lower()

            if kw == "let":
                expect = _EXPECT_LET_NAME

            elif kw in ("join",):
                # After join keyword, we may see 'kind=...' before '(Table)'
                # Peek: if next non-ws NAME text is 'kind', set join-kind-param mode
                # Otherwise, expect the table inside the following '('
                # We set JOIN_TABLE and the NAME handler will check for 'kind='
                expect = _EXPECT_JOIN_TABLE  # will be refined in NAME handler

            elif kw == "union":
                # After union, ALL subsequent NAMEs until pipe are table names
                expect = _EXPECT_TABLE_MULTI

            elif kw == "project-rename":
                expect = _EXPECT_RENAME_TARGET

            elif kw == "on":
                # `on Column` in a join
                expect = _EXPECT_COLUMN

            elif kw in _COLUMN_CONTEXT_KEYWORDS:
                expect = _EXPECT_COLUMN

            elif kw == "by":
                expect = _EXPECT_COLUMN

            i += 1
            continue

        # ── NAME tokens ──────────────────────────────────────────────────────
        if tok.kind == TokKind.NAME:
            text = tok.text

            # Special: 'let' itself is tokenized as a Name by KustoLexer
            if text == "let":
                expect = _EXPECT_LET_NAME
                roles[i] = Role.NONE  # the word 'let' itself is not rewritten
                i += 1
                continue

            next_text = _peek_text(toks, i)

            # Check if this NAME is followed immediately by '(' (function call).
            # BUT: don't apply this heuristic when we're expecting a join kind value
            # (e.g. 'inner' in 'join kind=inner (Table)') or a table inside parens.
            if next_text == "(" and expect not in (
                _EXPECT_JOIN_KIND_VALUE,
                _EXPECT_JOIN_TABLE,
                _EXPECT_TABLE,
                _EXPECT_TABLE_MULTI,
            ):
                roles[i] = Role.AMBIGUOUS
                i += 1
                continue

            if expect == _EXPECT_TABLE:
                roles[i] = Role.TABLE
                # After a table name, we're in column context for rest of pipe stage
                expect = _EXPECT_COLUMN

            elif expect == _EXPECT_TABLE_MULTI:
                # Union/multi: all comma-separated NAMEs are tables
                roles[i] = Role.TABLE
                # Stay in TABLE_MULTI — next comma keeps it; pipe resets

            elif expect == _EXPECT_JOIN_TABLE:
                # Check if this is actually 'kind' (join parameter), not a table name
                if text == "kind" and next_text == "=":
                    roles[i] = Role.AMBIGUOUS
                    expect = _EXPECT_JOIN_KIND_VALUE
                else:
                    # NAME just after join keyword (or inside its parens) is the table
                    roles[i] = Role.TABLE
                    expect = _EXPECT_COLUMN

            elif expect == _EXPECT_LET_NAME:
                roles[i] = Role.LET_NAME
                # After let-name, body is column context
                expect = _EXPECT_COLUMN

            elif expect == _EXPECT_RENAME_TARGET:
                roles[i] = Role.RENAME_TARGET
                expect = _EXPECT_RENAME_TARGET  # waiting for '=' to flip to source

            elif expect == _EXPECT_RENAME_SOURCE:
                roles[i] = Role.COLUMN
                expect = _EXPECT_COLUMN

            elif expect == _EXPECT_JOIN_KIND_VALUE:
                # The value after 'kind=' (inner, leftouter, …)
                roles[i] = Role.AMBIGUOUS
                expect = _EXPECT_JOIN_TABLE  # after kind=X, next is '(Table)'

            elif expect == _EXPECT_COLUMN:
                # Check for 'kind' specifically in a join context
                # Heuristic: if text == 'kind' and peek is '=', it's a join param
                if text == "kind" and next_text == "=":
                    roles[i] = Role.AMBIGUOUS
                    expect = _EXPECT_JOIN_KIND_VALUE
                elif text in _JOIN_KIND_VALUES and next_text in ("(", ""):
                    # Bare join kind value without explicit 'kind=' prefix
                    roles[i] = Role.AMBIGUOUS
                else:
                    roles[i] = Role.COLUMN
            else:
                roles[i] = Role.COLUMN

            i += 1
            continue

        # ── Fallback ─────────────────────────────────────────────────────────
        i += 1

    return list(zip(toks, roles))
