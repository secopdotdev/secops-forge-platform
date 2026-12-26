"""KQL lexer wrapper.

Wraps ``pygments.lexers.KustoLexer`` and classifies each token into a small,
translator-relevant kind enum.  Identifiers inside string literals or
``//`` comments are classified as STRING/COMMENT respectively — they are
NEVER exposed as NAME tokens, which is the core lexer-safety guarantee.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto

from pygments.lexers.kusto import KustoLexer
from pygments.token import _TokenType  # type: ignore[attr-defined]


class TokKind(Enum):
    """Translator-facing token kind (coarser than Pygments token types)."""

    NAME = auto()     # Token.Name.* — identifiers: tables, columns, let names
    KEYWORD = auto()  # Token.Keyword — KQL operators: where, join, let…
    STRING = auto()   # Token.Literal.String.* — string literals (opaque)
    COMMENT = auto()  # Token.Comment.* — // comments (opaque)
    PUNCT = auto()    # Token.Punctuation — | == ( ) [ ] , = > < !
    OTHER = auto()    # everything else: numbers, whitespace, operators…


def _classify(tok_type: _TokenType) -> TokKind:
    """Map a Pygments token type to a ``TokKind``.

    ``_TokenType.__contains__`` returns True when *tok_type* is a sub-type,
    so ``Token.Name in Token.Name`` is True and
    ``Token.Name.Builtin in Token.Name`` is also True.
    We use the string fallback because the attribute import of ``_TokenType``
    gives pyright enough information to call ``in``.
    """
    tok_str = str(tok_type)
    if tok_str.startswith("Token.Name"):
        return TokKind.NAME
    if tok_str.startswith("Token.Keyword"):
        return TokKind.KEYWORD
    if tok_str.startswith("Token.Literal.String") or tok_str.startswith("Token.String"):
        return TokKind.STRING
    if tok_str.startswith("Token.Comment"):
        return TokKind.COMMENT
    if tok_str.startswith("Token.Punctuation"):
        return TokKind.PUNCT
    return TokKind.OTHER


@dataclass(frozen=True)
class Tok:
    """A single token from the KQL token stream."""

    kind: TokKind
    text: str
    pos: int  # byte offset in original input string


def tokenize(kql: str) -> list[Tok]:
    """Tokenize *kql* into a list of :class:`Tok` objects.

    Pygments' ``get_tokens`` appends a trailing ``\\n``; we strip it so that
    ``''.join(t.text for t in tokenize(kql)) == kql`` holds.
    """
    lexer = KustoLexer()
    tokens: list[Tok] = []
    for pos, tok_type, text in lexer.get_tokens_unprocessed(kql):
        kind = _classify(tok_type)
        tokens.append(Tok(kind=kind, text=text, pos=pos))
    return tokens
