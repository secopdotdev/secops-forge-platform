"""Structural KQL-equivalence comparator (HUNT-05, deliberately scoped down from a
"semantic equivalence prover").

SCOPE NOTE (read before extending): a genuine semantic-equivalence prover -- proving two
KQL queries always return the same rows on any dataset -- needs a Kusto query-plan
evaluator or a live-execution oracle comparing real result sets. That is a research
problem, not something buildable in this pass, and the task description explicitly says
to scope down rather than half-build something and call it a prover. What follows is a
practical STRUCTURAL comparator instead: it tokenizes two KQL strings with the SAME lexer
the translator itself uses for its rewrite-safety guarantee
(:func:`shared.kql_translate.lexer.tokenize`), splits each into top-level pipe stages
(splitting only on a top-level `|` PUNCT token -- a `|` inside a string literal is a
STRING token, never PUNCT, so IOC content containing a literal pipe character never
misfires), and diffs stage-by-stage after normalizing away insignificant
whitespace/comment differences.

This catches a class of divergence the existing golden-pair gate
(tests/test_kql_translate_golden.py's ``test_expected_substrings_present``) CANNOT --
substring presence says nothing about a stage being reordered, duplicated, or missing
entirely, or an extra/dropped clause the substring check happens not to probe for:
  - a pipe stage present in one query and absent from the other
  - stages in a different order
  - a stage whose token sequence differs from the hand-written reference (extra/missing
    operator, different operand, different column list)

It does NOT prove semantic equivalence: two structurally different but semantically
identical queries (e.g. ``where A and B`` vs ``where B and A``) ARE flagged as a
structural divergence even though they would return the same rows. That is the explicit,
documented scope-down -- this is a structural-equivalence checker, not a semantic prover.
"""
from __future__ import annotations

from dataclasses import dataclass

from shared.kql_translate.lexer import Tok, TokKind, tokenize


def _significant_tokens(kql: str) -> list[Tok]:
    """Tokens with comments dropped and whitespace-only OTHER tokens filtered out."""
    out: list[Tok] = []
    for tok in tokenize(kql):
        if tok.kind == TokKind.COMMENT:
            continue
        if tok.text.strip() == "":
            continue
        out.append(tok)
    return out


def _pipe_stages(kql: str) -> list[str]:
    """Split into top-level pipe-stage strings using token boundaries.

    A `|` that is part of a string literal or comment is never a PUNCT token (the lexer
    classifies those as STRING/COMMENT — see lexer.py's module docstring), so this never
    misfires on a pipe character embedded in IOC content.
    """
    tokens = _significant_tokens(kql)
    stages: list[list[Tok]] = [[]]
    for tok in tokens:
        if tok.kind == TokKind.PUNCT and tok.text == "|":
            stages.append([])
            continue
        stages[-1].append(tok)
    return [_render(stage) for stage in stages if stage]


def _render(tokens: list[Tok]) -> str:
    """Render a token list to a normalized, single-space-joined string.

    Token TEXT is preserved verbatim (never re-cased or rewritten) — only the
    whitespace BETWEEN tokens is normalized, so string-literal content is untouched.
    """
    return " ".join(t.text for t in tokens)


@dataclass(frozen=True)
class StructuralDiff:
    """Result of comparing two KQL queries stage-by-stage."""

    equivalent: bool
    differences: list[str]


def compare_structural(actual: str, expected: str) -> StructuralDiff:
    """Compare two bare KQL query strings (no translator header — see
    :func:`strip_translator_header`) stage-by-stage after tokenizing and normalizing
    insignificant whitespace/comment differences.

    Args:
        actual: e.g. the translator's rewritten KQL.
        expected: a hand-written reference query the caller asserts is equivalent.

    Returns:
        StructuralDiff(equivalent, differences) — ``differences`` is a human-readable
        list, empty exactly when the two queries have the same ordered sequence of
        normalized pipe stages.
    """
    actual_stages = _pipe_stages(actual)
    expected_stages = _pipe_stages(expected)

    diffs: list[str] = []
    n = min(len(actual_stages), len(expected_stages))
    for i in range(n):
        if actual_stages[i] != expected_stages[i]:
            diffs.append(f"stage {i}: actual={actual_stages[i]!r} expected={expected_stages[i]!r}")
    for i in range(n, len(actual_stages)):
        diffs.append(f"stage {i}: only in actual: {actual_stages[i]!r}")
    for i in range(n, len(expected_stages)):
        diffs.append(f"stage {i}: only in expected: {expected_stages[i]!r}")

    return StructuralDiff(equivalent=not diffs, differences=diffs)


def strip_translator_header(translator_output: str) -> str:
    """Strip the translator's ``// VERDICT:`` / ``// WARNING:`` comment header, returning
    the bare KQL. Centralizes the header-stripping already done ad hoc in
    ``utilities/kql-translate.py``'s ``--validate-live`` and
    ``tests/test_kql_translate_golden.py``'s lexer-safety tests, so structural-comparison
    call sites don't duplicate that line-filtering.
    """
    lines = translator_output.split("\n")
    kql_lines = [ln for ln in lines if not ln.lstrip().startswith("//")]
    return "\n".join(kql_lines).strip()
