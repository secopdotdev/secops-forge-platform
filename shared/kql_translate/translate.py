"""Bidirectional Sentinel ↔ Defender XDR KQL translator.

Entry point: :func:`translate`.

Contract
--------
* Always returns runnable KQL (never raises on any syntactically valid input).
* Emits ``// VERDICT: EXACT | APPROXIMATE | UNSUPPORTED`` as the first line.
* Emits ``// WARNING: <message>`` lines for each semantic delta.
* NEVER rewrites identifiers inside string literals or ``//`` comments.
* Mappings come exclusively from ``data/kql-mappings/*.json`` via
  :class:`~shared.kql_translate.mapping.MappingDB`.

Verdict rules
-------------
* EXACT    — no rewrites, all high confidence, zero warnings.
* APPROXIMATE — any non-identity rewrite, or medium/low confidence, or a note.
* UNSUPPORTED — a referenced table has no target in the destination universe
                (still emits best-effort query + WARNING).

Scoring semantics
-----------------
* Table absent from map → pass-through, no warning, EXACT (unknown LA tables
  work in the unified portal unchanged; e.g. Heartbeat).
* Table in map with null target (XDR-native queried in sentinel direction) →
  UNSUPPORTED, loud WARNING, query left as-is.
* Table in map with closest_equivalent=True → APPROXIMATE, WARNING.
* Non-identity table rename → APPROXIMATE, WARNING (notes from table entry).
* Column with type-change hint (notes contain 'type' or 'cast' keywords) →
  APPROXIMATE, type-change WARNING.
* AMBIGUOUS role token → left unchanged (no WARNING, per spec: only warn if
  you actually had something to rewrite but couldn't). The
  ``warnings.ambiguous_construct()`` stub was removed — broad AMBIGUOUS
  warnings are pure noise since AMBIGUOUS covers every KQL function call;
  only tokens we attempted and failed to rewrite warrant a warning.
* Column with null target (no equivalent in destination schema) → APPROXIMATE,
  WARNING via ``warnings.column_no_equivalent()``, column left as-is.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from shared.kql_translate.context import Role, assign_roles
from shared.kql_translate.lexer import Tok, TokKind, tokenize
from shared.kql_translate.mapping import MappingDB
from shared.kql_translate import warnings as _warn


# ── Locate the mappings directory ────────────────────────────────────────────

def _default_mapping_dir() -> Path:
    """Return the project-root ``data/kql-mappings`` directory."""
    # Walk up from this file location to find data/kql-mappings
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "data" / "kql-mappings"
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError(
        "Could not locate data/kql-mappings/ relative to shared/kql_translate/translate.py"
    )


# ── Result dataclass ─────────────────────────────────────────────────────────

@dataclass
class TranslateResult:
    """Output of :func:`translate`."""

    text: str               # full output: verdict + warning lines + rewritten KQL
    verdict: str            # "EXACT" | "APPROXIMATE" | "UNSUPPORTED"
    warnings: list[str] = field(default_factory=list)


# ── Verdict constants ─────────────────────────────────────────────────────────

_EXACT = "EXACT"
_APPROXIMATE = "APPROXIMATE"
_UNSUPPORTED = "UNSUPPORTED"


# ── Type-change detection ────────────────────────────────────────────────────

_TYPE_CHANGE_RE = re.compile(
    r"type|cast|string|int|str\b|'[^']*'->|->int|->str",
    re.IGNORECASE,
)


def _is_type_change(notes: str | None) -> bool:
    if notes is None:
        return False
    return bool(_TYPE_CHANGE_RE.search(notes))


# ── Scope warning triggers ───────────────────────────────────────────────────

# Table pairs that require an explicit scope warning on reverse translation
# (EntraIdSignInEvents merges interactive + non-interactive sign-ins)
_SCOPE_WARN_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("EntraIdSignInEvents", "SigninLogs"),
        ("EntraIdSignInEvents", "AADNonInteractiveUserSignInLogs"),
    }
)


# ── Main translator ──────────────────────────────────────────────────────────

def translate(
    kql: str,
    *,
    frm: str,
    to: str,
    mapping_dir: Path | None = None,
    db: MappingDB | None = None,
) -> TranslateResult:
    """Translate *kql* from dialect *frm* to *to*.

    Parameters
    ----------
    kql:         KQL query string.
    frm:         ``"sentinel"`` or ``"xdr"``.
    to:          ``"xdr"`` or ``"sentinel"``.
    mapping_dir: Override the mapping directory (for testing).  Ignored when
                 *db* is provided.
    db:          Pre-constructed :class:`MappingDB` instance.  Pass a shared
                 instance when translating many queries (e.g. ``--input-dir``
                 batch mode) to avoid re-parsing the JSON on every call.
    """
    if frm == to:
        return TranslateResult(text=f"// VERDICT: {_EXACT}\n{kql}", verdict=_EXACT)

    db = db or MappingDB(mapping_dir or _default_mapping_dir())
    toks = tokenize(kql)
    annotated = assign_roles(toks)

    # ── Pass 1: identify the leading table ──────────────────────────────────
    # We need the table name early to look up columns correctly.
    # Tables in TABLE role are collected in order.
    table_names_in_order: list[str] = []
    for tok, role in annotated:
        if tok.kind == TokKind.NAME and role == Role.TABLE:
            table_names_in_order.append(tok.text)

    # For single-table queries, the leading table drives column lookup.
    # For multi-table, we use the first table (and mark AMBIGUOUS warnings
    # for later tables which may have different column contexts).
    leading_src_table = table_names_in_order[0] if table_names_in_order else ""

    # Look up the leading table's mapping
    leading_table_result = db.table(leading_src_table, frm=frm, to=to) if leading_src_table else None

    # Whether column lookups are active: only when the table is known in the mapping.
    # If the table is absent (e.g. Heartbeat), we pass through all columns unchanged.
    # If the table has a null target (UNSUPPORTED), columns are also passed through.
    _table_known = leading_table_result is not None

    # Determine sentinel/xdr pair for column lookups
    if frm == "sentinel":
        sentinel_table = leading_src_table
        xdr_table = (leading_table_result.mapped if leading_table_result else leading_src_table)
    else:
        xdr_table = leading_src_table
        sentinel_table = (leading_table_result.mapped if leading_table_result else leading_src_table)

    # ── Pass 2: rewrite tokens ───────────────────────────────────────────────
    out_parts: list[str] = []
    collected_warnings: list[str] = []
    verdict = _EXACT
    seen_warning_messages: set[str] = set()

    def add_warning(msg: str) -> None:
        if msg not in seen_warning_messages:
            seen_warning_messages.add(msg)
            collected_warnings.append(msg)

    # Track last column NAME for value-position tracking
    last_column_src: str = ""
    last_column_dst: str = ""

    # ── Per-table column scoping (C3 fix) ────────────────────────────────────
    # Once we encounter a join/union sub-table (the SECOND or later TABLE token),
    # we cannot safely map subsequent columns against the leading-table pair: the
    # column might belong to the sub-table or to the merged result, not to the
    # leading table.  Silently mis-rewriting is worse than leaving it unchanged.
    #
    # Strategy:
    # * _seen_leading_table — True once we have processed the first TABLE token
    #   (the leading table).  Used to distinguish the leading table from sub-tables.
    # * _past_non_leading_table — True once we have processed ANY TABLE token
    #   after the leading table (join/union sub-table).  From that point on,
    #   COLUMN tokens use warn-and-skip rather than the leading-table pair.
    _seen_leading_table: bool = False
    _past_non_leading_table: bool = False
    # Emitted once per query when we first skip a post-join/union column.
    _multi_table_col_warning_emitted: bool = False

    # Detect UNSUPPORTED: leading table has target=None (XDR-native in sentinel direction)
    leading_unsupported = False
    if leading_src_table and leading_table_result is None:
        # Check if this table IS in the map but with a null target
        # (table absent from map → pass-through; table in map but null target → UNSUPPORTED)
        if db.table_has_null_target(leading_src_table, frm):
            leading_unsupported = True
            verdict = _UNSUPPORTED
            add_warning(_warn.table_unsupported(leading_src_table))

    # ── Helpers for value-position lookahead ────────────────────────────────
    _CMP_OPS: frozenset[str] = frozenset({"==", "!=", "=~", "!~"})

    def _coalesce_value(start: int) -> tuple[str, int] | None:
        """Scan forward from *start* (inclusive) to find and coalesce a value.

        Skips leading OTHER (whitespace/operators already consumed) tokens.
        Coalesces adjacent STRING tokens into a single string (Pygments splits
        ``"0"`` into ``'"``, ``'0'``, ``'"'`` — three tokens).
        Returns ``(coalesced_text, one_past_last_consumed)`` or ``None`` if no
        value-like token is found before the next NAME/KEYWORD/PUNCT.
        """
        j = start
        n = len(annotated)
        # Collect consecutive STRING tokens (handles split "0" → '"','0','"')
        if j < n and annotated[j][0].kind == TokKind.STRING:
            parts: list[str] = []
            while j < n and annotated[j][0].kind == TokKind.STRING:
                parts.append(annotated[j][0].text)
                j += 1
            return "".join(parts), j
        # Single OTHER token (bare numeric literal like 0 or 4625)
        if j < n and annotated[j][0].kind == TokKind.OTHER:
            txt = annotated[j][0].text
            if txt.strip() and txt.strip().lstrip("-").isdigit():
                return txt.strip(), j + 1
        return None

    i = 0
    while i < len(annotated):
        tok, role = annotated[i]

        if tok.kind != TokKind.NAME or role == Role.NONE:
            out_parts.append(tok.text)
            i += 1
            continue

        if role == Role.AMBIGUOUS or role == Role.BRACKETED_COL or role == Role.LET_NAME or role == Role.RENAME_TARGET:
            # Do not rewrite; no warning needed (AMBIGUOUS is expected behavior)
            out_parts.append(tok.text)
            i += 1
            continue

        text = tok.text

        # ── TABLE token ──────────────────────────────────────────────────────
        if role == Role.TABLE:
            # C3: track whether this is the leading table or a sub-table.
            # _seen_leading_table is False for the very first TABLE token.
            is_leading = not _seen_leading_table
            if not _seen_leading_table:
                _seen_leading_table = True  # type: ignore[assignment]
            else:
                # Second or later TABLE token → join/union sub-table encountered.
                _past_non_leading_table = True  # type: ignore[assignment]

            tbl_result = db.table(text, frm=frm, to=to)
            if tbl_result is None:
                # Check if this is UNSUPPORTED (null-target) vs absent (pass-through)
                if db.table_has_null_target(text, frm):
                    out_parts.append(text)  # leave as-is
                    if verdict != _UNSUPPORTED:
                        verdict = _UNSUPPORTED
                    add_warning(_warn.table_unsupported(text))
                else:
                    # Absent → pass-through, no change, EXACT preserved
                    out_parts.append(text)
            else:
                mapped = tbl_result.mapped
                out_parts.append(mapped)

                # Update table context for column lookups when this is the leading table
                if is_leading:
                    if frm == "sentinel":
                        xdr_table = mapped
                    else:
                        sentinel_table = mapped

                if mapped != text:
                    # Non-identity: APPROXIMATE + scope warning
                    if verdict == _EXACT:
                        verdict = _APPROXIMATE
                    elif verdict == _UNSUPPORTED:
                        pass  # keep UNSUPPORTED

                    if tbl_result.closest_equivalent:
                        add_warning(_warn.table_closest_equivalent(text, mapped, tbl_result.notes))
                    else:
                        # Check for scope warning triggers (reverse Entra direction)
                        if frm == "xdr" and (text, mapped) in _SCOPE_WARN_PAIRS:
                            add_warning(_warn.scope_warning_reverse_entra())
                        else:
                            add_warning(_warn.table_scope_change(text, mapped, tbl_result.notes))

                    if tbl_result.confidence in ("medium", "low"):
                        if verdict == _EXACT:
                            verdict = _APPROXIMATE
                elif tbl_result.notes:
                    # Identity mapping with notes (e.g. IdentityInfo has schema diffs)
                    # Keep EXACT unless there are other issues
                    pass
            i += 1

        # ── COLUMN token ─────────────────────────────────────────────────────
        elif role == Role.COLUMN:
            if not _table_known:
                # Table absent from map → pass-through all columns unchanged
                out_parts.append(text)
                i += 1
                continue

            # C3: once we have seen a non-leading TABLE token (join / union),
            # columns in the query cannot be safely attributed to the leading table.
            # Warn-and-skip to prevent silent mis-rewrites (e.g. Location→Country
            # applied to a SecurityEvent column that happens to share the name).
            if _past_non_leading_table:
                if not _multi_table_col_warning_emitted:
                    add_warning(
                        "Columns after a join/union with multiple tables are not "
                        "auto-translated (table context is ambiguous). "
                        "Review post-join/union columns manually."
                    )
                    _multi_table_col_warning_emitted = True  # type: ignore[assignment]
                out_parts.append(text)
                last_column_src = text
                last_column_dst = text
                i += 1
                continue

            col_result = db.column(
                text,
                sentinel_table=sentinel_table,
                xdr_table=xdr_table,
                frm=frm,
                to=to,
            )
            if col_result is None:
                out_parts.append(text)
                last_column_src = text
                last_column_dst = text
                i += 1
            else:
                mapped = col_result.mapped
                out_parts.append(mapped)
                last_column_src = text
                last_column_dst = mapped

                # Detect null-target (no-equivalent) columns.  Both a null-target
                # and a genuine same-name identity column produce mapped == text,
                # so we must probe the map directly rather than relying on
                # mapped != text.
                if db.column_has_null_target(
                    text,
                    sentinel_table=sentinel_table,
                    xdr_table=xdr_table,
                    frm=frm,
                    to=to,
                ):
                    if verdict == _EXACT:
                        verdict = _APPROXIMATE
                    # Use the source table name for the warning context
                    add_warning(_warn.column_no_equivalent(text, leading_src_table))
                elif mapped != text and verdict not in (_UNSUPPORTED,):
                    if verdict == _EXACT:
                        verdict = _APPROXIMATE
                    # Check for type-change warning
                    if _is_type_change(col_result.notes):
                        add_warning(_warn.column_type_change(text, mapped, col_result.notes))
                    if col_result.confidence in ("medium", "low") and verdict == _EXACT:
                        verdict = _APPROXIMATE
                i += 1

                # ── Value-position lookahead (only after a mapped column) ────
                # Scan: optional whitespace/OTHER → comparison operator (== !=)
                # → optional whitespace/OTHER → value tokens.
                # We only attempt this when the column actually produced a mapping
                # that connects to a value-map entry (same col pair).
                j = i
                n = len(annotated)

                # 1. Consume whitespace tokens (kind OTHER, whitespace-only text)
                pre_op_start = j
                while j < n and annotated[j][0].kind == TokKind.OTHER and not annotated[j][0].text.strip():
                    j += 1

                # 2. Expect a comparison PUNCT operator
                if j < n and annotated[j][0].kind == TokKind.PUNCT and annotated[j][0].text in _CMP_OPS:
                    op_tok_idx = j
                    op_text = annotated[j][0].text
                    j += 1

                    # 3. Consume whitespace after the operator
                    pre_val_start = j
                    while j < n and annotated[j][0].kind == TokKind.OTHER and not annotated[j][0].text.strip():
                        j += 1

                    # 4. Try to coalesce a value at position j
                    val_result = _coalesce_value(j)
                    if val_result is not None:
                        coalesced_val, val_end = val_result

                        # 5. Query value map
                        vmap = db.value(
                            coalesced_val,
                            sentinel_table=sentinel_table,
                            xdr_table=xdr_table,
                            sentinel_col=last_column_src,
                            xdr_col=last_column_dst,
                            frm=frm,
                            to=to,
                        )
                        if vmap is not None:
                            # Emit pre-op whitespace, operator, post-op whitespace,
                            # and the mapped value — consuming original value tokens.
                            for wj in range(pre_op_start, op_tok_idx):
                                out_parts.append(annotated[wj][0].text)
                            out_parts.append(op_text)
                            for wj in range(pre_val_start, j):
                                out_parts.append(annotated[wj][0].text)
                            out_parts.append(vmap.mapped)
                            i = val_end  # skip past all consumed value tokens
                            if verdict == _EXACT:
                                verdict = _APPROXIMATE
                            # (type-change warning already emitted via col_result.notes above)
                            continue
                    # No value match — fall through without consuming lookahead tokens
                    # (they will be emitted in subsequent loop iterations naturally)
        else:
            out_parts.append(tok.text)
            i += 1

    # ── Assemble output ──────────────────────────────────────────────────────
    rewritten_kql = "".join(out_parts)

    header_lines = [f"// VERDICT: {verdict}"]
    for w in collected_warnings:
        header_lines.append(f"// WARNING: {w}")

    full_text = "\n".join(header_lines) + "\n" + rewritten_kql

    return TranslateResult(
        text=full_text,
        verdict=verdict,
        warnings=collected_warnings,
    )


