"""Warning message builders for the KQL translator.

Each function returns a formatted ``// WARNING: ...`` string.  The translator
collects these and prepends them (without the ``//`` prefix) to the
``TranslateResult.warnings`` list.
"""
from __future__ import annotations


def table_scope_change(src: str, dst: str, notes: str | None) -> str:
    """Table rename introduces a schema/scope change."""
    msg = f"Table {src!r} -> {dst!r} is a non-identity rewrite."
    if notes:
        msg += f" {notes}"
    return msg


def table_closest_equivalent(src: str, dst: str, notes: str | None) -> str:
    """Target is only the closest equivalent, not a direct replacement."""
    msg = f"Table {src!r} has no direct XDR equivalent; {dst!r} is the closest substitute."
    if notes:
        msg += f" {notes}"
    return msg


def table_unsupported(src: str) -> str:
    """Table has no usable target in the destination universe."""
    return (
        f"Table {src!r} has no equivalent in the target universe. "
        "Query left as-is for best-effort execution; results may be empty."
    )


def column_type_change(src_col: str, dst_col: str, notes: str | None) -> str:
    """A column rename involves a type change (e.g. string -> int)."""
    msg = f"Column {src_col!r} -> {dst_col!r}: possible type change."
    if notes:
        msg += f" {notes}"
    return msg


def column_no_equivalent(col: str, table: str) -> str:
    """A column has no equivalent in the target schema.

    The column is left in the query unchanged (best-effort), but the
    filter/projection will not behave as expected in the target dialect.
    """
    return (
        f"Column {col!r} in {table!r} has no equivalent in the target schema. "
        "The column is preserved in the output for best-effort execution, "
        "but the filter or projection will not behave as expected in the target dialect."
    )


# Note: ambiguous_construct() was removed — broad AMBIGUOUS-token warnings
# are intentionally suppressed as noise (AMBIGUOUS tokens are left unchanged
# per spec; only tokens we attempted and failed to rewrite warrant a warning).


def scope_warning_reverse_entra() -> str:
    """Specific scope warning for EntraIdSignInEvents -> Sentinel direction."""
    return (
        "EntraIdSignInEvents merges interactive + non-interactive sign-ins. "
        "Reversing to SigninLogs (interactive only) over-includes non-interactive rows. "
        "Consider filtering on IsInteractive if present, or using AADNonInteractiveUserSignInLogs."
    )
