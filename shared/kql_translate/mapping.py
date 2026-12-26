"""KQL mapping database.

Loads ``data/kql-mappings/{table,column,value}-map.json`` and exposes
three lookup methods consumed by the translator:

* :meth:`MappingDB.table`  — table rename lookup
* :meth:`MappingDB.column` — column rename lookup (star-star universal + table-specific)
* :meth:`MappingDB.value`  — value-level transform lookup

All methods return ``None`` when no mapping applies (the caller treats that
as "leave token unchanged") rather than raising.

Ranking for multi-candidate table lookups
------------------------------------------
The table-map has multiple entries per source table (e.g. ``SigninLogs``
maps to both ``SigninLogs`` as-is AND ``EntraIdSignInEvents`` with rename).
We pick the single best target by:
  1. Eligible set: filter by direction (``bidirectional=True`` required for
     reverse; forward allows ``bidirectional=False`` as hint).
  2. Rank: non-identity (xdr != sentinel) first → closest_equivalent=False
     before True → confidence high>medium>low → file order.
  3. Return the top candidate.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


# ── Result dataclasses ───────────────────────────────────────────────────────

@dataclass(frozen=True)
class TableResult:
    """Result of a table-mapping lookup."""

    mapped: str           # target table name
    confidence: str       # "high" | "medium" | "low"
    closest_equivalent: bool
    notes: str | None


@dataclass(frozen=True)
class ColumnResult:
    """Result of a column-mapping lookup."""

    mapped: str           # target column name (or same as input if identity)
    confidence: str
    notes: str | None


@dataclass(frozen=True)
class ValueResult:
    """Result of a value-mapping lookup."""

    mapped: str           # string representation of the target value
    confidence: str
    note: str | None      # optional transform note (e.g. "cast required")


# ── Confidence ranking helper ────────────────────────────────────────────────

_CONF_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}


def _conf_rank(c: str) -> int:
    return _CONF_RANK.get(c, 99)


# ── MappingDB ────────────────────────────────────────────────────────────────

class MappingDB:
    """Loads and queries the three mapping JSON files.

    Parameters
    ----------
    mapping_dir:
        Path to the directory containing ``table-map.json``,
        ``column-map.json``, and ``value-map.json``.
    """

    def __init__(self, mapping_dir: Path) -> None:
        self._dir = mapping_dir
        self._tables: list[dict[str, Any]] = json.loads(
            (mapping_dir / "table-map.json").read_text(encoding="utf-8")
        )
        self._columns: dict[str, list[dict[str, Any]]] = json.loads(
            (mapping_dir / "column-map.json").read_text(encoding="utf-8")
        )
        self._values: dict[str, dict[str, Any]] = json.loads(
            (mapping_dir / "value-map.json").read_text(encoding="utf-8")
        )

    # ── table() ──────────────────────────────────────────────────────────────

    def table(
        self,
        name: str,
        *,
        frm: str,
        to: str,
    ) -> TableResult | None:
        """Look up the best target table for *name* in the given direction.

        Parameters
        ----------
        name:  Source table name.
        frm:   ``"sentinel"`` or ``"xdr"``.
        to:    ``"xdr"`` or ``"sentinel"``.

        Returns ``None`` if the table is not in the mapping (pass-through).
        """
        src_field = frm       # "sentinel" or "xdr"
        dst_field = to        # "xdr" or "sentinel"

        candidates: list[tuple[int, int, int, int, dict[str, Any]]] = []
        for idx, entry in enumerate(self._tables):
            src_val = entry.get(src_field)
            dst_val = entry.get(dst_field)

            # Source must match
            if src_val != name:
                continue
            # Destination must exist
            if dst_val is None:
                continue

            # Reverse translation requires bidirectional=True
            if frm == "xdr" and not entry.get("bidirectional", False):
                continue

            is_identity = src_val == dst_val
            is_closest = entry.get("closest_equivalent", False)
            conf = _conf_rank(entry.get("confidence", "low"))

            # Sort key: non-identity first (0), closest_equiv second (is_closest → 1)
            candidates.append((
                1 if is_identity else 0,   # prefer non-identity
                1 if is_closest else 0,    # prefer non-closest
                conf,                      # prefer high confidence
                idx,                       # stable sort by file order
                entry,
            ))

        if not candidates:
            return None

        candidates.sort(key=lambda x: (x[0], x[1], x[2], x[3]))
        _, _, _, _, best = candidates[0]

        dst_val = best[dst_field]
        return TableResult(
            mapped=dst_val,
            confidence=best.get("confidence", "low"),
            closest_equivalent=best.get("closest_equivalent", False),
            notes=best.get("notes") or None,
        )

    # ── column() ─────────────────────────────────────────────────────────────

    def column(
        self,
        name: str,
        *,
        sentinel_table: str,
        xdr_table: str,
        frm: str,
        to: str,
    ) -> ColumnResult | None:
        """Look up a column rename for *name*.

        Applies the ``*->*`` universal rule as a base, then overlays
        table-specific rules (table-specific takes precedence).

        Parameters
        ----------
        name:           Source column name.
        sentinel_table: The Sentinel table name for this pair.
        xdr_table:      The XDR table name for this pair.
        frm:            ``"sentinel"`` or ``"xdr"``.
        to:             ``"xdr"`` or ``"sentinel"``.
        """
        src_field = frm
        dst_field = to

        # Build lookup order: *->* first (only for non-identity table pairs),
        # then table-specific override.
        # The *->* rule (TimeGenerated→Timestamp) must NOT fire for Sentinel/LA
        # pass-through tables (AuditLogs→AuditLogs, SecurityEvent→SecurityEvent,
        # etc.) because those tables keep TimeGenerated in the unified portal.
        # A table-specific pair entry can still override *->* for non-identity pairs.
        pair_key = f"{sentinel_table}->{xdr_table}"
        is_identity_pair = sentinel_table == xdr_table
        rule_lists: list[list[dict[str, Any]]] = []
        if not is_identity_pair:
            rule_lists.append(self._columns.get("*->*", []))
        rule_lists.append(self._columns.get(pair_key, []))

        result: ColumnResult | None = None
        for rule_list in rule_lists:
            for entry in rule_list:
                if entry.get(src_field) == name:
                    dst_val = entry.get(dst_field)
                    if dst_val is None:
                        # Null target means "no equivalent" — column is lost in translation
                        # Return a special result with the source name to signal this
                        result = ColumnResult(
                            mapped=name,
                            confidence=entry.get("confidence", "low"),
                            notes=entry.get("notes") or None,
                        )
                    else:
                        result = ColumnResult(
                            mapped=dst_val,
                            confidence=entry.get("confidence", "low"),
                            notes=entry.get("notes") or None,
                        )
                    # Table-specific entry found; don't break from outer loop
                    # (outer loop handles override: last write wins, so table-specific
                    # overwrites *->*)
        return result

    # ── value() ──────────────────────────────────────────────────────────────

    def value(
        self,
        val: str,
        *,
        sentinel_table: str,
        xdr_table: str,
        sentinel_col: str,
        xdr_col: str,
        frm: str,
        to: str,
    ) -> ValueResult | None:
        """Look up a value-level transform.

        Tries the ``"SentinelTable.SentinelCol->XdrTable.XdrCol"`` key first.
        Direction: if ``frm=="sentinel"``, match ``from``/``from_value`` field;
        reverse matches ``to``/``to_value`` field.

        **Supported transform shapes in value-map.json:**

        * ``{"from": <val>, "to": <val>, ...}`` — cross-column shape (e.g.
          ``SigninLogs.ResultType->EntraIdSignInEvents.ErrorCode``).
        * ``{"from_value": <val>, "to_value": <val>, ...}`` — per-table shape
          (e.g. ``SecurityEvent.EventID->DeviceLogonEvents.ActionType``).

        **Not applied by the translator:**

        * Top-level dictionary keys that are NOT of the form
          ``"SentinelTable.col->XdrTable.col"`` (e.g. ``"boolean"``,
          ``"EntraIdSignInEvents.RiskLevelAggregated"``) are reference metadata
          and are intentionally ignored by this method.  Their ``transforms``
          entries with only ``"value"``/``"meaning"`` (no ``from``/``to``) are
          also skipped — these document XDR-internal encodings, not cross-dialect
          rewrites.

        Returns ``None`` if no transform applies.
        """
        # The canonical key is always sentinel->xdr direction
        key = f"{sentinel_table}.{sentinel_col}->{xdr_table}.{xdr_col}"
        entry = self._values.get(key)

        if entry is None:
            return None

        transforms = entry.get("transforms", [])
        confidence = entry.get("confidence", "low")

        for transform in transforms:
            # Support both canonical shapes:
            #   cross-column shape:  {"from": <val>, "to": <val>}
            #   per-table shape:     {"from_value": <val>, "to_value": <val>}
            # Use ``is None`` (not truthiness) so that numeric 0 / False are not
            # silently skipped.
            from_val = transform.get("from")
            if from_val is None:
                from_val = transform.get("from_value")

            to_val = transform.get("to")
            if to_val is None:
                to_val = transform.get("to_value")

            note = transform.get("note") or transform.get("caveat") or None

            # Skip entries that have neither a from nor a to (e.g. reference-only
            # entries with only "meaning" / "direction" keys).
            if from_val is None and to_val is None:
                continue

            if frm == "sentinel":
                # Match on 'from'/'from_value' field (sentinel value)
                if from_val is not None and (
                    str(from_val) == str(val) or from_val == val
                ):
                    return ValueResult(
                        mapped=str(to_val),
                        confidence=confidence,
                        note=note,
                    )
            else:
                # Reverse: match on 'to'/'to_value' field (xdr value)
                if to_val is not None and (
                    str(to_val) == str(val) or to_val == val
                ):
                    return ValueResult(
                        mapped=str(from_val),
                        confidence=confidence,
                        note=note,
                    )

        return None

    # ── Public introspection helpers ─────────────────────────────────────────

    def table_has_null_target(self, name: str, frm: str) -> bool:
        """Return True if *name* is in the table map but has a null target.

        "Null target" means the table exists in the source dialect but has no
        equivalent in the destination dialect (e.g. an XDR-native table when
        translating xdr→sentinel).

        Parameters
        ----------
        name: Source table name.
        frm:  ``"sentinel"`` or ``"xdr"`` — the source dialect.
        """
        dst_field = "xdr" if frm == "sentinel" else "sentinel"
        for entry in self._tables:
            if entry.get(frm) == name and entry.get(dst_field) is None:
                return True
        return False

    def column_has_null_target(
        self,
        col_name: str,
        *,
        sentinel_table: str,
        xdr_table: str,
        frm: str,
        to: str,
    ) -> bool:
        """Return True if *col_name* is in the column map but has a null target.

        Mirrors the lookup order of :meth:`column` (``*->*`` first, then the
        table-specific pair key; last-write-wins).

        Parameters
        ----------
        col_name:       Source column name.
        sentinel_table: Sentinel table name for the pair.
        xdr_table:      XDR table name for the pair.
        frm:            ``"sentinel"`` or ``"xdr"``.
        to:             ``"xdr"`` or ``"sentinel"``.
        """
        pair_key = f"{sentinel_table}->{xdr_table}"
        is_identity_pair = sentinel_table == xdr_table
        rule_lists: list[list[dict[str, Any]]] = []
        if not is_identity_pair:
            rule_lists.append(self._columns.get("*->*", []))
        rule_lists.append(self._columns.get(pair_key, []))
        found_null: bool = False
        for rule_list in rule_lists:
            for entry in rule_list:
                if entry.get(frm) == col_name:
                    found_null = entry.get(to) is None
        return found_null
