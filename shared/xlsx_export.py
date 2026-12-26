"""XLSX timeline export (HUNT-04 D13).

A single, reusable export helper: given a list of _NORM_COLS-shaped dicts (the same
schema every hunt module normalize() and shared.hunt.normalize.normalize_results()
produce), write a chronologically-sorted .xlsx workbook. Not hunt-specific — any caller
with normalized-schema rows can use it (the campaign-composite hunt is the first
consumer; kpi-reporting scripts already have their own CSV pattern and are out of scope
for this change).

Uses pandas.DataFrame.to_excel with the openpyxl engine (both already project
dependencies / newly declared in requirements.txt). Atomic write: build in a temp file
in the destination directory, then os.replace — never a partially-written .xlsx on disk.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import date, datetime
from pathlib import Path
from typing import Any, Callable, Sequence

import pandas as pd
from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE

# Columns rendered first, in this order, when present in the input rows — mirrors
# shared.hunt.normalize.NORM_COLS / workflows._harness._NORM_COLS so a caller passing
# either a raw hunt module's normalize() output or normalize_results() output "just
# works" without a schema-mapping step.
_PREFERRED_COLS = [
    "stage", "ts", "platform", "event-type", "source-table", "hostname", "upn",
    "source-ip", "dest-ip", "dest-port", "process-name", "process-path",
    "command-line", "file-name", "sha256", "severity", "description",
]


def _ordered_columns(rows: Sequence[dict[str, Any]]) -> list[str]:
    """Preferred columns first (only those present), then any remaining keys, sorted."""
    present: set[str] = set()
    for row in rows:
        present.update(row.keys())
    ordered = [c for c in _PREFERRED_COLS if c in present]
    remaining = sorted(present - set(ordered))
    return ordered + remaining


# Dataset mode: only plain decimals (no leading zeros, at most 15 integer digits) may become
# numbers; ids, hashes, "007", "1e5" and "1,5" stay text. Always used with fullmatch: "$" would
# also accept a trailing newline.
_PLAIN_DECIMAL = re.compile(r"-?(0|[1-9][0-9]{0,14})(\.[0-9]+)?")
# Characters Excel rejects in a sheet name, plus every control character (they corrupt the XML).
_SHEET_NAME_BAD = re.compile(r"[\[\]:*?/\\\x00-\x1f]")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f]")


def _text(value: Any) -> str:
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def _dataset_cell(value: Any, coerce_numbers: bool) -> Any:
    """One dataset value: text (so a formula-like value can never execute), except a plain
    decimal when coerce_numbers is on. None -> empty, dict/list -> compact JSON."""
    if value is None:
        return None
    text = _text(value)
    if coerce_numbers and _PLAIN_DECIMAL.fullmatch(text):
        return float(text) if "." in text else int(text)
    return ILLEGAL_CHARACTERS_RE.sub("", text)


def _dataset_sheet_name(name: str) -> str:
    return _SHEET_NAME_BAD.sub("", name)[:31] or "Results"


def _dataset_header(name: Any) -> str:
    if not isinstance(name, str):
        raise ValueError(f"xlsx export failed: column name {name!r} is not a string. Fix: use string keys")
    return _CONTROL_CHARS.sub("", ILLEGAL_CHARACTERS_RE.sub("", name))


def _save_dataset(
    rows: Sequence[dict[str, Any]],
    columns: Sequence[str] | None,
    sheet_name: str,
    coerce_numbers: bool,
) -> Callable[[str], None]:
    rows = list(rows)  # a generator would otherwise be consumed by the column scan
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise ValueError(f"xlsx export failed: row {i} is not a dict. Fix: pass a list of dicts")
    if columns is None:
        seen: dict[str, None] = {}
        for row in rows:
            seen.update(dict.fromkeys(row))
        columns = list(seen)
    headers = [_dataset_header(c) for c in columns]
    wb = Workbook(write_only=True)
    ws = wb.create_sheet(_dataset_sheet_name(sheet_name))

    def cell(value: Any) -> Any:
        # openpyxl turns a str starting with "=" into a formula and "#N/A"-style codes into
        # error cells; wrap those (and only those, for speed) and force them to text.
        if isinstance(value, str) and value[:1] in ("=", "#"):
            c = WriteOnlyCell(ws, value=value)
            c.data_type = "s"
            return c
        return value

    ws.append([cell(h) for h in headers])
    for row in rows:
        ws.append([cell(_dataset_cell(row.get(c), coerce_numbers)) for c in columns])
    return wb.save


def write_timeline_xlsx(
    rows: Sequence[dict[str, Any]],
    path: str | Path,
    *,
    sheet_name: str = "Timeline",
    sort_by: str = "ts",
    mode: str = "timeline",
    coerce_numbers: bool = False,
    columns: Sequence[str] | None = None,
) -> Path:
    """Write rows to a chronologically-sorted .xlsx workbook at path (atomic write).

    mode="dataset" writes any list of dicts as-is instead: columns = `columns` or first-seen
    key order, rows unsorted, every cell text (dict/list -> compact JSON, None -> empty,
    datetime -> ISO), so a value starting with = + - @ is never a formula; coerce_numbers=True
    turns only plain decimals into numbers. sheet_name and column names are stripped of control
    characters, sheet_name also of []:*?/\\, and cut to 31 characters in this mode. Rows may be any
    iterable of dicts; a non-dict row or non-string column name raises a one-line ValueError.
    The workbook is built in openpyxl write-only mode (flat memory).
    sort_by/columns/coerce_numbers do not affect mode="timeline".

    Args:
        rows: normalized-schema dicts (each row need not carry every column — missing
            values render blank). An optional "stage" column (e.g. "phishing" /
            "persistence") is rendered first when present, ahead of "ts", so a mixed
            campaign timeline reads chronologically with each row's origin visible.
        path: destination .xlsx path. Parent directories are created if needed.
        sheet_name: worksheet name (Excel caps this at 31 chars; longer names are
            truncated by openpyxl itself, not here).
        sort_by: column to sort ascending on before writing. Rows whose value at this
            column is unparseable/missing sort last, not first (avoids burying real
            events under NaT rows at the top of the sheet).

    Returns:
        The final path written.
    """
    if mode not in ("timeline", "dataset"):
        raise ValueError("xlsx export failed: unknown mode. Fix: use 'timeline' or 'dataset'")
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    if mode == "dataset":
        save = _save_dataset(rows, columns, sheet_name, coerce_numbers)
    else:
        ordered = _ordered_columns(rows)
        df = pd.DataFrame(list(rows), columns=ordered)

        if sort_by in df.columns and not df.empty:
            parsed = pd.to_datetime(df[sort_by], utc=True, errors="coerce")
            df = df.assign(_sort_key=parsed).sort_values(
                "_sort_key", na_position="last", kind="stable"
            ).drop(columns=["_sort_key"])

        def save(name: str) -> None:
            df.to_excel(name, sheet_name=sheet_name[:31], index=False, engine="openpyxl")

    # suffix ends in .xlsx (not .xlsx.tmp) — pandas.to_excel's engine dispatch is
    # extension-based and rejects an unrecognized trailing suffix like ".tmp".
    fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.stem}.", suffix=".tmp.xlsx")
    os.close(fd)
    try:
        save(tmp_name)
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dest
