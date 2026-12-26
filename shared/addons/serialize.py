"""to_action_payload — the one place an AddonSpec.run() return value becomes the HTTP/CSV/chain
envelope api/actions.py's ActionSpec (subprocess) actions already produce via _csv_payload().
Keeping this in one function means the frontend's existing chain-button code (which reads
columns/rows off the rendered response) needs zero changes to work for AddonSpec sources too.
"""
from __future__ import annotations

import csv
import io
import math
from datetime import date, datetime
from typing import Any

import numpy as np
import pandas as pd

_ROW_LIMIT = 1000  # matches api/actions.py::_csv_payload()'s existing truncation


def _json_safe(v: Any) -> Any:
    """One value -> something json.dumps(allow_nan=False) accepts."""
    if v is None or isinstance(v, (str, bool)):
        return v
    if isinstance(v, (np.bool_,)):
        return bool(v)
    if isinstance(v, (int, np.integer)):
        return int(v)
    if isinstance(v, (float, np.floating)):
        f = float(v)
        return None if (math.isnan(f) or math.isinf(f)) else f
    if v is pd.NaT:
        return None
    if isinstance(v, (pd.Timestamp, datetime, date)):
        return v.isoformat()
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace")
    if hasattr(v, "model_dump"):
        return _json_safe(v.model_dump())
    if isinstance(v, dict):
        return {str(k): _json_safe(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_json_safe(x) for x in v]
    try:
        if pd.isna(v):
            return None
    except (TypeError, ValueError):
        pass
    return str(v)


def _row(r: Any) -> dict[str, Any]:
    if hasattr(r, "model_dump"):
        r = r.model_dump()
    if not isinstance(r, dict):
        raise TypeError(f"to_action_payload: result row must be a dict, got {type(r)!r}")
    return {str(k): _json_safe(v) for k, v in r.items()}


def result_rows(result: Any) -> list[dict[str, Any]]:
    """Addon result -> JSON-safe list of row dicts. None -> []."""
    if result is None:
        return []
    if isinstance(result, pd.DataFrame):
        return [_row(r) for r in result.to_dict(orient="records")]
    if isinstance(result, list):
        return [_row(r) for r in result]
    raise TypeError(f"to_action_payload: unsupported addon result type {type(result)!r}")


def _columns(rows: list[dict[str, Any]]) -> list[str]:
    cols: dict[str, None] = {}
    for r in rows:
        for k in r:
            cols.setdefault(k, None)
    return list(cols)


def to_action_payload(result: Any) -> dict[str, Any]:
    if isinstance(result, dict) and "status" in result and "output" in result:
        return _json_safe(result)  # shaped envelope — pass through, sanitized
    rows = result_rows(result)
    columns = list(result.columns) if isinstance(result, pd.DataFrame) else _columns(rows)
    buf = io.StringIO()
    if columns:
        writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return {
        "status": "ok",
        "output": "csv",
        "columns": [str(c) for c in columns],
        "rows": rows[:_ROW_LIMIT],
        "row_count": len(rows),
        "truncated": len(rows) > _ROW_LIMIT,
        "csv_text": buf.getvalue(),
    }
