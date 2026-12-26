"""Shared CSV I/O helpers for SOC scripts.

Replaces the identical _load_csv_column / _write_results / atomic_write_text
implementations duplicated across 5+ scripts.
"""
from __future__ import annotations

import csv
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, cast

from pydantic import BaseModel


def load_csv_column(
    path: str | Path,
    column: str,
    *fallback_columns: str,
) -> list[str]:
    """Read one column from a CSV file, case-insensitive.

    Tries `column`, then each fallback in order. Returns non-empty string values.
    Raises ValueError with available column names if none match.
    Raises FileNotFoundError if the file does not exist.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"CSV not found: {path}")

    with path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            raise ValueError(f"CSV has no headers: {path}")

        fieldnames_lower = {fn.lower(): fn for fn in reader.fieldnames}

        actual: str | None = None
        for candidate in (column, *fallback_columns):
            actual = fieldnames_lower.get(candidate.lower())
            if actual:
                break

        if not actual:
            tried = [column] + list(fallback_columns)
            raise ValueError(
                f"CSV missing column(s) {tried!r}. "
                f"Available: {list(reader.fieldnames)}"
            )

        return [
            str(row[actual]).strip()
            for row in reader
            if row.get(actual) and str(row[actual]).strip()
        ]


def write_results_csv(
    rows: Iterable[BaseModel | dict],
    stem: str,
    *,
    output_dir: Path | None = None,
    output_path: Path | None = None,
) -> Path:
    """Write results to `{stem}-results-{YYYY-MM-DD-HH-MM}.csv`.

    Accepts Pydantic models (calls .to_dict() if present, else .model_dump())
    or plain dicts. Ensures timestamp_utc is always present as an ISO string.
    Returns the path that was written.

    output_path overrides the auto-generated filename entirely (for scripts
    that expose a ``--output-csv`` CLI flag). output_dir is ignored when
    output_path is given.
    """
    if output_path is not None:
        out_path = output_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        if output_dir is None:
            output_dir = Path.cwd()
        output_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H-%M")
        out_path = output_dir / f"{stem}-results-{ts}.csv"

    dicts: list[dict] = []
    for row in rows:
        if isinstance(row, BaseModel):
            _to_dict = getattr(row, "to_dict", None)
            d: dict[str, Any] = cast(dict[str, Any], _to_dict()) if callable(_to_dict) else row.model_dump()
            # Ensure timestamp_utc is a string
            if "timestamp_utc" in d and not isinstance(d["timestamp_utc"], str):
                d["timestamp_utc"] = d["timestamp_utc"].isoformat()
        else:
            d = dict(row)
        dicts.append(d)

    if not dicts:
        fieldnames = ["timestamp_utc", "status", "detail"]
    else:
        # Union of ALL row keys, canonical columns first
        canonical = ["timestamp_utc", "status", "detail"]
        seen: set[str] = set(canonical)
        extra: list[str] = []
        for row in dicts:
            for k in row:
                if k not in seen:
                    extra.append(k)
                    seen.add(k)
        fieldnames = canonical + extra

    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for d in dicts:
            # Fill missing canonical columns
            d.setdefault("timestamp_utc", datetime.now(timezone.utc).isoformat())
            d.setdefault("status", "unknown")
            d.setdefault("detail", "")
            writer.writerow(d)

    return out_path


def atomic_write_text(path: Path, content: str) -> None:
    """Write content to path via a temp file + os.replace (crash-safe)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
