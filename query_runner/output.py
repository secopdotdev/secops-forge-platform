"""CSV auto-naming and atomic write helpers.

Zero imports from shared/ or any toolkit module.
All writes are atomic (tempfile + os.replace) to prevent partial-write corruption.
"""
from __future__ import annotations

import csv
import io
import os
import tempfile
from datetime import datetime
from pathlib import Path

_OUTPUT_DIR = Path(__file__).parent / "output"


def auto_name(stem: str) -> Path:
    """Generate a timestamped filename in the gitignored output/ dir.

    Format: {stem}.{MM-DD}_{H}{MM}{SS}{AMPM}_{TZ}.csv
    Example: threathunt.06-30_125203PM_CDT.csv

    TZ is derived from strftime('%Z'); falls back to UTC+offset form.
    """
    dt = datetime.now().astimezone()
    # Windows %Z returns "Central Daylight Time" (spaces); strip to produce safe filenames.
    tz = (dt.strftime("%Z") or f"UTC{dt.strftime('%z')}").replace(" ", "")
    h = dt.hour % 12 or 12
    ts = f"{dt.strftime('%m-%d')}_{h}{dt.strftime('%M%S%p')}_{tz}"
    _OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    return _OUTPUT_DIR / f"{stem}.{ts}.csv"


def write_csv(
    rows: list[dict],
    path: Path,
    *,
    source: str,
    partial: bool = False,
) -> None:
    """Atomic CSV write: temp file + os.replace (crash-safe).

    Appends ``__source__`` to rows that do not already have it (preserves per-row
    source labels from mode="both"). Appends ``__partial__`` to every row.

    ``rows=[]`` writes a header-only CSV. When source is "none" and rows are
    empty the header is ``__source__,__partial__``.
    """
    path.parent.mkdir(parents=True, exist_ok=True)

    # Build output rows with __source__ and __partial__ appended
    rows_out: list[dict] = []
    for row in rows:
        out_row = dict(row)
        if "__source__" not in out_row:
            out_row["__source__"] = source
        out_row["__partial__"] = partial
        rows_out.append(out_row)

    # Determine fieldnames
    if rows_out:
        # Preserve original column order; append __source__ and __partial__ at end
        seen: dict[str, None] = {}
        for row in rows_out:
            for k in row:
                seen[k] = None
        fieldnames = list(seen.keys())
        # Ensure __source__ and __partial__ are last
        for col in ("__source__", "__partial__"):
            if col in fieldnames:
                fieldnames.remove(col)
                fieldnames.append(col)
    else:
        fieldnames = ["__source__", "__partial__"]

    # Atomic write via temp file + os.replace
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, suffix=".csv.tmp")
    try:
        os.close(fd)
        with open(tmp_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows_out)
        os.replace(tmp_path, path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def write_csv_to_stream(
    rows: list[dict],
    stream: io.TextIOBase,
    *,
    source: str,
    partial: bool = False,
) -> None:
    """Write CSV rows to an existing text stream (e.g. sys.stdout).

    Same column logic as write_csv; no atomic write needed for streams.
    """
    rows_out: list[dict] = []
    for row in rows:
        out_row = dict(row)
        if "__source__" not in out_row:
            out_row["__source__"] = source
        out_row["__partial__"] = partial
        rows_out.append(out_row)

    if rows_out:
        seen: dict[str, None] = {}
        for row in rows_out:
            for k in row:
                seen[k] = None
        fieldnames = list(seen.keys())
        for col in ("__source__", "__partial__"):
            if col in fieldnames:
                fieldnames.remove(col)
                fieldnames.append(col)
    else:
        fieldnames = ["__source__", "__partial__"]

    writer = csv.DictWriter(stream, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows_out)
