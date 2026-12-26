"""Tests for shared.io -- CSV I/O helpers.

Covers load_csv_column and write_results_csv, which replaced the private
_load_csv_column / _write_results functions in 5+ SOC scripts.
"""
from __future__ import annotations

import csv
from pathlib import Path

import pandas as pd
import pytest

from shared.io import load_csv_column, write_results_csv


# ---------------------------------------------------------------------------
# load_csv_column
# ---------------------------------------------------------------------------

def test_load_csv_column_reads_values(tmp_path: Path):
    p = tmp_path / "users.csv"
    pd.DataFrame({"upn": ["alice@c.com", "bob@c.com"]}).to_csv(p, index=False)

    result = load_csv_column(str(p), "upn")

    assert result == ["alice@c.com", "bob@c.com"]


def test_load_csv_column_case_insensitive_header(tmp_path: Path):
    """Column header UPN (upper case) must match requested column 'upn' (lower case)."""
    p = tmp_path / "caps.csv"
    pd.DataFrame({"UPN": ["user1@c.com"]}).to_csv(p, index=False)

    result = load_csv_column(str(p), "upn")

    assert result == ["user1@c.com"]


def test_load_csv_column_mixed_case_header(tmp_path: Path):
    """Column header Upn must also match requested column 'upn'."""
    p = tmp_path / "mixed.csv"
    pd.DataFrame({"Upn": ["user2@c.com"]}).to_csv(p, index=False)

    result = load_csv_column(str(p), "upn")

    assert result == ["user2@c.com"]


def test_load_csv_column_missing_column_raises_value_error(tmp_path: Path):
    """A CSV that has no matching column must raise ValueError (not SystemExit)."""
    p = tmp_path / "bad.csv"
    pd.DataFrame({"email": ["alice@c.com"]}).to_csv(p, index=False)

    with pytest.raises(ValueError, match="missing column"):
        load_csv_column(str(p), "upn")


def test_load_csv_column_drops_empty_values(tmp_path: Path):
    """Empty / blank cells must be dropped from the result."""
    p = tmp_path / "nas.csv"
    pd.DataFrame({"upn": ["alice@c.com", None, "bob@c.com"]}).to_csv(p, index=False)

    result = load_csv_column(str(p), "upn")

    assert "alice@c.com" in result
    assert "bob@c.com" in result
    assert len(result) == 2


def test_load_csv_column_file_not_found(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_csv_column(tmp_path / "nonexistent.csv", "upn")


def test_load_csv_column_fallback_columns(tmp_path: Path):
    """load_csv_column(*fallback_columns) tries alternatives when primary is absent."""
    p = tmp_path / "alt.csv"
    pd.DataFrame({"user_id": ["guid-001"]}).to_csv(p, index=False)

    result = load_csv_column(str(p), "upn", "user_id")

    assert result == ["guid-001"]


# ---------------------------------------------------------------------------
# write_results_csv
# ---------------------------------------------------------------------------

def test_write_results_empty_list_writes_header_only(tmp_path: Path):
    """Empty rows -> writes a header-only CSV (file exists)."""
    out = write_results_csv([], "test-stem", output_dir=tmp_path)

    assert out.exists(), "write_results_csv must always create the file"
    df = pd.read_csv(out)
    assert len(df) == 0
    assert "timestamp_utc" in df.columns


def test_write_results_non_empty_creates_file(tmp_path: Path):
    """Non-empty rows must write a CSV file with all row data."""
    rows = [
        {
            "upn": "alice@c.com",
            "user_id": "guid-001",
            "risk_level": "high",
            "status": "ok",
            "timestamp_utc": "2024-01-15T10:00:00+00:00",
        }
    ]

    out = write_results_csv(rows, "test-stem", output_dir=tmp_path)

    assert out.exists()
    df = pd.read_csv(out)
    assert len(df) == 1
    assert df.iloc[0]["upn"] == "alice@c.com"


def test_write_results_timestamp_in_filename(tmp_path: Path):
    """Result file path must contain a timestamp component."""
    rows = [{"status": "ok", "detail": "test", "timestamp_utc": "2024-01-15T10:00:00+00:00"}]

    out = write_results_csv(rows, "my-stem", output_dir=tmp_path)

    name = out.name
    assert any(c.isdigit() for c in name), f"Timestamp digits missing: {name!r}"
    assert name.endswith(".csv")
    assert name.startswith("my-stem-")


def test_write_results_output_path_override(tmp_path: Path):
    """output_path kwarg places the file at exactly that location."""
    target = tmp_path / "exact" / "output.csv"
    rows = [{"status": "ok", "detail": "x", "timestamp_utc": "2024-01-15T10:00:00+00:00"}]

    out = write_results_csv(rows, "ignored-stem", output_path=target)

    assert out == target
    assert out.exists()


def test_write_results_fills_missing_canonical_columns(tmp_path: Path):
    """Rows lacking timestamp_utc / status / detail get defaults filled in."""
    rows = [{"device_id": "abc123"}]

    out = write_results_csv(rows, "stem", output_dir=tmp_path)

    df = pd.read_csv(out)
    assert "timestamp_utc" in df.columns
    assert "status" in df.columns
    assert "detail" in df.columns
