"""Tests for shared/io.py — write_results_csv header union."""
from __future__ import annotations

from shared.io import write_results_csv


def test_csv_headers_union_of_all_rows(tmp_path):
    """Extra keys appearing only in later rows must appear in the CSV header."""
    dicts = [
        {"timestamp_utc": "t1", "status": "ok", "detail": "a", "extra_col_1": "x"},
        {"timestamp_utc": "t2", "status": "ok", "detail": "b", "extra_col_2": "y"},
    ]
    out = write_results_csv(dicts, "test", output_dir=tmp_path)
    header = out.read_text(encoding="utf-8").splitlines()[0]
    assert "extra_col_1" in header
    assert "extra_col_2" in header


def test_csv_canonical_columns_always_present(tmp_path):
    """Canonical columns timestamp_utc/status/detail always appear in header."""
    dicts = [{"timestamp_utc": "t1", "status": "ok", "detail": "a"}]
    out = write_results_csv(dicts, "test", output_dir=tmp_path)
    header = out.read_text(encoding="utf-8").splitlines()[0]
    assert "timestamp_utc" in header
    assert "status" in header
    assert "detail" in header


def test_csv_empty_rows_still_writes_header(tmp_path):
    """Empty input still produces a valid CSV with canonical headers."""
    out = write_results_csv([], "test", output_dir=tmp_path)
    header = out.read_text(encoding="utf-8").splitlines()[0]
    assert "timestamp_utc" in header
    assert "status" in header
    assert "detail" in header
