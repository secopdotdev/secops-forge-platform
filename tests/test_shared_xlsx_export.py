"""Hermetic tests for shared.xlsx_export (HUNT-04 D13 campaign timeline export)."""
from __future__ import annotations

import openpyxl
import pytest

from shared.xlsx_export import write_timeline_xlsx


def _read_sheet(path):
    wb = openpyxl.load_workbook(path)
    ws = wb.active
    assert ws is not None
    rows = [tuple(cell.value for cell in row) for row in ws.iter_rows()]
    return ws.title, rows


def test_write_timeline_xlsx_creates_file(tmp_path):
    out = tmp_path / "timeline.xlsx"
    rows = [
        {"stage": "phishing", "ts": "2026-01-01T10:00:00Z", "upn": "alice@corp.com"},
        {"stage": "persistence", "ts": "2026-01-01T11:00:00Z", "hostname": "ws-7"},
    ]
    result = write_timeline_xlsx(rows, out)
    assert result == out
    assert out.exists()


def test_write_timeline_xlsx_sorted_chronologically(tmp_path):
    """Rows given out-of-order must be sorted ascending by ts in the written sheet."""
    out = tmp_path / "timeline.xlsx"
    rows = [
        {"stage": "persistence", "ts": "2026-01-01T11:00:00Z", "hostname": "ws-7"},
        {"stage": "phishing", "ts": "2026-01-01T10:00:00Z", "upn": "alice@corp.com"},
    ]
    write_timeline_xlsx(rows, out)
    _, sheet_rows = _read_sheet(out)
    header, first_data, second_data = sheet_rows[0], sheet_rows[1], sheet_rows[2]
    ts_idx = header.index("ts")
    assert str(first_data[ts_idx]) < str(second_data[ts_idx])
    stage_idx = header.index("stage")
    assert first_data[stage_idx] == "phishing"
    assert second_data[stage_idx] == "persistence"


def test_write_timeline_xlsx_stage_and_ts_columns_first(tmp_path):
    out = tmp_path / "timeline.xlsx"
    rows = [{"description": "x", "stage": "phishing", "upn": "a@b.com", "ts": "2026-01-01T00:00:00Z"}]
    write_timeline_xlsx(rows, out)
    _, sheet_rows = _read_sheet(out)
    header = sheet_rows[0]
    assert header[0] == "stage"
    assert header[1] == "ts"


def test_write_timeline_xlsx_unparseable_ts_sorts_last(tmp_path):
    out = tmp_path / "timeline.xlsx"
    rows = [
        {"ts": "not-a-date", "description": "bad"},
        {"ts": "2026-01-01T10:00:00Z", "description": "good"},
    ]
    write_timeline_xlsx(rows, out)
    _, sheet_rows = _read_sheet(out)
    header = sheet_rows[0]
    desc_idx = header.index("description")
    # The parseable timestamp sorts first; the unparseable one sorts last (na_position="last").
    assert sheet_rows[1][desc_idx] == "good"
    assert sheet_rows[2][desc_idx] == "bad"


def test_write_timeline_xlsx_empty_rows_writes_header_only(tmp_path):
    out = tmp_path / "timeline.xlsx"
    write_timeline_xlsx([], out)
    assert out.exists()


def test_write_timeline_xlsx_no_tmp_file_left(tmp_path):
    import os as _os
    out = tmp_path / "timeline.xlsx"
    write_timeline_xlsx([{"ts": "2026-01-01T00:00:00Z"}], out)
    remaining = [n for n in _os.listdir(tmp_path) if n != out.name]
    assert remaining == [], f"leftover temp file(s): {remaining}"


def test_write_timeline_xlsx_creates_parent_dirs(tmp_path):
    out = tmp_path / "nested" / "dir" / "timeline.xlsx"
    write_timeline_xlsx([{"ts": "2026-01-01T00:00:00Z"}], out)
    assert out.exists()


def test_write_timeline_xlsx_custom_sheet_name(tmp_path):
    out = tmp_path / "timeline.xlsx"
    write_timeline_xlsx([{"ts": "2026-01-01T00:00:00Z"}], out, sheet_name="My Campaign")
    title, _ = _read_sheet(out)
    assert title == "My Campaign"
