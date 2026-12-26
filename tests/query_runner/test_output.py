"""Tests for query_runner.output — auto_name and write_csv."""
from __future__ import annotations

import csv
import os
import re
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from query_runner.output import auto_name, write_csv


# ---------------------------------------------------------------------------
# auto_name
# ---------------------------------------------------------------------------

class TestAutoName:
    def test_filename_matches_format(self) -> None:
        """Filename must match {stem}.{MM-DD}_{H}{MM}{SS}{AMPM}_{TZ}.csv"""
        path = auto_name("threathunt")
        # Pattern: stem.MM-DD_H(1-2 digit)MM(2)SS(2)(AM|PM)_TZ.csv
        # TZ may be abbreviated (CDT) or full-name-condensed (CentralDaylightTime) on Windows
        pattern = r"^threathunt\.\d{2}-\d{2}_\d{1,2}\d{2}\d{2}(AM|PM)_[A-Za-z\+\-\d]+\.csv$"
        assert re.match(pattern, path.name), (
            f"Filename {path.name!r} does not match expected pattern"
        )

    def test_returns_path_inside_output_dir(self) -> None:
        path = auto_name("myquery")
        assert path.parent.name == "output"

    def test_stem_preserved(self) -> None:
        path = auto_name("sentinel-hunt")
        assert path.name.startswith("sentinel-hunt.")

    def test_different_stems_produce_different_names(self) -> None:
        a = auto_name("alpha")
        b = auto_name("beta")
        assert a.stem.split(".")[0] == "alpha"
        assert b.stem.split(".")[0] == "beta"

    def test_output_dir_created(self) -> None:
        path = auto_name("test")
        assert path.parent.exists()


# ---------------------------------------------------------------------------
# write_csv
# ---------------------------------------------------------------------------

class TestWriteCsv:
    def test_source_column_added_to_all_rows(self, tmp_path: Path) -> None:
        rows = [{"col": "a"}, {"col": "b"}]
        out = tmp_path / "out.csv"
        write_csv(rows, out, source="sentinel")
        with out.open(newline="", encoding="utf-8") as f:
            data = list(csv.DictReader(f))
        assert all(r["__source__"] == "sentinel" for r in data)

    def test_partial_column_false_by_default(self, tmp_path: Path) -> None:
        rows = [{"col": "x"}]
        out = tmp_path / "out.csv"
        write_csv(rows, out, source="sentinel")
        with out.open(newline="", encoding="utf-8") as f:
            data = list(csv.DictReader(f))
        assert data[0]["__partial__"] == "False"

    def test_partial_column_true_when_flagged(self, tmp_path: Path) -> None:
        rows = [{"col": "x"}]
        out = tmp_path / "out.csv"
        write_csv(rows, out, source="sentinel", partial=True)
        with out.open(newline="", encoding="utf-8") as f:
            data = list(csv.DictReader(f))
        assert data[0]["__partial__"] == "True"

    def test_empty_rows_writes_header_only(self, tmp_path: Path) -> None:
        out = tmp_path / "empty.csv"
        write_csv([], out, source="none")
        content = out.read_text(encoding="utf-8")
        assert "__source__" in content
        assert "__partial__" in content
        # Only header line, no data rows
        lines = [l for l in content.splitlines() if l.strip()]
        assert len(lines) == 1

    def test_existing_source_not_overwritten(self, tmp_path: Path) -> None:
        """Rows with __source__ already set (mode=both) must not be overwritten."""
        rows = [
            {"col": "a", "__source__": "sentinel"},
            {"col": "b", "__source__": "defender"},
        ]
        out = tmp_path / "out.csv"
        write_csv(rows, out, source="both")
        with out.open(newline="", encoding="utf-8") as f:
            data = list(csv.DictReader(f))
        assert data[0]["__source__"] == "sentinel"
        assert data[1]["__source__"] == "defender"

    def test_atomic_write_tmp_file_cleaned_on_error(self, tmp_path: Path) -> None:
        """If the os.replace fails, the .csv.tmp file must be removed."""
        out = tmp_path / "out.csv"
        rows = [{"col": "x"}]

        with patch("query_runner.output.os.replace", side_effect=OSError("disk full")):
            with pytest.raises(OSError, match="disk full"):
                write_csv(rows, out, source="sentinel")

        # No .csv.tmp files should remain
        tmp_files = list(tmp_path.glob("*.csv.tmp"))
        assert tmp_files == [], f"Leftover tmp files: {tmp_files}"

    def test_output_dir_created_if_missing(self, tmp_path: Path) -> None:
        subdir = tmp_path / "new" / "subdir"
        out = subdir / "out.csv"
        write_csv([{"a": 1}], out, source="sentinel")
        assert out.exists()

    def test_multiple_rows_all_columns_present(self, tmp_path: Path) -> None:
        rows = [
            {"host": "A", "count": 1},
            {"host": "B", "count": 2},
        ]
        out = tmp_path / "out.csv"
        write_csv(rows, out, source="defender")
        with out.open(newline="", encoding="utf-8") as f:
            data = list(csv.DictReader(f))
        assert len(data) == 2
        assert data[0]["host"] == "A"
        assert data[1]["host"] == "B"
        assert all("__source__" in r for r in data)
        assert all("__partial__" in r for r in data)

    def test_source_and_partial_are_last_columns(self, tmp_path: Path) -> None:
        rows = [{"alpha": 1, "beta": 2}]
        out = tmp_path / "out.csv"
        write_csv(rows, out, source="sentinel")
        with out.open(newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            header = next(reader)
        assert header[-2] == "__source__"
        assert header[-1] == "__partial__"
