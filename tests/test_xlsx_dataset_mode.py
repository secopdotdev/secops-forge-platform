"""Hermetic tests for the dataset mode of shared.xlsx_export.write_timeline_xlsx (UI-B1)."""
from __future__ import annotations

import os
from datetime import datetime, timezone

import openpyxl
import pandas as pd
import pytest

from shared.xlsx_export import write_timeline_xlsx


def _sheet(path):
    ws = openpyxl.load_workbook(path).active
    assert ws is not None
    return ws


def _values(path):
    return [tuple(c.value for c in row) for row in _sheet(path).iter_rows()]


def test_default_mode_matches_legacy_output(tmp_path):
    rows = [
        {"hostname": "ws-7", "ts": "2026-01-01T11:00:00Z", "stage": "persistence", "zeta": "=1+1"},
        {"upn": "a@corp.com", "ts": "2026-01-01T10:00:00Z", "stage": "phishing"},
        {"hostname": "ws-9", "stage": "late"},
    ]
    new = tmp_path / "new.xlsx"
    write_timeline_xlsx(rows, new, sheet_name="Campaign Timeline")
    # Reference: the pre-change pandas path, inlined (preferred columns first, rest sorted,
    # stable ts sort with unparseable last).
    cols = ["stage", "ts", "hostname", "upn", "zeta"]
    df = pd.DataFrame(rows, columns=cols)
    key = pd.to_datetime(df["ts"], utc=True, errors="coerce")
    df = df.assign(_k=key).sort_values("_k", na_position="last", kind="stable").drop(columns=["_k"])
    ref = tmp_path / "ref.xlsx"
    df.to_excel(ref, sheet_name="Campaign Timeline", index=False, engine="openpyxl")
    assert _values(new) == _values(ref)
    assert _sheet(new).title == "Campaign Timeline"
    # Legacy behavior preserved: a formula-like value is still written as a formula here.
    assert _sheet(new)["E3"].data_type == "f"
    # Explicit mode="timeline" is the same as the default.
    explicit = tmp_path / "explicit.xlsx"
    write_timeline_xlsx(rows, explicit, sheet_name="Campaign Timeline", mode="timeline")
    assert _values(explicit) == _values(new)


def test_dataset_keeps_source_column_and_row_order(tmp_path):
    out = tmp_path / "d.xlsx"
    rows = [
        {"zeta": "z1", "ts": "2026-02-02", "alpha": "a1"},
        {"ts": "2026-01-01", "beta": "b2", "zeta": "z2"},
    ]
    write_timeline_xlsx(rows, out, mode="dataset")
    assert _values(out) == [
        ("zeta", "ts", "alpha", "beta"),
        ("z1", "2026-02-02", "a1", None),
        ("z2", "2026-01-01", None, "b2"),
    ]
    out2 = tmp_path / "d2.xlsx"
    write_timeline_xlsx(rows, out2, mode="dataset", columns=["beta", "zeta"])
    assert _values(out2) == [("beta", "zeta"), (None, "z1"), ("b2", "z2")]


def test_dataset_cells_are_text(tmp_path):
    out = tmp_path / "t.xlsx"
    sha = "a" * 63 + "1"
    vals = ["007", "1e5", "0x1f", sha, "12"]
    write_timeline_xlsx([{f"c{i}": v for i, v in enumerate(vals)}], out, mode="dataset")
    cells = _sheet(out)[2]
    assert [c.value for c in cells] == vals
    assert all(c.data_type == "s" for c in cells)


def test_formula_like_cells_are_text_not_formulas(tmp_path):
    out = tmp_path / "f.xlsx"
    vals = ["=1+1", "+cmd", "-2+3", "@SUM(A1)"]
    write_timeline_xlsx([{f"c{i}": v for i, v in enumerate(vals)}], out, mode="dataset")
    cells = _sheet(out)[2]
    assert [c.value for c in cells] == vals
    assert all(c.data_type == "s" for c in cells)
    # Also with coerce_numbers on: "-2+3" is not a plain decimal.
    out2 = tmp_path / "f2.xlsx"
    write_timeline_xlsx([{f"c{i}": v for i, v in enumerate(vals)}], out2, mode="dataset",
                        coerce_numbers=True)
    assert all(c.data_type == "s" for c in _sheet(out2)[2])


def test_error_code_strings_and_raw_xml_stay_text(tmp_path):
    import zipfile
    out = tmp_path / "err.xlsx"
    vals = ["#N/A", "#VALUE!", "#REF!", "=1+1", "#hashtag"]
    row = {f"c{i}": v for i, v in enumerate(vals)}
    row["=hdr"] = "ok"
    write_timeline_xlsx([row], out, mode="dataset", coerce_numbers=True)
    cells = _sheet(out)[2]
    assert [c.value for c in cells][:5] == vals
    assert all(c.data_type == "s" for c in cells)
    assert all(c.data_type == "s" for c in _sheet(out)[1])
    xml = zipfile.ZipFile(out).read("xl/worksheets/sheet1.xml").decode()
    assert "<f" not in xml and 't="e"' not in xml


def test_coerce_numbers_only_plain_decimals(tmp_path):
    out = tmp_path / "n.xlsx"
    row = {"a": "12", "b": "-4.5", "c": "007", "d": "1e5", "e": "1,5", "f": "0", "g": "1234567890123456",
           "h": "12\n", "i": "12 "}
    write_timeline_xlsx([row], out, mode="dataset", coerce_numbers=True)
    cells = {c.column_letter: c for c in _sheet(out)[2]}
    assert cells["A"].value == 12 and cells["A"].data_type == "n"
    assert cells["B"].value == -4.5 and cells["B"].data_type == "n"
    assert cells["F"].value == 0 and cells["F"].data_type == "n"
    for col, text in (("C", "007"), ("D", "1e5"), ("E", "1,5"), ("G", "1234567890123456"),
                      ("H", "12\n"), ("I", "12 ")):
        assert cells[col].value == text and cells[col].data_type == "s"


def test_nested_none_and_datetime_cells(tmp_path):
    out = tmp_path / "x.xlsx"
    row = {
        "obj": {"k": [1, {"z": None}], "u": "é"},
        "lst": [1, "two"],
        "none": None,
        "when": datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        "num": 5,
        "flag": True,
        "weird": {"d": "s", "t": datetime(2026, 1, 1)},
    }
    write_timeline_xlsx([row], out, mode="dataset")
    cells = {c.column_letter: c for c in _sheet(out)[2]}
    assert cells["A"].value == '{"k":[1,{"z":null}],"u":"é"}'
    assert cells["B"].value == '[1,"two"]'
    assert cells["C"].value is None
    assert cells["D"].value == "2026-01-02T03:04:05+00:00"
    assert cells["E"].value == "5" and cells["E"].data_type == "s"
    assert cells["F"].value == "True"
    assert cells["G"].value == '{"d":"s","t":"2026-01-01 00:00:00"}'
    assert all(c.data_type == "s" for k, c in cells.items() if k != "C")


def test_control_characters_do_not_crash(tmp_path):
    out = tmp_path / "c.xlsx"
    write_timeline_xlsx([{"a": "x\x00y\x07z"}], out, mode="dataset")
    assert _values(out)[1] == ("xyz",)


def test_control_characters_in_header_are_stripped(tmp_path):
    out = tmp_path / "h.xlsx"
    write_timeline_xlsx([{"a\x00b": "x", "c\x1fd\ne\tf\rg": "y"}], out, mode="dataset")
    assert _values(out) == [("ab", "cdefg"), ("x", "y")]
    out2 = tmp_path / "h2.xlsx"
    write_timeline_xlsx([{"k": "x"}], out2, mode="dataset", columns=["k", "z\x00"])
    assert _values(out2) == [("k", "z"), ("x", None)]


@pytest.mark.parametrize("given,expected", [
    ("ab\x00", "ab"),
    ("a\x1fb\nc\td", "abcd"),
    ("\x00\x1f", "Results"),
])
def test_control_characters_in_sheet_name_still_load(tmp_path, given, expected):
    out = tmp_path / "sn.xlsx"
    write_timeline_xlsx([{"a": "1"}], out, mode="dataset", sheet_name=given)
    assert _sheet(out).title == expected


def test_generator_rows_are_not_lost(tmp_path):
    out = tmp_path / "g.xlsx"
    write_timeline_xlsx(({"a": str(i), "b": "x"} for i in range(3)), out, mode="dataset")
    assert _values(out) == [("a", "b"), ("0", "x"), ("1", "x"), ("2", "x")]
    out2 = tmp_path / "g2.xlsx"
    write_timeline_xlsx(({"a": str(i)} for i in range(2)), out2, mode="dataset", columns=["a"])
    assert _values(out2) == [("a",), ("0",), ("1",)]


@pytest.mark.parametrize("rows,columns,msg", [
    ([["a", 1]], None, "xlsx export failed: row 1 is not a dict. Fix: pass a list of dicts"),
    ([{"a": "1"}, None], None, "xlsx export failed: row 2 is not a dict. Fix: pass a list of dicts"),
    ([{("a", "b"): "1"}], None,
     "xlsx export failed: column name ('a', 'b') is not a string. Fix: use string keys"),
    ([{"a": "1"}], ["a", 5],
     "xlsx export failed: column name 5 is not a string. Fix: use string keys"),
])
def test_bad_input_raises_one_line_and_leaves_nothing(tmp_path, rows, columns, msg):
    out = tmp_path / "bad.xlsx"
    with pytest.raises(ValueError) as exc:
        write_timeline_xlsx(rows, out, mode="dataset", columns=columns)
    assert str(exc.value) == msg
    assert "\n" not in str(exc.value)
    assert not out.exists()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("given,expected", [
    ("x" * 19 + ":" + "y" * 20, "x" * 19 + "y" * 12),
    ("a[b]c:d*e?f/g\\h", "abcdefgh"),
    ("[]:*?/\\", "Results"),
    ("", "Results"),
])
def test_sheet_name_sanitised(tmp_path, given, expected):
    out = tmp_path / "s.xlsx"
    write_timeline_xlsx([{"a": "1"}], out, mode="dataset", sheet_name=given)
    title = _sheet(out).title
    assert title == expected
    assert 0 < len(title) <= 31
    assert not any(ch in title for ch in "[]:*?/\\")


def test_empty_rows_with_columns_writes_header_only(tmp_path):
    out = tmp_path / "e.xlsx"
    write_timeline_xlsx([], out, mode="dataset", columns=["a", "b"])
    assert _values(out) == [("a", "b")]


def test_failed_write_leaves_no_temp_file(tmp_path, monkeypatch):
    def boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    out = tmp_path / "out.xlsx"
    with pytest.raises(OSError):
        write_timeline_xlsx([{"a": "1"}], out, mode="dataset")
    assert not out.exists()
    assert list(tmp_path.glob("*.tmp.xlsx")) == []
    assert list(tmp_path.iterdir()) == []


def test_unknown_mode_raises_one_line(tmp_path):
    with pytest.raises(ValueError) as exc:
        write_timeline_xlsx([{"a": "1"}], tmp_path / "u.xlsx", mode="csv")
    assert str(exc.value) == "xlsx export failed: unknown mode. Fix: use 'timeline' or 'dataset'"
    assert "\n" not in str(exc.value)
    assert not (tmp_path / "u.xlsx").exists()
