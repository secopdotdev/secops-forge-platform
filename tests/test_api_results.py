"""POST /api/results/xlsx: dataset download through the one shared XLSX writer."""
from __future__ import annotations

import io
import tempfile
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport
from openpyxl import load_workbook

from tests.forge_client import forge_client

XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


async def _post(body: dict, **kw) -> httpx.Response:
    async with forge_client() as c:
        return await c.post("/api/results/xlsx", json=body, **kw)


async def test_xlsx_roundtrip_headers_and_order():
    r = await _post({"columns": ["b", "a"], "rows": [{"a": 1, "b": "x"}, {"a": 2, "b": "y"}], "name": "my-hunt"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(XLSX)
    assert r.headers["content-disposition"] == 'attachment; filename="my-hunt.xlsx"'
    ws = load_workbook(io.BytesIO(r.content)).active
    assert [[c.value for c in row] for row in ws.iter_rows()] == [["b", "a"], ["x", "1"], ["y", "2"]]


async def test_formula_cell_is_text():
    r = await _post({"rows": [{"v": "=1+1"}]})
    ws = load_workbook(io.BytesIO(r.content)).active
    assert ws["A2"].data_type == "s" and ws["A2"].value == "=1+1"


async def test_filename_is_sanitised():
    r = await _post({"rows": [{"a": 1}], "name": '../x";y'})
    cd = r.headers["content-disposition"]
    assert r.status_code == 200
    assert cd.count('"') == 2 and "/" not in cd and ".." not in cd and ";y" not in cd
    assert cd.endswith('.xlsx"')
    long = await _post({"rows": [{"a": 1}], "name": "n" * 200})
    assert long.headers["content-disposition"] == f'attachment; filename="{"n" * 64}.xlsx"'


async def test_over_cap_413_one_line(monkeypatch):
    import api.results as res
    monkeypatch.setattr(res, "MAX_EXPORT_ROWS", 2)
    r = await _post({"rows": [{"a": 1}, {"a": 2}, {"a": 3}]})
    assert r.status_code == 413
    assert r.json()["detail"] == "export failed: 3 rows exceeds 2. Fix: narrow the query or export CSV."


async def test_cap_is_100000():
    import api.results as res
    assert res.MAX_EXPORT_ROWS == 100_000


async def test_empty_rows_422_one_line():
    r = await _post({"rows": []})
    assert r.status_code == 422
    assert r.json()["detail"] == "export failed: no rows. Fix: run a query that returns rows."
    assert "\n" not in r.json()["detail"]


async def test_missing_guard_header_is_403_csrf_guard():
    import server
    async with httpx.AsyncClient(transport=ASGITransport(app=server.app), base_url="http://test") as c:
        r = await c.post("/api/results/xlsx", json={"rows": [{"a": 1}]})
    assert r.status_code == 403
    assert r.json()["code"] == "csrf_guard"


async def test_no_temp_file_left(monkeypatch):
    made: list[str] = []
    real = tempfile.TemporaryDirectory

    class Spy(real):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            made.append(self.name)

    monkeypatch.setattr(tempfile, "TemporaryDirectory", Spy)
    r = await _post({"rows": [{"a": 1}]})
    assert r.status_code == 200
    assert len(made) == 1 and not Path(made[0]).exists()


async def test_control_char_column_and_empty_name_are_safe():
    r = await _post({"columns": ["a\x01"], "rows": [{"a\x01": "v"}], "name": ""})
    assert r.status_code == 200
    assert r.headers["content-disposition"] == 'attachment; filename="forge-results.xlsx"'
    assert [c.value for c in load_workbook(io.BytesIO(r.content)).active[1]] == ["a"]


async def test_writer_value_error_is_one_line_422(monkeypatch):
    import api.results as results

    def boom(*a, **k):
        raise ValueError("xlsx export failed: row 0 is not a dict. Fix: pass a list of dicts")

    monkeypatch.setattr(results, "write_timeline_xlsx", boom)
    r = await _post({"rows": [{"a": 1}]})
    assert r.status_code == 422
    assert r.json()["detail"] == "xlsx export failed: row 0 is not a dict. Fix: pass a list of dicts"
