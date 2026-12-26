"""api/results.py -- POST /api/results/xlsx: download any result set as one .xlsx.

Thin glue over the one shared writer (shared/xlsx_export.py, mode="dataset"): every cell is
text, so a formula-like value never executes. Download only; persistent reports still go to
the report dir. State-changing, so the request guard covers it.
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel

from shared.xlsx_export import write_timeline_xlsx

router = APIRouter()

MAX_EXPORT_ROWS = 100_000
XLSX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]|\.{2,}")  # also collapses ".." runs


class XlsxBody(BaseModel):
    columns: list[str] | None = None
    rows: list[dict[str, Any]]
    name: str = "forge-results"
    coerce_numbers: bool = False


def _safe_name(name: str) -> str:
    return _UNSAFE.sub("-", name)[:64].strip("-.") or "forge-results"


@router.post("/xlsx")  # sync def: FastAPI runs it in the threadpool, so a big export never blocks the loop
def post_xlsx(body: XlsxBody) -> Response:
    if not body.rows:
        raise HTTPException(422, "export failed: no rows. Fix: run a query that returns rows.")
    if len(body.rows) > MAX_EXPORT_ROWS:
        raise HTTPException(
            413, f"export failed: {len(body.rows)} rows exceeds {MAX_EXPORT_ROWS}. Fix: narrow the query or export CSV."
        )
    safe = _safe_name(body.name)
    with tempfile.TemporaryDirectory() as tmp:
        try:
            path = write_timeline_xlsx(
                body.rows, Path(tmp) / "results.xlsx",
                sheet_name=body.name, mode="dataset", columns=body.columns, coerce_numbers=body.coerce_numbers,
            )
        except ValueError as e:  # the writer's own one-line "xlsx export failed: ... Fix: ..." text
            raise HTTPException(422, str(e)) from e
        data = path.read_bytes()
    return Response(
        content=data, media_type=XLSX_MEDIA_TYPE,
        headers={"Content-Disposition": f'attachment; filename="{safe}.xlsx"'},
    )
