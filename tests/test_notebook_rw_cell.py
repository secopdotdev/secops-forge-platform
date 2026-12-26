"""threat_hunting.ipynb carries exactly one RW-unlock helper cell.

Verifies the injected cell (via threat-hunting/patch_rw_unlock.py) exists, is unique,
imports unlock_rw from shared.secrets, and awaits it. Guards against the cell
being dropped or duplicated by a future notebook edit. Notebook JSON is read,
never written, here.
"""
import json
from pathlib import Path

NB = (Path(__file__).resolve().parent.parent
      / "threat-hunting" / "threat_hunting.ipynb")


def _code_cells_with(fragment: str) -> list[str]:
    nb = json.loads(NB.read_text(encoding="utf-8"))
    out = []
    for cell in nb["cells"]:
        if cell.get("cell_type") != "code":
            continue
        src = "".join(cell.get("source") or [])
        if fragment in src:
            out.append(src)
    return out


def test_notebook_is_valid_json_with_cells():
    nb = json.loads(NB.read_text(encoding="utf-8"))
    assert isinstance(nb.get("cells"), list) and nb["cells"]


def test_exactly_one_rw_unlock_code_cell():
    matches = _code_cells_with("unlock_rw")
    assert len(matches) == 1, f"expected exactly one unlock_rw code cell, found {len(matches)}"


def test_rw_unlock_cell_imports_and_awaits():
    (src,) = _code_cells_with("unlock_rw")
    assert "from shared.secrets import unlock_rw" in src
    assert "await unlock_rw()" in src
    # Session-memory invariant is documented in the cell so operators understand it.
    assert "never the keyring" in src or "memory only" in src
