#!/usr/bin/env python3
"""Inject the RW-unlock helper cell into threat_hunting.ipynb (idempotent).

Repo-resident and self-contained: resolves the notebook relative to this file
and carries the cell source inline, so it has NO dependency on tooling outside the
repository. Strips any previously injected RW-unlock cells by sentinel,
then appends a markdown header + the code cell. Re-running is a no-op diff.

Usage:  python threat-hunting/patch_rw_unlock.py
Never hand-edit the notebook JSON for this cell — run this script.
"""
import json
import sys
from pathlib import Path

NB_PATH = Path(__file__).resolve().parent / "threat_hunting.ipynb"

# Unique fragments identifying the cells this script owns (for idempotent strip).
_SENTINELS = (
    "RW Unlock — gate destructive actions",   # markdown header cell
    "RW Unlock — decrypt secrets-rw.7z",       # code cell
)

MD_HEADER = """\
## RW Unlock — gate destructive actions

Read-only hunting needs **no** unlock. Run the cell below **only** before a
write/destructive action (contain device, triage alerts, disable user, push IOC).
It prompts **once per kernel** for the shared RW passphrase and decrypts
`secrets-rw.7z` into session memory — never the keyring, never disk."""

CODE_SRC = """\
# RW Unlock — decrypt secrets-rw.7z into session env for destructive actions.
#
# Run this cell ONLY when you intend to perform a write/destructive action
# (device contain, alert triage, user disable, IOC push). It prompts ONCE per
# kernel for the shared RW passphrase, decrypts secrets-rw.7z into os.environ
# (session memory only — never the keyring, never disk), and is idempotent:
# re-running will not re-prompt. RO hunting needs none of this.
#
# "Run Headless" (papermill) executes every cell unconditionally, with no
# human present to decide "only run this before a destructive action" — so
# unlock_rw()'s own non-interactive refusal (by design, no TTY/Jupyter
# frontend) must be caught here and skipped gracefully, not left to crash the
# whole headless run. In a real interactive Jupyter session this except
# branch is never taken.
from shared.secrets import unlock_rw

try:
    await unlock_rw()  # IPython/Jupyter counts as interactive -> masked getpass prompt
    print("RW credentials unlocked into session env (memory only — never keyring/disk).")
except RuntimeError as exc:
    print(f"RW unlock skipped (non-interactive session — {exc}). RO hunting is unaffected.")"""


def _src_text(cell: dict) -> str:
    return "".join(cell.get("source") or [])


def _is_injected(cell: dict) -> bool:
    return any(s in _src_text(cell) for s in _SENTINELS)


def _to_source_lines(text: str) -> list:
    lines = text.splitlines()
    if not lines:
        return []
    return [l + "\n" for l in lines[:-1]] + [lines[-1]]


def _code_cell(src: str) -> dict:
    return {
        "cell_type": "code",
        "execution_count": None,
        "metadata": {},
        "outputs": [],
        "source": _to_source_lines(src),
    }


def _md_cell(src: str) -> dict:
    return {"cell_type": "markdown", "metadata": {}, "source": _to_source_lines(src)}


def main() -> int:
    if not NB_PATH.exists():
        print(f"Notebook not found: {NB_PATH}", file=sys.stderr)
        return 1
    nb = json.loads(NB_PATH.read_text(encoding="utf-8"))
    before = len(nb["cells"])
    nb["cells"] = [c for c in nb["cells"] if not _is_injected(c)]
    removed = before - len(nb["cells"])
    if removed:
        print(f"Removed {removed} previously injected RW-unlock cell(s)")

    nb["cells"].extend([_md_cell(MD_HEADER), _code_cell(CODE_SRC)])

    NB_PATH.write_text(json.dumps(nb, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"Patched {NB_PATH.name}: {before} -> {len(nb['cells'])} cells (+2, -{removed})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
