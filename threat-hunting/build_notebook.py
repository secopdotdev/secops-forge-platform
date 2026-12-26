#!/usr/bin/env python3
"""Regenerate threat_hunting.ipynb from a manifest of thin call-cells.

Idempotent. Markdown prose is the source of truth in notebook_markdown.json
(captured from the original notebook); code cells are one-line calls into
shared.hunt. Run after editing shared/hunt/*.py:

    python threat-hunting/build_notebook.py

Never hand-edit the notebook JSON.
"""
import json
from pathlib import Path

HERE   = Path(__file__).resolve().parent
NB     = HERE / "threat_hunting.ipynb"
MD_SRC = HERE / "notebook_markdown.json"

# Markdown headings that documented now-external code — intentionally NOT carried.
DROPPED_HEADINGS = {
    "## HuntContext",
    "## Microsoft authentication (MSAL)",
    "## CrowdStrike FalconClient (FalconPy)",
    "## Microsoft Defender XDR client",
    "## Microsoft Sentinel / Log Analytics client",
}


def _load_md():
    items = json.loads(MD_SRC.read_text(encoding="utf-8"))
    return {it["heading"]: it["source"] for it in items}


_MD = _load_md()


def md(heading: str):
    if heading not in _MD:
        raise KeyError(f"markdown heading not in source: {heading!r}")
    return ("md", _MD[heading])


def code(src: str):
    return ("code", src)


def md_lit(src: str):
    return ("md", src)


# Kernel the generated notebook is stamped for. MUST match the explicit kernel-name
# override api/hunt.py:run_headless() passes to papermill (TD-12) -- "python3" is the
# default kernelspec name ipykernel registers under the bundled/venv Python.
_KERNEL_NAME = "python3"
_KERNEL_DISPLAY_NAME = "Python 3 (ipykernel)"


def _kernelspec() -> dict:
    return {"name": _KERNEL_NAME, "display_name": _KERNEL_DISPLAY_NAME, "language": "python"}


_INSTALL = (
    "# Set to True to install dependencies, then set back to False\n"
    "INSTALL_DEPS = False\n"
    "if INSTALL_DEPS:\n"
    "    import subprocess, sys\n"
    "    subprocess.check_call([sys.executable, \"-m\", \"pip\", \"install\", \"-r\", \"requirements.txt\"])"
)
_PIVOTS = (
    "# Hunt pivots — leave any field blank to skip it\n"
    "UPN          = \"\"   # e.g. \"jsmith@corp.com\"\n"
    "HOSTNAME     = \"\"   # e.g. \"ws-1234\"\n"
    "URL          = \"\"   # e.g. \"evil.com\"\n"
    "IP_ADDRESS   = \"\"   # e.g. \"10.10.10.5\"\n"
    "FILE_HASH    = \"\"   # SHA-256, SHA-1, or MD5\n"
    "\n"
    "# Time window\n"
    "LOOKBACK_DAYS = 7\n"
    "WINDOW_START  = \"\"  # optional ISO-8601, e.g. \"2024-11-01T00:00:00Z\"\n"
    "WINDOW_END    = \"\"  # blank = now"
)
_SETUP_MD = (
    "## Setup — imports, config & session\n"
    "\n"
    "All hunt logic lives in the importable `shared.hunt` package (tested under `tests/`).\n"
    "These cells wire the pivots into an `AddonContext`; each hunt below is a single awaited call.\n"
    "Edit the engine in `shared/hunt/*.py`, then run `python threat-hunting/build_notebook.py`\n"
    "to regenerate this notebook — never hand-edit the cells."
)
_IMPORTS = (
    "import os\n"
    "from shared.addons.context import AddonContext\n"
    "from shared.config import load as load_config\n"
    "from shared.hunt import *  # noqa: F401,F403\n"
    "cfg = load_config()"
)
_SESSION = (
    "ctx = HuntContext.from_globals(\n"
    "    upn=UPN, hostname=HOSTNAME, url=URL, ip_address=IP_ADDRESS, file_hash=FILE_HASH,\n"
    "    lookback_days=LOOKBACK_DAYS, window_start=WINDOW_START, window_end=WINDOW_END)\n"
    "actx = await AddonContext.from_env(\n"
    "    cfg, hunt_ctx=ctx,\n"
    "    auth_mode=(os.environ.get(\"AZURE_AUTH_MODE\", \"\") or \"app\").strip().lower())\n"
    "await interactive_login(actx)\n"
    "print_availability(actx)\n"
    "if ctx.active_pivots() and actx.falcon is None and actx.graph is None and actx.sentinel is None:\n"
    "    _why = \"; \".join(f\"{n}: {r}\" for n, r in sorted(actx.missing.items()) if n in (\"graph\", \"falcon\", \"sentinel\"))\n"
    "    raise RuntimeError(\"no hunting platform configured but pivots are set (GRAPH/FALCON/SENTINEL)\"\n"
    "                       + (f\" -- missing: {_why}\" if _why else \"\"))\n"
    "RESULTS = {}"
)

MANIFEST = [
    md("# Threat Hunting Notebook"),
    md("## Prerequisites & environment variables"),
    code(_INSTALL),
    md("## Global hunt variables"),
    code(_PIVOTS),
    md_lit(_SETUP_MD),
    code(_IMPORTS),
    md("## Platform & authentication configuration"),
    code(_SESSION),
    # Hunts run on the same AddonContext as FORGE's hunt addons (shared/hunt/addons/*_addon.py).
    md("## Hunt 1: Identity / UPN"),   code("await hunt_identity(actx, results=RESULTS)"),
    md("## Hunt 2: Host"),             code("await hunt_host(actx, results=RESULTS)"),
    md("## Hunt 3: URL / Domain"),     code("await hunt_url(actx, results=RESULTS)"),
    md("## Hunt 4: IP Address"),       code("await hunt_ip(actx, results=RESULTS)"),
    md("## Hunt 5: File Hash"),        code("await hunt_hash(actx, results=RESULTS)"),
    md("## Hunt 6: Alerts Rollup"),    code("await hunt_alerts_rollup(actx, results=RESULTS)"),
    md("## Hunt 7: Lateral Movement"), code("await hunt_lateral_movement(actx, results=RESULTS)"),
    md("## Cross-Platform Analysis"),
    code("first_last_seen(RESULTS)"),
    code("render_timeline(RESULTS)"),
    code("expand_from_results(RESULTS, ctx)"),
    md("## Unified Artifact View"),
    code("await smart_search(actx, results=RESULTS)"),
    code("render_artifact_tables(RESULTS)"),
]


def _lines(text: str):
    parts = text.split("\n")
    if not parts:
        return []
    return [l + "\n" for l in parts[:-1]] + [parts[-1]]


def _cell(idx: int, kind: str, src: str) -> dict:
    cell_type = "markdown" if kind == "md" else kind
    base = {"cell_type": cell_type, "id": f"cell-{idx:02d}",
            "metadata": {}, "source": _lines(src)}
    if cell_type == "code":
        base["execution_count"] = None
        base["outputs"] = []
    return base


def main() -> None:
    cells = [_cell(i, k, s) for i, (k, s) in enumerate(MANIFEST)]
    nb = {"cells": cells,
          "metadata": {"language_info": {"name": "python"}, "kernelspec": _kernelspec()},
          "nbformat": 4, "nbformat_minor": 5}
    NB.write_text(json.dumps(nb, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    n_md = sum(1 for k, _ in MANIFEST if k == "md")
    n_code = sum(1 for k, _ in MANIFEST if k == "code")
    print(f"Wrote {NB.name}: {len(cells)} cells ({n_md} md, {n_code} code)")

    # Always patch the RW-unlock security cell in the same step — never a separate command.
    import importlib.util as _ilu
    _spec = _ilu.spec_from_file_location("patch_rw_unlock", HERE / "patch_rw_unlock.py")
    if _spec is None or _spec.loader is None:
        raise ImportError(f"cannot load module spec for {HERE / 'patch_rw_unlock.py'}")
    _mod = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    _mod.main()


if __name__ == "__main__":
    main()
