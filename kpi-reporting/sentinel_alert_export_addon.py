"""ADDON wrapper for kpi-reporting/sentinel-alert-export.py — imported via
spec_from_file_location because the production script's filename is hyphenated.
The CLI script itself is unchanged; this module only adapts its core logic to
the AddonContext/AddonSpec shape.

A missing Sentinel credential raises MissingCredentialsError (via ctx.client in
the script's run) -- never an empty list.

Multi-workspace: fan_out="workspace" -- with two or more SENTINEL_WORKSPACES entries
call_addon runs this once per workspace (each on its own tenant's token) and merges the rows
with Tenant + Workspace first columns. The script tolerates a failed table (logs it and omits
it), so on a workspace-bound run (ctx.workspace set) the wrapper records ONE warning naming
the omitted table(s); a single workspace or only SENTINEL_WORKSPACE_ID runs once with
unchanged rows. The workspace is read from the bound client, never from the environment.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.dispatch import workspace_phrase
from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "sentinel-alert-export.py"
_spec = importlib.util.spec_from_file_location("sentinel_alert_export_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, *, table: str = "both", hours: int = 24):
    """Export Sentinel SecurityAlert / SecurityIncident rows into an already-authenticated
    AddonContext.

    The script's ``run`` returns a list of (table_name, rows) for each table that did
    not error; this wrapper flattens that into a plain row list (no "table" marker),
    matching the addon's pre-reshape shape.
    """
    results = await _module.run(ctx, table=table, hours=hours)
    rows: list[dict] = []
    for _table_name, table_rows in results:
        rows.extend(table_rows)
    ws = ctx.workspace
    if ws is not None:
        wanted = ("SecurityAlert", "SecurityIncident") if table == "both" else (table,)
        failed = [t for t in wanted if t not in {name for name, _ in results}]
        if failed:
            ctx.warnings.append(
                f"{workspace_phrase(ctx, ws)} failed: "
                f"{' and '.join(failed)} query errored. Fix: grant Sentinel Reader on the "
                "workspace or check the server log for the error"
            )
    return rows


ADDON = AddonSpec(
    id="sentinel-alert-export",
    title="Sentinel Alert Export",
    category="kpi",
    run=run,
    summary="Export Sentinel SecurityAlert / SecurityIncident tables.",
    creds="SENTINEL_RO (or DEFENDER_RO) + SENTINEL_WORKSPACE_ID",
    params=(
        ParamSpec(
            "table", "enum", "Table to export",
            choices=("SecurityAlert", "SecurityIncident", "both"),
            default="both",
        ),
        ParamSpec("hours", "int", "Hours lookback", default=24),
    ),
    requires=("sentinel",),
    fan_out="workspace",
)
