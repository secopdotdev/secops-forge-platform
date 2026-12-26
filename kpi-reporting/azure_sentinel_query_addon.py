"""ADDON wrapper for kpi-reporting/azure-sentinel-query.py — id="azure-sentinel-query".

Executes an arbitrary KQL query against Log Analytics and returns rows. A missing
Sentinel credential raises MissingCredentialsError (via ctx.client in the script's
run) -- never an empty list.

Multi-workspace: fan_out="workspace" -- with two or more SENTINEL_WORKSPACES entries
call_addon runs this once per workspace (each on its own tenant's token) and merges the rows
with Tenant + Workspace first columns; one workspace failing yields a one-line warning, not an
error. A single workspace (or only SENTINEL_WORKSPACE_ID) runs once, output unchanged. The
workspace is read from the bound client (ctx.client("sentinel")), never from the environment.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from shared.addons.spec import AddonSpec, ParamSpec

_SCRIPT_PATH = Path(__file__).resolve().parent / "azure-sentinel-query.py"
_spec = importlib.util.spec_from_file_location("azure_sentinel_query_script", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]


async def run(ctx, *, query: str = "", hours: int = 24):
    """Thin wrapper: the logic lives in the script's ``run`` (``run.__module__`` stays here)."""
    return await _module.run(ctx, query=query, hours=hours)


ADDON = AddonSpec(
    id="azure-sentinel-query",
    title="Ad-hoc Sentinel KQL",
    category="kpi",
    run=run,
    summary="Run an ad-hoc Log Analytics KQL query and export rows.",
    creds="SENTINEL_RO",
    params=(
        ParamSpec("query", "str", "KQL query", required=True),
        ParamSpec("hours", "int", "Time-range (hours)", default=24),
    ),
    tier="ro",
    requires=("sentinel",),
    fan_out="workspace",
)
