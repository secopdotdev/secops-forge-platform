"""ADDON wrapper for kpi-reporting/azure-sentinel-query.py — id="signin-analytics".

Sign-in analytics via Sentinel SigninLogs KQL. Uses the same underlying script as
azure-sentinel-query but with a pre-set SigninLogs default query. A missing Sentinel
credential raises MissingCredentialsError (via ctx.client in the script's run) --
never an empty list.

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
_spec = importlib.util.spec_from_file_location("azure_sentinel_query_script_signin", _SCRIPT_PATH)
assert _spec is not None, f"spec_from_file_location returned None for {_SCRIPT_PATH}"
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)  # type: ignore[union-attr]

_DEFAULT_SIGNIN_QUERY = (
    "SigninLogs | where TimeGenerated > ago(24h)"
    " | project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress,"
    " Location, ResultType, ResultDescription, ConditionalAccessStatus"
    " | order by TimeGenerated desc"
)


async def run(ctx, *, query: str = _DEFAULT_SIGNIN_QUERY, hours: int = 24):
    """Thin wrapper: the logic lives in the script's ``run`` (``run.__module__`` stays here)."""
    return await _module.run(ctx, query=query, hours=hours)


ADDON = AddonSpec(
    id="signin-analytics",
    title="Sign-In Analytics (XLSX)",
    category="kpi",
    run=run,
    summary="Sentinel SigninLogs query — export to CSV (download as XLSX from results).",
    creds="SENTINEL_RO",
    params=(
        ParamSpec(
            "query", "str", "KQL query",
            required=True,
            default=_DEFAULT_SIGNIN_QUERY,
        ),
        ParamSpec("hours", "int", "Time-range (hours)", default=24),
    ),
    tier="ro",
    requires=("sentinel",),
    fan_out="workspace",
)
