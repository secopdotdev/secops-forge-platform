"""Shared Log Analytics / Sentinel query helpers.

Used by:
  kpi-reporting/sentinel-alert-export.py   — structured table exports
  kpi-reporting/azure-sentinel-query.py    — arbitrary KQL execution
"""
from __future__ import annotations

from typing import Any

import httpx

from shared.http import retry_send
from shared.errors import classify_and_raise

LA_BASE  = "https://api.loganalytics.io/v1"
LA_SCOPE = "https://api.loganalytics.io/.default"


async def query_workspace(
    client: httpx.AsyncClient,
    token: str,
    workspace_id: str,
    kql: str,
    *,
    timespan: str | None = None,
) -> list[dict[str, Any]]:
    """POST a KQL query to Log Analytics and return results as a list of row dicts.

    Args:
        client:       Shared httpx.AsyncClient (from shared.http.make_client).
        token:        Bearer token with Log Analytics Reader scope.
        workspace_id: Log Analytics workspace GUID.
        kql:          KQL query string.
        timespan:     Optional ISO 8601 duration to scope the query window
                      (e.g. "PT24H"). Overrides any time filter already in kql.

    Returns:
        List of dicts keyed by column name, one entry per result row.
        Returns an empty list when the query matches no rows.
    """
    url = f"{LA_BASE}/workspaces/{workspace_id}/query"
    payload: dict[str, Any] = {"query": kql}
    if timespan:
        payload["timespan"] = timespan

    resp = await retry_send(
        client, "post", url,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        json=payload,
    )
    classify_and_raise(resp, {"workspace_id": workspace_id, "operation": "query_workspace"})
    body = resp.json()
    tables = body.get("tables", [])
    if not tables:
        return []
    table = tables[0]
    columns = [c["name"] for c in table.get("columns", [])]
    return [dict(zip(columns, row)) for row in table.get("rows", [])]
