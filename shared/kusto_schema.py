"""Kusto/KQL schema-fetch helpers for the Monaco Kusto language plugin's IntelliSense (D-05).

Provides:
  fetch_sentinel_schema()          -- live Sentinel (Log Analytics workspace) schema fetch
  _load_bundled_defender_schema()  -- bundled static Defender Advanced Hunting schema (no
                                       network call, no credential)

Both return the same normalized shape so the frontend consumes one schema format for both
platforms::

    {"tables": [{"name": "<TableName>", "columns": [{"name": "<Col>", "type": "<Type>"}]}]}

Sentinel fetch path: the REST `/metadata` endpoint. The `azure-kusto-data` SDK through the
`ade.loganalytics.io` cross-service proxy is not used (that route answers 401 with this
app's token). It reuses the `shared.sentinel.query_workspace()` auth pattern (the one
azure-sentinel-query.py uses) with no new dependency and no msal-floor change.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from shared.auth import get_confidential_app, acquire_token_async
from shared.config import AppConfig
from shared.http import make_client, retry_send
from shared.errors import classify_and_raise
from shared.sentinel import LA_BASE, LA_SCOPE

# ---------------------------------------------------------------------------
# Sentinel (live) schema fetch -- REST /metadata fallback (Pattern 2)
# ---------------------------------------------------------------------------


def _normalize_metadata_tables(raw_tables: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize the /metadata response's `tables[]` into the shared plugin shape.

    Drops extraneous per-table keys (`id`, `tableType`, `timespanColumn`) and top-level
    `functions`/`tableGroups`/`workspaces` sections -- only `{name, columns: [{name, type}]}`
    is returned, per T-05-05 (never echo more than the schema object itself).
    """
    normalized: list[dict[str, Any]] = []
    for table in raw_tables:
        name = table.get("name")
        if not name:
            continue
        columns = [
            {"name": col["name"], "type": col.get("type")}
            for col in table.get("columns", [])
            if col.get("name")
        ]
        normalized.append({"name": name, "columns": columns})
    return normalized


async def fetch_sentinel_schema(
    tenant_id: str,
    client_id: str,
    client_secret: str,
    cfg: AppConfig,
    workspace_id: str,
) -> dict[str, Any]:
    """Fetch the live Sentinel (Log Analytics workspace) table/column schema.

    Acquires its own token via the existing shared.auth MSAL flow (same
    ConfidentialClientApplication + acquire_token_async pattern every other credentialed
    script in this repo uses) and fetches via shared.http.make_client + retry_send --
    the exact auth/HTTP pattern shared.sentinel.query_workspace() already runs live in
    production, applied to the /metadata endpoint instead of /query.

    Args:
        tenant_id:     AAD tenant GUID (DEFENDER_TENANT_ID / AZURE_TENANT_ID).
        client_id:     RO app client ID (SENTINEL_RO_CLIENT_ID / DEFENDER_RO_CLIENT_ID).
        client_secret: RO app client secret.
        cfg:           AppConfig (proxy/CA-bundle/timeout settings for make_client).
        workspace_id:  Log Analytics workspace GUID.

    Returns:
        Normalized schema dict: {"tables": [{"name": ..., "columns": [{"name": ..., "type": ...}]}]}.
        Never includes the bearer token, workspace_id, tenant/client identifiers, or any
        other config/secret value (T-05-05).

    Raises:
        shared.auth.AuthError: on token-acquisition failure (caller maps to 503).
        shared.errors.StructuredReadError: on any HTTP >= 400 response (caller maps to 502).
    """
    app = get_confidential_app(tenant_id, client_id, client_secret, cfg)
    token = await acquire_token_async(app, [LA_SCOPE])

    url = f"{LA_BASE}/workspaces/{workspace_id}/metadata"
    async with make_client(cfg) as client:
        resp = await retry_send(
            client, "get", url,
            headers={"Authorization": f"Bearer {token}"},
        )
        classify_and_raise(resp, {"workspace_id": workspace_id, "operation": "fetch_sentinel_schema"})
        body = resp.json()
    return {"tables": _normalize_metadata_tables(body.get("tables", []))}


# ---------------------------------------------------------------------------
# Defender (static) bundled schema loader
# ---------------------------------------------------------------------------

# Module-anchored path (NOT the CWD) -- mirrors server.py's _DOCS_DIR pattern so this loads
# regardless of the directory the FORGE server was launched from.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFENDER_SCHEMA_PATH = _REPO_ROOT / "data" / "defender_ah_schema.json"


def _load_bundled_defender_schema() -> dict[str, Any]:
    """Load the bundled static Defender Advanced Hunting schema. No network call, no credential.

    Returns the same normalized shape as fetch_sentinel_schema():
        {"tables": [{"name": ..., "columns": [{"name": ..., "type": ..., "description"?: ...}]}]}
    """
    return json.loads(_DEFENDER_SCHEMA_PATH.read_text(encoding="utf-8"))
