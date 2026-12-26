"""azure-identity backed providers for standalone / out-of-toolkit use.

Requires: azure-identity (installed), pydantic-settings (optional; add to venv
if needed). Used only when shared/ is not importable (i.e. outside the toolkit).
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

_LOG = logging.getLogger(__name__)

GRAPH_SCOPE = "https://graph.microsoft.com/.default"
LA_SCOPE = "https://api.loganalytics.io/.default"
LA_BASE = "https://api.loganalytics.io/v1"
DEFENDER_HUNTING_URL = "https://graph.microsoft.com/v1.0/security/runHuntingQuery"


# ---------------------------------------------------------------------------
# Settings — defined once in the try block; None on ImportError.
# Callers must check `StandaloneSettings is not None` before instantiating.
# ---------------------------------------------------------------------------

_PYDANTIC_SETTINGS_AVAILABLE = False

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict
    from pydantic import SecretStr

    class StandaloneSettings(BaseSettings):
        """Environment-driven settings for standalone (out-of-toolkit) use."""

        sentinel_ro_tenant_id: str = ""
        sentinel_ro_client_id: str = ""
        sentinel_ro_client_secret: SecretStr = SecretStr("")
        sentinel_workspace_id: str = ""
        defender_ro_tenant_id: str = ""
        defender_ro_client_id: str = ""
        defender_ro_client_secret: SecretStr = SecretStr("")
        azure_tenant_id: str = ""
        defender_tenant_id: str = ""
        http_timeout: int = 180

        model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    _PYDANTIC_SETTINGS_AVAILABLE = True

except ImportError:
    StandaloneSettings = None  # type: ignore[assignment, misc]
    _LOG.warning(
        "[query-runner] pydantic-settings not installed; "
        "StandaloneSettings unavailable. Install pydantic-settings to use "
        "standalone mode outside the toolkit."
    )


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------

class StandaloneSentinelProvider:
    """Sentinel provider using azure-identity ClientSecretCredential."""

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        workspace_id: str,
        timeout: int = 180,
    ) -> None:
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._workspace_id = workspace_id
        self._timeout = timeout

    def _get_token(self) -> str:
        from azure.identity import ClientSecretCredential
        cred = ClientSecretCredential(
            self._tenant_id, self._client_id, self._client_secret
        )
        return cred.get_token(LA_SCOPE).token

    def _query_sync(self, kql: str, timespan: str | None) -> list[dict]:
        import httpx
        token = self._get_token()
        url = f"{LA_BASE}/workspaces/{self._workspace_id}/query"
        payload: dict[str, Any] = {"query": kql}
        if timespan:
            payload["timespan"] = timespan
        resp = httpx.post(
            url,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json=payload,
            timeout=float(self._timeout),
        )
        resp.raise_for_status()
        body = resp.json()
        tables = body.get("tables", [])
        if not tables:
            return []
        table = tables[0]
        columns = [c["name"] for c in table.get("columns", [])]
        return [dict(zip(columns, row)) for row in table.get("rows", [])]

    async def __call__(self, kql: str, timespan: str | None = None) -> list[dict]:
        """Execute KQL against Log Analytics (sync call wrapped in executor)."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._query_sync, kql, timespan)


class StandaloneDefenderProvider:
    """Defender XDR provider using azure-identity ClientSecretCredential."""

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        timeout: int = 180,
    ) -> None:
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._timeout = timeout

    def _get_token(self) -> str:
        from azure.identity import ClientSecretCredential
        cred = ClientSecretCredential(
            self._tenant_id, self._client_id, self._client_secret
        )
        return cred.get_token(GRAPH_SCOPE).token

    def _query_sync(self, kql: str) -> list[dict]:
        import httpx
        token = self._get_token()
        resp = httpx.post(
            DEFENDER_HUNTING_URL,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={"Query": kql},
            timeout=float(self._timeout),
        )
        resp.raise_for_status()
        return resp.json().get("results", [])

    async def __call__(self, kql: str) -> list[dict]:
        """POST to runHuntingQuery (sync call wrapped in executor)."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._query_sync, kql)
