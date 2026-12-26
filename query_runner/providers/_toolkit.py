"""MSAL-backed providers using secops-toolkit shared/ infrastructure."""
from __future__ import annotations

import os

from shared.auth import get_confidential_app
from shared.config import AppConfig
from shared.platform import registry
from shared.platform.credentials import Pair, attach_read_failbacks
from shared.platform.graph import GraphClient
from shared.platform.sentinel import SentinelClient


class ToolkitSentinelProvider:
    """Sentinel query callable backed by shared/ MSAL auth."""

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        workspace_id: str,
        cfg: AppConfig,
        timeout: int = 180,
    ) -> None:
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._workspace_id = workspace_id
        self._cfg = cfg
        self._timeout = timeout

    async def __call__(self, kql: str, timespan: str | None = None) -> list[dict]:
        """Execute KQL against Log Analytics and return rows."""
        app = get_confidential_app(
            self._tenant_id, self._client_id, self._client_secret, self._cfg
        )
        client = SentinelClient.from_app(self._cfg, app)
        client._workspace_id = self._workspace_id
        async with client:
            return await client.run_kql(kql, timespan=timespan)


class ToolkitDefenderProvider:
    """Defender XDR query callable backed by shared/ MSAL auth.

    POSTs to Graph v1.0/security/runHuntingQuery.
    Requires ThreatHunting.Read.All (application permission, admin-consented).
    """

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        cfg: AppConfig,
        timeout: int = 180,
        primary_prefix: str = "DEFENDER_RO",
    ) -> None:
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._cfg = cfg
        self._timeout = timeout
        self._primary_prefix = primary_prefix  # log label of the given pair only

    async def __call__(self, kql: str, timespan: str | None = None) -> list[dict]:
        """POST to Graph v1.0/security/runHuntingQuery; return results list.

        Request payload key: "Query" (capital Q — Graph API requirement).
        Optional "Timespan" key (ISO 8601 duration) scopes the query window.
        Response key: "results" (lowercase — Graph API).
        Raises on HTTP error (caller handles fallback decision).
        """
        app = get_confidential_app(
            self._tenant_id, self._client_id, self._client_secret, self._cfg
        )
        client = GraphClient.from_app(self._cfg, app)
        attach_read_failbacks(  # a read: the other complete Graph pairs answer an authorization 403 (reads only)
            client, registry.get("graph"), env=os.environ, cfg=self._cfg, tenant_id=self._tenant_id,
            primary=Pair(self._client_id, self._client_secret, self._primary_prefix), app_factory=get_confidential_app)
        async with client:
            return await client.run_hunting_query(kql, timespan=timespan or None)
