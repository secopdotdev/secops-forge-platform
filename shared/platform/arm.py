"""ArmClient — Azure Resource Manager REST + Resource Graph.

Bare "nextLink" pagination key (not "@odata.nextLink") per spec §4.4 —
paginate_arm (shared/pagination.py) already encodes that distinction; this
class must never call paginate_graph for ARM endpoints.
"""
from __future__ import annotations

from typing import AsyncIterator, Optional

from shared.auth import acquire_token_async, get_confidential_app
from shared.config import AppConfig
from shared.pagination import paginate_arm
from shared.platform.base import PlatformClient

_SCOPE = "https://management.azure.com/.default"


class ArmClient(PlatformClient):
    _base = "https://management.azure.com"
    _scope = _SCOPE

    def __init__(self, cfg: AppConfig) -> None:
        super().__init__(cfg)
        self._app = None  # set by from_env(); a bare ArmClient(cfg) requires
                           # the caller to set self._app before first use in tests

    @property
    def app(self):
        return self._app

    @classmethod
    def from_env(cls, cfg: AppConfig) -> "ArmClient":
        from shared.platform import registry
        from shared.platform.credentials import resolve_client

        res = resolve_client(registry.get("arm"), cfg=cfg, app_factory=get_confidential_app)
        self = cls(cfg)
        self._app = res.app
        return self

    @classmethod
    def from_app(cls, cfg: AppConfig, app) -> "ArmClient":
        """Build an ArmClient from an already-constructed MSAL confidential-client
        app — the public seam for callers building per-tenant/explicit-credential
        clients (previously a `client._app = app` reach-in from outside this module)."""
        self = cls(cfg)
        self._app = app
        return self

    async def _token(self) -> str:
        return await acquire_token_async(self._app, [self._scope])

    async def paginate(self, path: str, *, params: Optional[dict] = None) -> AsyncIterator[dict]:
        token = await self._token()
        async for item in paginate_arm(self._http(), token, self._base + path, params=params):
            yield item

    async def query_resource_graph(self, kql: str, subscriptions: list[str]) -> list[dict]:
        """POST /providers/Microsoft.ResourceGraph/resources (api-version 2021-03-01)."""
        resp = await self.post(
            "/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01",
            json={"query": kql, "subscriptions": subscriptions},
        )
        resp.raise_for_status()
        return resp.json().get("data", [])
