"""SentinelClient — thin PlatformClient wrapper over shared/sentinel.py.

shared.sentinel.query_workspace already implements the Log Analytics query
call, already goes through shared.http.retry_send, and is already the
correct abstraction — this class does NOT reimplement it,
it only supplies token
acquisition + workspace ID resolution in the same from_env() shape as the
other platform clients.
"""
from __future__ import annotations

from shared.auth import acquire_token_async, get_confidential_app
from shared.config import AppConfig
from shared.platform.base import PlatformClient
from shared.sentinel import LA_BASE, LA_SCOPE, query_workspace


class SentinelClient(PlatformClient):
    _base = LA_BASE
    _scope = LA_SCOPE

    def __init__(self, cfg: AppConfig) -> None:
        super().__init__(cfg)
        self._app = None
        self._workspace_id: str = ""

    @property
    def app(self):
        return self._app

    @property
    def workspace_id(self) -> str:
        return self._workspace_id

    @classmethod
    def from_env(cls, cfg: AppConfig) -> "SentinelClient":
        # Matches investigations/risky-user-check.py's existing fallback chain
        # exactly: Sentinel RO -> Defender RO -> Defender RW.
        from shared.platform import registry
        from shared.platform.credentials import resolve_client

        res = resolve_client(registry.get("sentinel"), cfg=cfg, app_factory=get_confidential_app)
        self = cls(cfg)
        self._app = res.app
        self._workspace_id = res.options["workspace_id"]
        return self

    @classmethod
    def from_app(cls, cfg: AppConfig, app) -> "SentinelClient":
        """Build a SentinelClient from an already-constructed MSAL confidential-client
        app. Does NOT set workspace_id — the caller (e.g. AddonContext.from_env) sets
        `client._workspace_id` itself afterward, same as before this seam existed."""
        self = cls(cfg)
        self._app = app
        return self

    async def _token(self) -> str:
        return await acquire_token_async(self._app, [self._scope])

    async def run_kql(self, kql: str, timespan: str = "PT24H") -> list[dict]:
        token = await self._token()
        return await query_workspace(
            self._http(), token, self._workspace_id, kql, timespan=timespan
        )
