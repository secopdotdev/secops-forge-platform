"""DefenderClient — legacy MDE REST surface (api.security.microsoft.com).

Deliberately a SEPARATE class from GraphClient, not a shared base with a
swapped URL: this surface uses a different OAuth scope
(api.security.microsoft.com/.default vs graph.microsoft.com/.default) and a
different permission set. Conflating them produces a 401/403 that reads like
a generic auth failure rather than a wrong-endpoint failure (Graph security
incidents and the legacy Defender API are different surfaces).
"""
from __future__ import annotations

import os
from typing import Any

from shared.api_throttle import RateGovernor
from shared.auth import acquire_token_async, get_confidential_app
from shared.config import AppConfig
from shared.live_response import (
    delete_library_file as _delete_library_file,
    fetch_command_result as _fetch_command_result,
    list_library_files as _list_library_files,
    poll_machine_action as _poll_machine_action,
    run_live_response as _run_live_response,
    upload_library_file as _upload_library_file,
)
from shared.platform.base import PlatformClient

_SCOPE = "https://api.security.microsoft.com/.default"
SCOPE = _SCOPE  # public: single source of truth for api/tools.py probes


class DefenderClient(PlatformClient):
    _base = "https://api.security.microsoft.com"
    _scope = _SCOPE

    def __init__(self, cfg: AppConfig) -> None:
        super().__init__(cfg)
        self._app = None

    @property
    def app(self):
        return self._app

    @classmethod
    def from_env(
        cls,
        cfg: AppConfig,
        *,
        tiers: list[str] | None = None,
    ) -> "DefenderClient":
        from shared.platform import registry
        from shared.platform.credentials import resolve_client

        res = resolve_client(
            registry.get("defender"), cfg=cfg, tiers=tiers, app_factory=get_confidential_app
        )
        self = cls(cfg)
        self._app = res.app
        self._base = os.environ.get("DEFENDER_BASE_URL", type(self)._base)
        # Support DEFENDER_VULN_SCOPE override for MDVM (securitycenter audience) vs default (security.microsoft.com)
        self._scope = os.environ.get("DEFENDER_VULN_SCOPE", type(self)._scope)
        return self

    @classmethod
    def from_app(
        cls, cfg: AppConfig, app, *, scope: str | None = None, base: str | None = None
    ) -> "DefenderClient":
        """Build a DefenderClient from an already-constructed MSAL confidential-client
        app — the public seam for callers building per-tenant/explicit-credential
        clients (previously a `client._app = app` reach-in from outside this module)."""
        self = cls(cfg)
        self._app = app
        if scope is not None:
            self._scope = scope
        if base is not None:
            self._base = base
        return self

    async def _token(self) -> str:
        return await acquire_token_async(self._app, [self._scope])

    async def run_hunting_query(self, kql: str) -> list[dict]:
        """POST /api/advancedqueries/run -> list of row dicts.

        Prefer GraphClient.run_hunting_query for new code (spec §4.2) — this
        method exists for scripts that must stay on the legacy surface.
        """
        resp = await self.post("/api/advancedqueries/run", json={"Query": kql})
        resp.raise_for_status()
        return resp.json().get("Results", [])

    async def isolate_machine(self, machine_id: str, comment: str) -> dict:
        resp = await self.post(
            f"/api/machines/{machine_id}/isolate",
            json={"Comment": comment, "IsolationType": "Full"},
        )
        resp.raise_for_status()
        return resp.json()

    async def unisolate_machine(self, machine_id: str, comment: str) -> dict:
        resp = await self.post(
            f"/api/machines/{machine_id}/unisolate",
            json={"Comment": comment},
        )
        resp.raise_for_status()
        return resp.json()

    async def get_machine_by_id(self, machine_id: str) -> dict:
        """GET /api/machines/{machine_id} — resolves a device by Defender device ID.
        Use this instead of a hostname filter when you have a 40-hex device ID
        (a bare device ID cannot be resolved by hostname filtering)."""
        resp = await self.get(f"/api/machines/{machine_id}")
        resp.raise_for_status()
        return resp.json()

    # -----------------------------------------------------------------
    # §4.5 Live Response — thin delegates to shared.live_response's free
    # functions, using this instance's own lazily-opened httpx client and
    # token. Infrastructure for future/other callers (e.g. an addon built
    # against ctx.defender); incident-response/defender-rtr-script.py's
    # own multi-tenant fan-out keeps calling the free functions directly
    # with its one shared client.
    # -----------------------------------------------------------------

    async def list_library_files(
        self, *, governor: RateGovernor | None = None, tenant_id: str = "",
    ) -> list[dict[str, Any]]:
        return await _list_library_files(
            self._http(), await self._token(), governor=governor, tenant_id=tenant_id,
        )

    async def upload_library_file(
        self, *, file_name: str, content: bytes | str, description: str,
        parameters_description: str = "", override_if_exists: bool = False,
        governor: RateGovernor | None = None, tenant_id: str = "",
    ) -> dict[str, Any]:
        return await _upload_library_file(
            self._http(), await self._token(),
            file_name=file_name, content=content, description=description,
            parameters_description=parameters_description, override_if_exists=override_if_exists,
            governor=governor, tenant_id=tenant_id,
        )

    async def delete_library_file(
        self, *, file_name: str, governor: RateGovernor | None = None, tenant_id: str = "",
    ) -> bool:
        return await _delete_library_file(
            self._http(), await self._token(), file_name=file_name, governor=governor, tenant_id=tenant_id,
        )

    async def run_live_response(
        self, *, machine_id: str, commands: list[dict[str, Any]], comment: str,
        governor: RateGovernor | None = None, tenant_id: str = "", ramping: bool = False,
    ) -> str:
        return await _run_live_response(
            self._http(), await self._token(),
            machine_id=machine_id, commands=commands, comment=comment,
            governor=governor, tenant_id=tenant_id, ramping=ramping,
        )

    async def poll_machine_action(
        self, *, machine_action_id: str, deadline_s: float,
        governor: RateGovernor | None = None, tenant_id: str = "",
    ) -> str:
        return await _poll_machine_action(
            self._http(), await self._token(),
            machine_action_id=machine_action_id, deadline_s=deadline_s,
            governor=governor, tenant_id=tenant_id,
        )

    async def fetch_command_result(
        self, *, machine_action_id: str, index: int,
        governor: RateGovernor | None = None, tenant_id: str = "",
    ) -> str:
        return await _fetch_command_result(
            self._http(), await self._token(),
            machine_action_id=machine_action_id, index=index,
            governor=governor, tenant_id=tenant_id,
        )
