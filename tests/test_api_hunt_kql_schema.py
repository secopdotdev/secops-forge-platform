"""Tests for GET /api/hunt/kql-schema (api/hunt.py get_kql_schema) and its schema helpers.

Sentinel path uses the REST /metadata fallback (Pattern 2) per
the KQL schema fetch decision: all httpx/MSAL I/O is
mocked at the boundary. Defender path loads a bundled static JSON file offline (no network,
no credential). Mirrors tests/test_hunt_api.py's mocking conventions for the sibling /kql route.
"""
from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest


def _run(coro):
    """Run an async coroutine synchronously (compatible with non-async test funcs)."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _fake_response(status_code: int, json_body: dict | None = None) -> httpx.Response:
    request = httpx.Request("GET", "https://api.loganalytics.io/v1/workspaces/ws/metadata")
    return httpx.Response(status_code, json=json_body or {}, request=request)


class _FakeAsyncClient:
    """Minimal async-context-manager stand-in for httpx.AsyncClient (make_client())."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False


def _patch_sentinel_fetch_deps(token: str, response: httpx.Response):
    """Patch the auth + HTTP boundary fetch_sentinel_schema calls internally.

    Returns a tuple of context managers to use in a `with (...)` block.
    """
    return (
        patch("shared.kusto_schema.get_confidential_app", return_value=MagicMock()),
        patch("shared.kusto_schema.acquire_token_async", new=AsyncMock(return_value=token)),
        patch("shared.kusto_schema.make_client", return_value=_FakeAsyncClient()),
        patch("shared.kusto_schema.retry_send", new=AsyncMock(return_value=response)),
    )


# ---------------------------------------------------------------------------
# shared.kusto_schema.fetch_sentinel_schema (mocked auth + httpx backend)
# ---------------------------------------------------------------------------

class TestFetchSentinelSchema:
    def test_returns_normalized_schema_dict_on_success(self):
        from shared.kusto_schema import fetch_sentinel_schema

        raw_metadata = {
            "functions": [],
            "tableGroups": [],
            "workspaces": [],
            "tables": [
                {
                    "id": "table1",
                    "name": "SecurityEvent",
                    "tableType": "CustomLog",
                    "timespanColumn": "TimeGenerated",
                    "columns": [
                        {"name": "TenantId", "type": "string"},
                        {"name": "EventID", "type": "int"},
                    ],
                },
                {
                    "id": "table2",
                    "name": "DeviceProcessEvents",
                    "columns": [
                        {"name": "DeviceName", "type": "string"},
                        {"name": "ProcessCommandLine", "type": "string"},
                    ],
                },
            ],
        }

        p1, p2, p3, p4 = _patch_sentinel_fetch_deps("fake-token", _fake_response(200, raw_metadata))
        with p1, p2, p3, p4:
            result = _run(fetch_sentinel_schema(
                "tenant-id", "client-id", "client-secret", MagicMock(), "fake-workspace-id",
            ))

        assert result == {
            "tables": [
                {
                    "name": "SecurityEvent",
                    "columns": [
                        {"name": "TenantId", "type": "string"},
                        {"name": "EventID", "type": "int"},
                    ],
                },
                {
                    "name": "DeviceProcessEvents",
                    "columns": [
                        {"name": "DeviceName", "type": "string"},
                        {"name": "ProcessCommandLine", "type": "string"},
                    ],
                },
            ]
        }

    def test_fetch_failure_raises_not_swallows(self):
        """A 502 upstream failure must surface as a raised error the route maps to 502 --
        never a silent empty dict."""
        from shared.kusto_schema import fetch_sentinel_schema
        from shared.errors import StructuredReadError

        p1, p2, p3, p4 = _patch_sentinel_fetch_deps(
            "fake-token", _fake_response(502, {"error": {"message": "upstream down"}}),
        )
        with p1, p2, p3, p4:
            with pytest.raises(StructuredReadError):
                _run(fetch_sentinel_schema(
                    "tenant-id", "client-id", "client-secret", MagicMock(), "fake-workspace-id",
                ))

    def test_never_embeds_secret_in_return_value(self):
        """The helper must never leak the bearer token, client secret, or connection
        string in its return value (T-05-05 infoleak mitigation)."""
        from shared.kusto_schema import fetch_sentinel_schema

        raw_metadata = {
            "tables": [
                {"name": "SecurityEvent", "columns": [{"name": "TenantId", "type": "string"}]},
            ],
        }
        secret_token = "eyFAKE.TOKEN.super-secret-do-not-leak-1234567890"  # noqa: S105 - test fixture, not a real credential
        secret_client_secret = "super-secret-client-cred-do-not-leak"  # noqa: S105 - test fixture

        p1, p2, p3, p4 = _patch_sentinel_fetch_deps(secret_token, _fake_response(200, raw_metadata))
        with p1, p2, p3, p4:
            result = _run(fetch_sentinel_schema(
                "tenant-id", "client-id", secret_client_secret, MagicMock(), "fake-workspace-id",
            ))

        dumped = json.dumps(result)
        assert secret_token not in dumped
        assert secret_client_secret not in dumped
        assert "Bearer" not in dumped
        assert "fake-workspace-id" not in dumped


# ---------------------------------------------------------------------------
# Bundled static Defender schema loader
# ---------------------------------------------------------------------------

class TestBundledDefenderSchema:
    def test_static_load_returns_expected_shape_offline(self):
        from shared.kusto_schema import _load_bundled_defender_schema

        result = _load_bundled_defender_schema()

        assert isinstance(result, dict)
        assert "tables" in result
        assert len(result["tables"]) > 0
        table_names = {t["name"] for t in result["tables"]}
        assert "DeviceProcessEvents" in table_names
        for table in result["tables"]:
            assert "name" in table
            assert "columns" in table
            for col in table["columns"]:
                assert "name" in col
                assert "type" in col


# ---------------------------------------------------------------------------
# GET /api/hunt/kql-schema route
# ---------------------------------------------------------------------------

class TestGetKqlSchemaRoute:
    def _call(self, platform: str = "sentinel"):
        import api.hunt as hunt
        return _run(hunt.get_kql_schema(platform=platform))

    def test_sentinel_success_returns_schema_dict(self):
        sample_schema = {"tables": [{"name": "SecurityEvent", "columns": [{"name": "TenantId", "type": "string"}]}]}

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch("shared.kusto_schema.fetch_sentinel_schema", new=AsyncMock(return_value=sample_schema)),
        ):
            result = self._call("sentinel")

        assert result == sample_schema

    def test_sentinel_missing_creds_raises_503(self):
        from fastapi import HTTPException

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=SystemExit("missing SENTINEL_WORKSPACE_ID")),
        ):
            with pytest.raises(HTTPException) as exc_info:
                self._call("sentinel")

        assert exc_info.value.status_code == 503

    def test_sentinel_fetch_failure_raises_502(self):
        from fastapi import HTTPException

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "shared.kusto_schema.fetch_sentinel_schema",
                new=AsyncMock(side_effect=RuntimeError("upstream 502")),
            ),
        ):
            with pytest.raises(HTTPException) as exc_info:
                self._call("sentinel")

        assert exc_info.value.status_code == 502

    def test_sentinel_auth_error_raises_503(self):
        from fastapi import HTTPException
        from shared.auth import AuthError

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "shared.kusto_schema.fetch_sentinel_schema",
                new=AsyncMock(side_effect=AuthError("token acquisition failed")),
            ),
        ):
            with pytest.raises(HTTPException) as exc_info:
                self._call("sentinel")

        assert exc_info.value.status_code == 503

    def test_defender_returns_static_schema_no_auth_call(self):
        sample_schema = {"tables": [{"name": "DeviceProcessEvents", "columns": [{"name": "DeviceName", "type": "string"}]}]}

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()) as mock_secrets,
            patch("shared.kusto_schema._load_bundled_defender_schema", return_value=sample_schema),
        ):
            result = self._call("defender")

        assert result == sample_schema
        mock_secrets.assert_not_called()

    def test_falcon_platform_rejected(self):
        """platform=falcon (or any non-matching value) is rejected by FastAPI's Query
        pattern validation -- D-03 (Falcon FQL) stays out of scope for this endpoint."""
        from httpx import AsyncClient, ASGITransport
        from server import app

        async def _probe():
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
                return await c.get("/api/hunt/kql-schema", params={"platform": "falcon"})

        r = _run(_probe())
        assert r.status_code == 422

    def test_response_body_contains_only_schema_no_secrets(self):
        """The 200 response body must contain ONLY the schema object -- no connection
        string, token, tenant GUID, or env value (T-05-05)."""
        sample_schema = {"tables": [{"name": "SecurityEvent", "columns": [{"name": "TenantId", "type": "string"}]}]}

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_secret_val"),
            patch("shared.kusto_schema.fetch_sentinel_schema", new=AsyncMock(return_value=sample_schema)),
        ):
            result = self._call("sentinel")

        dumped = json.dumps(result)
        assert "_secret_val" not in dumped
        assert set(result.keys()) == {"tables"}


# ---------------------------------------------------------------------------
# K1: standard one-line 502/503 detail + negative cache via the probe gate
# ---------------------------------------------------------------------------

class TestKqlSchemaGateAndMessage:
    _LINE = r"^[^\n{]+: [^\n{]+(\.|…) Fix: [^\n{]+$"

    def _go(self, fetch, refresh=False):
        import api.hunt as hunt
        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch("shared.kusto_schema.fetch_sentinel_schema", new=fetch),
        ):
            return _run(hunt.get_kql_schema(platform="sentinel", refresh=refresh))

    def _forbidden_read_error(self):
        from shared.errors import StructuredReadError
        req = httpx.Request("GET", "https://api.loganalytics.io/v1/workspaces/ws-secret-guid/metadata")
        resp = httpx.Response(403, text='{"error":{"message":"InsufficientAccess ws-secret-guid"}}', request=req)
        return StructuredReadError(response=resp, workspace_id="ws-secret-guid", operation="fetch_sentinel_schema")

    def test_502_detail_is_one_standard_line_without_raw_body(self):
        import re
        from fastapi import HTTPException
        fetch = AsyncMock(side_effect=self._forbidden_read_error())
        with pytest.raises(HTTPException) as ei:
            self._go(fetch)
        d = ei.value.detail
        assert ei.value.status_code == 502
        assert re.match(self._LINE, d) and len(d) <= 200 and "Fix:" in d
        for bad in ("[UNCLASSIFIED]", "{", "InsufficientAccess", "ws-secret-guid"):
            assert bad not in d

    def test_known_failure_is_not_refetched_until_refresh(self):
        from fastapi import HTTPException
        fetch = AsyncMock(side_effect=self._forbidden_read_error())
        for _ in range(2):
            with pytest.raises(HTTPException):
                self._go(fetch)
        assert fetch.await_count == 1
        with pytest.raises(HTTPException):
            self._go(fetch, refresh=True)
        assert fetch.await_count == 2

    def test_auth_error_503_is_one_standard_line(self):
        import re
        from fastapi import HTTPException
        from shared.auth import AuthError
        with pytest.raises(HTTPException) as ei:
            self._go(AsyncMock(side_effect=AuthError("AADSTS7000215: Invalid client secret provided")))
        assert ei.value.status_code == 503
        assert re.match(self._LINE, ei.value.detail) and "Fix:" in ei.value.detail
