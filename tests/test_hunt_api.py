"""Hermetic tests for POST /api/hunt/kql (api/hunt.py run_kql endpoint).

All network, auth, and keyring I/O is mocked at the provider boundary.
No real MSAL tokens, no real Azure calls, no DPAPI reads.
"""
from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _run(coro):
    """Run an async coroutine synchronously (compatible with non-async test funcs)."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _make_body(kql: str = "SecurityEvent | take 1", timespan: str = "PT24H"):
    """Construct a KqlBody-like object without importing FastAPI models."""
    import api.hunt as hunt
    return hunt.KqlBody(kql=kql, timespan=timespan)


# ---------------------------------------------------------------------------
# Sentinel path
# ---------------------------------------------------------------------------

class TestRunKqlSentinel:
    """Tests for platform=sentinel (default) path."""

    def _call(self, body, platform="sentinel"):
        import api.hunt as hunt
        return _run(hunt.run_kql(body, platform=platform))

    def test_success_returns_columns_and_rows(self):
        sample_rows = [{"Computer": "host-1", "EventID": 4625}]

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "query_runner.providers._toolkit.ToolkitSentinelProvider",
                return_value=AsyncMock(return_value=sample_rows),
            ),
        ):
            result = self._call(_make_body("SecurityEvent | take 1"))

        assert result["platform"] == "sentinel"
        assert result["columns"] == ["Computer", "EventID"]
        assert result["rows"] == sample_rows
        assert result["count"] == 1
        assert isinstance(result["elapsed_ms"], int)

    def test_empty_result_returns_zero_count(self):
        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "query_runner.providers._toolkit.ToolkitSentinelProvider",
                return_value=AsyncMock(return_value=[]),
            ),
        ):
            result = self._call(_make_body("SecurityEvent | take 0"))

        assert result["count"] == 0
        assert result["columns"] == []

    def test_missing_creds_raises_503(self):
        from fastapi import HTTPException

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=SystemExit("missing")),
        ):
            with pytest.raises(HTTPException) as exc_info:
                self._call(_make_body())

        assert exc_info.value.status_code == 503
        assert "bootstrap" in exc_info.value.detail.lower() or "not loaded" in exc_info.value.detail.lower()

    def test_auth_error_raises_503(self):
        from fastapi import HTTPException
        from shared.auth import AuthError

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "query_runner.providers._toolkit.ToolkitSentinelProvider",
                return_value=AsyncMock(side_effect=AuthError("expired token")),
            ),
        ):
            with pytest.raises(HTTPException) as exc_info:
                self._call(_make_body())

        assert exc_info.value.status_code == 503
        assert "token" in exc_info.value.detail.lower()

    def test_execution_error_raises_502(self):
        from fastapi import HTTPException

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "query_runner.providers._toolkit.ToolkitSentinelProvider",
                return_value=AsyncMock(side_effect=RuntimeError("bad KQL syntax")),
            ),
        ):
            with pytest.raises(HTTPException) as exc_info:
                self._call(_make_body())

        assert exc_info.value.status_code == 502
        assert "execution" in exc_info.value.detail.lower() or "kql" in exc_info.value.detail.lower()

    def test_empty_kql_raises_422(self):
        from fastapi import HTTPException

        with pytest.raises(HTTPException) as exc_info:
            self._call(_make_body(kql="   "))

        assert exc_info.value.status_code == 422

    def test_timespan_forwarded_to_provider(self):
        """Provider must be called with the timespan from the request body."""
        provider_mock = AsyncMock(return_value=[{"Col": "val"}])
        provider_instance = MagicMock()
        provider_instance.__call__ = provider_mock

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "query_runner.providers._toolkit.ToolkitSentinelProvider",
                return_value=AsyncMock(return_value=[{"Col": "val"}]),
            ) as prov_cls,
        ):
            self._call(_make_body(timespan="P7D"))

        # Provider callable is called once — timespan forwarded
        prov_cls.return_value.assert_awaited_once()
        _, kwargs = prov_cls.return_value.call_args
        assert kwargs.get("timespan") == "P7D"


# ---------------------------------------------------------------------------
# Defender path
# ---------------------------------------------------------------------------

class TestRunKqlDefender:
    """Tests for platform=defender path."""

    def _call(self, body):
        import api.hunt as hunt
        return _run(hunt.run_kql(body, platform="defender"))

    def test_success_returns_defender_platform(self):
        sample_rows = [{"DeviceName": "ws-01", "ActionType": "ProcessCreated"}]

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "query_runner.providers._toolkit.ToolkitDefenderProvider",
                return_value=AsyncMock(return_value=sample_rows),
            ),
        ):
            result = self._call(_make_body("DeviceEvents | take 1"))

        assert result["platform"] == "defender"
        assert result["columns"] == ["DeviceName", "ActionType"]
        assert result["count"] == 1

    def test_missing_defender_creds_raises_503(self):
        from fastapi import HTTPException

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=SystemExit("missing DEFENDER_RO")),
        ):
            with pytest.raises(HTTPException) as exc_info:
                self._call(_make_body("DeviceEvents | take 1"))

        assert exc_info.value.status_code == 503

    def test_defender_auth_error_raises_503(self):
        from fastapi import HTTPException
        from shared.auth import AuthError

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "query_runner.providers._toolkit.ToolkitDefenderProvider",
                return_value=AsyncMock(side_effect=AuthError("consent missing")),
            ),
        ):
            with pytest.raises(HTTPException) as exc_info:
                self._call(_make_body("DeviceEvents | take 1"))

        assert exc_info.value.status_code == 503
        assert "token" in exc_info.value.detail.lower()

    def test_defender_execution_error_hints_at_sku(self):
        from fastapi import HTTPException

        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "query_runner.providers._toolkit.ToolkitDefenderProvider",
                return_value=AsyncMock(side_effect=RuntimeError("403 Forbidden")),
            ),
        ):
            with pytest.raises(HTTPException) as exc_info:
                self._call(_make_body("DeviceEvents | take 1"))

        assert exc_info.value.status_code == 502
        # Detail should hint at the most common root cause for operators
        assert "ThreatHunting" in exc_info.value.detail or "SKU" in exc_info.value.detail

    def test_timespan_forwarded_to_defender_provider(self):
        """Defender provider must receive the timespan — it wires to the Timespan payload key."""
        with (
            patch("shared.config.ensure_secrets_loaded", new=AsyncMock()),
            patch("shared.config.load", return_value=MagicMock()),
            patch("shared.config.getenv_required", side_effect=lambda *a: a[0] + "_val"),
            patch(
                "query_runner.providers._toolkit.ToolkitDefenderProvider",
                return_value=AsyncMock(return_value=[{"Col": "val"}]),
            ) as prov_cls,
        ):
            import api.hunt as hunt
            _run(hunt.run_kql(_make_body(timespan="P7D"), platform="defender"))

        prov_cls.return_value.assert_awaited_once()
        _, kwargs = prov_cls.return_value.call_args
        assert kwargs.get("timespan") == "P7D"
