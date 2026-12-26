from __future__ import annotations

from unittest.mock import AsyncMock

import pytest


class TestRunSentinelKql:
    async def test_delegates_to_client_run_kql(self):
        from shared.kql import run_sentinel_kql

        fake_client = AsyncMock()
        fake_client.run_kql = AsyncMock(return_value=[{"a": 1}])
        rows = await run_sentinel_kql(fake_client, "SigninLogs | take 1", timespan="P1D")
        fake_client.run_kql.assert_awaited_once_with("SigninLogs | take 1", timespan="P1D")
        assert rows == [{"a": 1}]


class TestRunAdvancedHunting:
    async def test_delegates_to_client_run_hunting_query(self):
        from shared.kql import run_advanced_hunting

        fake_client = AsyncMock()
        fake_client.run_hunting_query = AsyncMock(return_value=[{"b": 2}])
        rows = await run_advanced_hunting(fake_client, "DeviceEvents | take 1", timespan="P7D")
        fake_client.run_hunting_query.assert_awaited_once_with(
            "DeviceEvents | take 1", timespan="P7D"
        )
        assert rows == [{"b": 2}]
