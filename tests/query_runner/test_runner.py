"""Tests for query_runner.runner — QueryRunner fallback logic."""
from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from query_runner.runner import FallbackError, QueryResult, QueryRunner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _sentinel_fn(rows: list[dict]) -> AsyncMock:
    """Build a mock sentinel callable returning given rows."""
    mock = AsyncMock(return_value=rows)
    return mock


def _defender_fn(rows: list[dict]) -> AsyncMock:
    """Build a mock defender callable returning given rows."""
    mock = AsyncMock(return_value=rows)
    return mock


def _sentinel_fn_raising(exc: Exception) -> AsyncMock:
    mock = AsyncMock(side_effect=exc)
    return mock


def _defender_fn_raising(exc: Exception) -> AsyncMock:
    mock = AsyncMock(side_effect=exc)
    return mock


# ---------------------------------------------------------------------------
# mode="fallback" — the primary path
# ---------------------------------------------------------------------------

class TestFallbackMode:
    @pytest.mark.asyncio
    async def test_sentinel_rows_returned_directly(self) -> None:
        rows = [{"col": "val"}]
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn(rows),
            defender_fn=_defender_fn([{"other": "x"}]),
        )
        result = await runner.run("Heartbeat", mode="fallback")
        assert result.rows == rows
        assert result.backend == "sentinel"
        assert result.source == "sentinel"
        assert not result.fallback_used

    @pytest.mark.asyncio
    async def test_sentinel_empty_triggers_defender_fallback(self) -> None:
        defender_rows = [{"alert": "foo"}]
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn([]),
            defender_fn=_defender_fn(defender_rows),
        )
        result = await runner.run("Heartbeat", mode="fallback")
        assert result.rows == defender_rows
        assert result.backend == "defender"
        assert result.source == "defender"
        assert result.fallback_used

    @pytest.mark.asyncio
    async def test_sentinel_empty_defender_empty_returns_none_backend(self) -> None:
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn([]),
            defender_fn=_defender_fn([]),
        )
        result = await runner.run("Heartbeat", mode="fallback")
        assert result.rows == []
        assert result.backend == "none"
        assert result.source == "none"
        assert not result.fallback_used

    @pytest.mark.asyncio
    async def test_sentinel_empty_defender_error_raises_fallback_error(self) -> None:
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn([]),
            defender_fn=_defender_fn_raising(RuntimeError("HTTP 403")),
        )
        with pytest.raises(FallbackError, match="Sentinel returned 0 rows"):
            await runner.run("Heartbeat", mode="fallback")

    @pytest.mark.asyncio
    async def test_sentinel_http_error_propagates_directly(self) -> None:
        """Sentinel errors are hard failures, not fallback triggers."""
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn_raising(RuntimeError("HTTP 500")),
            defender_fn=_defender_fn([{"x": 1}]),
        )
        with pytest.raises(RuntimeError, match="HTTP 500"):
            await runner.run("Heartbeat", mode="fallback")

    @pytest.mark.asyncio
    async def test_no_defender_fn_sentinel_empty_returns_sentinel_backend(self) -> None:
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn([]),
            defender_fn=None,
        )
        result = await runner.run("Heartbeat", mode="fallback")
        assert result.rows == []
        assert result.backend == "sentinel"


# ---------------------------------------------------------------------------
# mode="sentinel"
# ---------------------------------------------------------------------------

class TestSentinelMode:
    @pytest.mark.asyncio
    async def test_returns_sentinel_rows(self) -> None:
        rows = [{"a": 1}]
        runner = QueryRunner(sentinel_fn=_sentinel_fn(rows))
        result = await runner.run("Q", mode="sentinel")
        assert result.rows == rows
        assert result.backend == "sentinel"

    @pytest.mark.asyncio
    async def test_no_sentinel_fn_raises(self) -> None:
        runner = QueryRunner(sentinel_fn=None)
        with pytest.raises(RuntimeError, match="No Sentinel provider"):
            await runner.run("Q", mode="sentinel")

    @pytest.mark.asyncio
    async def test_empty_sentinel_rows(self) -> None:
        runner = QueryRunner(sentinel_fn=_sentinel_fn([]))
        result = await runner.run("Q", mode="sentinel")
        assert result.rows == []
        assert result.backend == "sentinel"


# ---------------------------------------------------------------------------
# mode="defender"
# ---------------------------------------------------------------------------

class TestDefenderMode:
    @pytest.mark.asyncio
    async def test_returns_defender_rows(self) -> None:
        rows = [{"b": 2}]
        runner = QueryRunner(defender_fn=_defender_fn(rows))
        result = await runner.run("Q", mode="defender")
        assert result.rows == rows
        assert result.backend == "defender"

    @pytest.mark.asyncio
    async def test_no_defender_fn_raises(self) -> None:
        runner = QueryRunner(defender_fn=None)
        with pytest.raises(RuntimeError, match="No Defender provider"):
            await runner.run("Q", mode="defender")


# ---------------------------------------------------------------------------
# mode="both"
# ---------------------------------------------------------------------------

class TestBothMode:
    @pytest.mark.asyncio
    async def test_merges_rows_with_source_tags(self) -> None:
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn([{"host": "A"}]),
            defender_fn=_defender_fn([{"host": "B"}]),
        )
        result = await runner.run("Q", mode="both")
        assert result.backend == "both"
        sources = {r["__source__"] for r in result.rows}
        assert sources == {"sentinel", "defender"}
        assert len(result.rows) == 2

    @pytest.mark.asyncio
    async def test_both_empty_returns_none_backend(self) -> None:
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn([]),
            defender_fn=_defender_fn([]),
        )
        result = await runner.run("Q", mode="both")
        assert result.rows == []
        assert result.backend == "none"

    @pytest.mark.asyncio
    async def test_only_sentinel_available(self) -> None:
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn([{"x": 1}]),
            defender_fn=None,
        )
        result = await runner.run("Q", mode="both")
        assert len(result.rows) == 1
        assert result.rows[0]["__source__"] == "sentinel"


# ---------------------------------------------------------------------------
# no_defender flag
# ---------------------------------------------------------------------------

class TestNoDefender:
    @pytest.mark.asyncio
    async def test_no_defender_skips_fallback(self) -> None:
        runner = QueryRunner(
            sentinel_fn=_sentinel_fn([]),
            defender_fn=_defender_fn([{"x": 1}]),
        )
        result = await runner.run("Q", mode="fallback", no_defender=True)
        # Defender not called — sentinel empty without fallback
        assert result.backend == "sentinel"

    @pytest.mark.asyncio
    async def test_timespan_passed_to_sentinel(self) -> None:
        mock_s = _sentinel_fn([])
        runner = QueryRunner(sentinel_fn=mock_s, defender_fn=None)
        await runner.run("Q", timespan="PT12H", mode="sentinel")
        mock_s.assert_awaited_once_with("Q", "PT12H")
