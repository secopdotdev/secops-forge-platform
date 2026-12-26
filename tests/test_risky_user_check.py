"""Tests for investigations/risky-user-check.py.

Coverage targets (after migrating to GraphClient for pagination):
  - check_risky_users: when all_risky=True, returns all risky users even >100
    (fixed silent-truncation bug from old $top=100 fetch)
  - get_sentinel_signin_anomalies: 3-row table -> 3; empty tables list -> 0;
    table with no rows key -> 0; raise_for_status called
  - KQL injection guard: apostrophe in UPN is backslash-escaped in posted query
  - load_csv_column / write_results_csv: now in shared.io; tested in tests/test_io.py
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# ---------------------------------------------------------------------------
# Module loader — importlib required for hyphenated filename
# ---------------------------------------------------------------------------

def _import_module():
    script = (
        Path(__file__).resolve().parent.parent
        / "investigations"
        / "risky-user-check.py"
    )
    spec = importlib.util.spec_from_file_location("risky_user_check", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Helpers — mock client factory
# ---------------------------------------------------------------------------

def _make_get_client(json_data: dict) -> tuple[MagicMock, MagicMock]:
    """AsyncClient whose .get() coroutine returns a sync-json MagicMock response."""
    resp = MagicMock()
    resp.json.return_value = json_data
    resp.raise_for_status = MagicMock()
    client = MagicMock()
    client.get = AsyncMock(return_value=resp)
    return client, resp


def _make_sentinel_client(rows: list[dict]) -> MagicMock:
    """Fake SentinelClient whose run_kql coroutine returns a fixed row list."""
    sentinel = MagicMock()
    sentinel.run_kql = AsyncMock(return_value=rows)
    return sentinel


# ---------------------------------------------------------------------------
# get_sentinel_signin_anomalies — row counts via SentinelClient.run_kql
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_sentinel_signin_anomalies_returns_row_count():
    """Three rows returned by run_kql must return 3."""
    mod = _import_module()
    sentinel = _make_sentinel_client([{"a": 1}, {"a": 2}, {"a": 3}])

    result = await mod.get_sentinel_signin_anomalies(sentinel, "alice@c.com")

    assert result == 3


@pytest.mark.asyncio
async def test_sentinel_signin_anomalies_empty_rows_returns_zero():
    """No rows returned by run_kql -> 0."""
    mod = _import_module()
    sentinel = _make_sentinel_client([])

    result = await mod.get_sentinel_signin_anomalies(sentinel, "alice@c.com")

    assert result == 0


@pytest.mark.asyncio
async def test_sentinel_signin_anomalies_calls_run_kql_with_timespan_none():
    """run_kql must be called with timespan=None to preserve the old unbounded query
    (the old code sent no 'timespan' key at all; the precedent for
    threat-hunting/run-hunt.py's Sentinel leg)."""
    mod = _import_module()
    sentinel = _make_sentinel_client([])

    await mod.get_sentinel_signin_anomalies(sentinel, "alice@c.com")

    sentinel.run_kql.assert_called_once()
    _, kwargs = sentinel.run_kql.call_args
    assert kwargs.get("timespan") is None


@pytest.mark.asyncio
async def test_sentinel_signin_anomalies_workspace_id_not_passed_explicitly():
    """SentinelClient already owns its own workspace_id — the kql-only call must
    not need a workspace_id argument."""
    mod = _import_module()
    sentinel = _make_sentinel_client([])

    await mod.get_sentinel_signin_anomalies(sentinel, "alice@c.com")

    args, kwargs = sentinel.run_kql.call_args
    assert "workspace_id" not in kwargs
    assert len(args) == 1  # just the kql string


# ---------------------------------------------------------------------------
# KQL injection guard — apostrophe in UPN must be backslash-escaped
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_sentinel_signin_anomalies_kql_apostrophe_escaped():
    """UPN containing ' must be escaped to \\' in the KQL query string.

    Input:  al'ice@c.com
    Expect: the kql string passed to run_kql contains the literal two-char
            sequence \\' (backslash + apostrophe) and does NOT contain a bare
            unescaped apostrophe as part of the UPN.
    """
    mod = _import_module()
    sentinel = _make_sentinel_client([])

    await mod.get_sentinel_signin_anomalies(sentinel, "al'ice@c.com")

    posted_kql: str = sentinel.run_kql.call_args.args[0]
    # raw string so the backslash is a literal backslash character, not an escape sequence
    assert r"al\'ice" in posted_kql, (
        f"Expected escaped apostrophe r\"al\\'ice\" in query, got: {posted_kql!r}"
    )


@pytest.mark.asyncio
async def test_sentinel_signin_anomalies_clean_upn_no_backslash_injected():
    """A UPN without apostrophes must not gain any backslash in the query."""
    mod = _import_module()
    sentinel = _make_sentinel_client([])

    await mod.get_sentinel_signin_anomalies(sentinel, "alice@c.com")

    posted_kql: str = sentinel.run_kql.call_args.args[0]
    assert "alice@c.com" in posted_kql
    # no spurious escaping introduced for a clean UPN
    assert r"alice\@c" not in posted_kql


@pytest.mark.asyncio
async def test_sentinel_signin_anomalies_multiple_apostrophes_all_escaped():
    """Every apostrophe in the UPN must be escaped — not just the first one."""
    mod = _import_module()
    sentinel = _make_sentinel_client([])

    await mod.get_sentinel_signin_anomalies(sentinel, "o'mal'ley@c.com")

    posted_kql: str = sentinel.run_kql.call_args.args[0]
    # After escaping: o\'mal\'ley@c.com — no bare ' should remain in the UPN portion
    assert r"o\'mal\'ley" in posted_kql


# _load_csv_column and _write_results are now in shared.io.
# Tests for those functions live in tests/test_io.py.


# ---------------------------------------------------------------------------
# check_risky_users with GraphClient — >100 users pagination (TDD test)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_check_risky_users_all_risky_returns_more_than_100(monkeypatch):
    """REGRESSION: check_risky_users() with all_risky=True must return ALL
    risky users when GraphClient.list_risky_users() yields >100.

    The old get_all_risky_users() used $top=100 without pagination, silently
    losing users beyond 100. GraphClient.list_risky_users() fixes this by
    using paginate_graph() internally. Verify that when we have 150 users,
    all 150 are returned in the result rows.
    """
    mod = _import_module()

    fake_users = [
        {
            "id": f"user-{i:03d}",
            "userPrincipalName": f"user{i:03d}@c.com",
            "riskLevel": "medium" if i % 2 == 0 else "high",
            "riskState": "atRisk",
            "riskLastUpdatedDateTime": "2024-01-15T10:00:00Z",
        }
        for i in range(150)
    ]

    async def mock_list_risky_users(**kwargs):
        for user in fake_users:
            yield user

    mock_graph = MagicMock()
    mock_graph.list_risky_users = mock_list_risky_users

    result = await mod.check_risky_users(
        mock_graph,
        [],
        all_risky=True,
        cfg=MagicMock(),
    )

    assert len(result) == 150, f"Expected 150 rows, got {len(result)}"
    upns = [r["upn"] for r in result]
    assert "user000@c.com" in upns
    assert "user149@c.com" in upns


@pytest.mark.asyncio
async def test_check_risky_users_does_not_close_caller_owned_graph():
    """check_risky_users() does NOT close a caller-owned GraphClient.

    The caller (main() or AddonContext) owns the GraphClient lifecycle.
    check_risky_users() must not call __aexit__/__aclose() on it.
    If it did, it would close the caller's client prematurely (especially
    in addon context where the same client is shared across operations).
    """
    mod = _import_module()

    fake_users = [
        {"id": "u1", "userPrincipalName": "a@c.com", "riskLevel": "high",
         "riskState": "atRisk", "riskLastUpdatedDateTime": "2024-01-15T10:00:00Z"}
    ]

    async def mock_list_risky_users(**kwargs):
        for user in fake_users:
            yield user

    mock_graph = MagicMock()
    mock_graph.list_risky_users = mock_list_risky_users
    mock_graph.__aexit__ = AsyncMock()
    mock_graph.aclose = AsyncMock()

    result = await mod.check_risky_users(
        mock_graph,
        [],
        all_risky=True,
        cfg=MagicMock(),
    )

    assert len(result) == 1
    mock_graph.__aexit__.assert_not_called()
    mock_graph.aclose.assert_not_called()

