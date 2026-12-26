"""Tests for investigations/risky_user_check_addon.py AddonSpec wrapper.

Covers:
- addon is discovered by discover_addons("investigations")
- addon id, category, and params are correct
- run() with offline context (ctx.graph=None) returns a non-None value without raising
"""
import asyncio

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_risky_user_check_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    assert "risky-user-check" in addons
    spec = addons["risky-user-check"]
    assert spec.category == "investigation"
    param_names = {p.name for p in spec.params}
    assert {"upns", "all_risky", "include_sentinel"} <= param_names


def test_risky_user_check_addon_run_no_creds_returns_empty():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    result = asyncio.run(addons["risky-user-check"].run(ctx, upns="", all_risky=False,
                                                          include_sentinel=False))
    assert result is not None  # exact shape depends on the script's existing return type


def test_risky_user_check_addon_with_graph_client():
    """Integration test: wrapper calls check_risky_users with a real GraphClient mock,
    verifying the signature change from MSAL app to GraphClient instance works."""
    from unittest.mock import AsyncMock, MagicMock, create_autospec
    from shared.platform.graph import GraphClient

    # Create a GraphClient autospec with list_risky_users yielding test data
    mock_graph = create_autospec(GraphClient, instance=True)

    test_users = [
        {"id": f"user-{i:03d}", "userPrincipalName": f"user{i}@c.com",
         "riskLevel": "high", "riskState": "atRisk", "riskLastUpdatedDateTime": "2024-01-15T10:00:00Z"}
        for i in range(5)
    ]

    async def mock_list_risky_users(**kwargs):
        for user in test_users:
            yield user

    mock_graph.list_risky_users = mock_list_risky_users
    mock_graph.__aenter__ = AsyncMock(return_value=mock_graph)
    mock_graph.__aexit__ = AsyncMock(return_value=None)

    # Create mock context with the GraphClient
    ctx = MagicMock()
    ctx.graph = mock_graph
    ctx.sentinel = None

    cfg = load_config()

    # Import the addon and call it
    from shared.addons.registry import discover_addons
    addons = {a.id: a for a in discover_addons("investigations")}

    result = asyncio.run(
        addons["risky-user-check"].run(ctx, upns="", all_risky=True, include_sentinel=False)
    )

    # Verify we got results
    assert len(result) == 5, f"Expected 5 rows from 5 test users, got {len(result)}"
    assert result[0]["upn"] == "user0@c.com"
    assert result[4]["upn"] == "user4@c.com"
