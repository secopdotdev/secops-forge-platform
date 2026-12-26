"""Bridge addon uses controlled output and returns manifest rows."""
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest


@pytest.mark.asyncio
async def test_bridge_addon_returns_rows_with_run_id(tmp_path, monkeypatch):
    from utilities.sentinel_analytics_bridge_addon import run
    monkeypatch.chdir(tmp_path)
    for key, value in {"AZURE_SUBSCRIPTION_ID": "sub", "SENTINEL_RESOURCE_GROUP": "rg",
                       "SENTINEL_WORKSPACE_NAME": "ws"}.items():
        monkeypatch.setenv(key, value)

    class Arm:
        async def paginate(self, path, *, params=None):
            yield {"name": "00000000-0000-0000-0000-000000000001", "kind": "Fusion",
                   "properties": {"displayName": "No query"}}

    rows = await run(SimpleNamespace(sentinel_arm=Arm(), log=logging.getLogger(__name__)))
    assert len(rows) == 1
    assert rows[0]["status"] == "skipped_no_query"
    assert rows[0]["run_id"]
    assert (tmp_path / "outputs" / "sentinel-xdr" / rows[0]["run_id"] / "manifest.json").is_file()


@pytest.mark.asyncio
async def test_bridge_addon_validation_uses_context_ro_graph_and_tenant(tmp_path, monkeypatch):
    from utilities.sentinel_analytics_bridge_addon import ADDON, run
    monkeypatch.chdir(tmp_path)
    for key, value in {"AZURE_SUBSCRIPTION_ID": "sub", "SENTINEL_RESOURCE_GROUP": "rg",
                       "SENTINEL_WORKSPACE_NAME": "ws"}.items():
        monkeypatch.setenv(key, value)

    class Arm:
        async def paginate(self, path, *, params=None):
            yield {"name": "00000000-0000-0000-0000-000000000001", "kind": "Scheduled",
                   "properties": {"displayName": "Rule", "query": "DeviceEvents | take 0"}}

    graph = SimpleNamespace(run_hunting_query_with_schema=AsyncMock(return_value={
        "schema": [{"name": "Timestamp"}, {"name": "DeviceId"}], "results": []}))
    ctx = SimpleNamespace(sentinel_arm=Arm(), graph=graph, log=logging.getLogger(__name__),
                          tenant_id=lambda: "tenant-a", client=lambda name: graph)
    rows = await run(ctx, validate_target=True)
    assert ADDON.params[0].name == "validate_target"
    assert ADDON.params[0].type == "bool"
    assert rows[0]["target_validation"]["tenant_id"] == "tenant-a"
    graph.run_hunting_query_with_schema.assert_awaited_once()
