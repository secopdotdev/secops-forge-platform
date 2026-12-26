"""Tests for utilities/sentinel_analytics_export_addon.py AddonSpec wrapper.

Covers:
- Addon registered in utilities package with correct id
- run() returns [] gracefully when ctx.arm is None (offline / no creds)
"""
import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import create_autospec

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.platform.arm import ArmClient


def test_sentinel_analytics_export_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("utilities")}
    assert "sentinel-analytics-export" in addons
    assert addons["sentinel-analytics-export"].tier == "ro"


def test_sentinel_analytics_export_addon_run_offline_returns_empty():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("utilities")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    # ctx.arm is None — offline guard should return [] without raising
    result = asyncio.run(addons["sentinel-analytics-export"].run(ctx))
    assert result == []


class FakeArm:
    def __init__(self, rules):
        self.rules = rules
        self.paths = []

    async def paginate(self, path, *, params):
        self.paths.append((path, params))
        for rule in self.rules:
            yield rule


@pytest.mark.asyncio
async def test_sentinel_analytics_export_addon_supports_custom_and_all_scopes(monkeypatch):
    from utilities.sentinel_analytics_export_addon import ADDON, run

    source_rules = [
        {"name": "custom-scheduled", "kind": "Scheduled", "properties": {"alertRuleTemplateName": None, "query": "SigninLogs | take 1"}},
        {"name": "template-scheduled", "kind": "Scheduled", "properties": {"alertRuleTemplateName": "template", "query": "SecurityEvent | take 1"}},
        {"name": "custom-fusion", "kind": "Fusion", "properties": {"alertRuleTemplateName": None}},
        {"name": "template-fusion", "kind": "Fusion", "properties": {"alertRuleTemplateName": "fusion-template"}},
    ]
    for key, value in {
        "AZURE_SUBSCRIPTION_ID": "sub",
        "SENTINEL_RESOURCE_GROUP": "rg",
        "SENTINEL_WORKSPACE_NAME": "ws",
    }.items():
        monkeypatch.setenv(key, value)

    arm = FakeArm(source_rules)
    ctx = SimpleNamespace(sentinel_arm=arm, log=logging.getLogger(__name__))
    custom_rows = await run(ctx)
    all_rows = await run(ctx, scope="all")

    assert [row["name"] for row in custom_rows] == ["custom-fusion", "custom-scheduled"]
    assert [row["name"] for row in all_rows] == [
        "custom-fusion", "custom-scheduled", "template-fusion", "template-scheduled"
    ]
    assert all_rows[0]["kql_table_refs"] == []
    scope_param = next(param for param in ADDON.params if param.name == "scope")
    assert scope_param.type == "enum"
    assert scope_param.choices == ("custom", "all")
    assert arm.paths and all(params == {"api-version": "2025-09-01"} for _, params in arm.paths)


def test_sentinel_analytics_export_addon_run_uses_arm_client(monkeypatch):
    """Credentialed-branch regression guard: list_alert_rules(arm_client: ArmClient, ...)
    calls arm_client.paginate(...). Builds ctx.arm as a create_autospec(ArmClient) with
    .paginate faked to yield a canned custom rule and asserts run() returns the real
    manifest entry — never patches _module.list_alert_rules itself."""
    from shared.addons.registry import discover_addons

    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "sub-1")
    monkeypatch.setenv("SENTINEL_RESOURCE_GROUP", "rg-1")
    monkeypatch.setenv("SENTINEL_WORKSPACE_NAME", "ws-1")

    async def _fake_paginate(path, *, params=None):
        yield {
            "name": "custom-rule-1",
            "kind": "Scheduled",
            "properties": {
                "displayName": "Suspicious sign-in",
                "enabled": True,
                "query": "SigninLogs | where RiskLevel == 'high'",
            },
        }

    mock_arm = create_autospec(ArmClient, instance=True)
    mock_arm.paginate = _fake_paginate

    class _Ctx:
        sentinel_arm = mock_arm
        log = __import__("logging").getLogger("test")

    addons = {a.id: a for a in discover_addons("utilities")}
    result = asyncio.run(addons["sentinel-analytics-export"].run(_Ctx()))

    assert result
    assert result[0]["name"] == "custom-rule-1"


def _load_export_script():
    import importlib.util
    from pathlib import Path

    script = Path(__file__).resolve().parent.parent / "utilities" / "sentinel-analytics-export.py"
    spec = importlib.util.spec_from_file_location("sentinel_analytics_export_pagination", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.asyncio
async def test_export_path_refuses_foreign_host_next_link(tmp_path):
    """The CLI export path pages through ArmClient.paginate: a nextLink pointing at another
    host raises PaginationError, and the bearer token is never sent to that host."""
    import httpx
    from unittest.mock import AsyncMock, patch

    from shared.config import AppConfig
    from shared.pagination import PaginationError

    script = _load_export_script()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={
            "value": [{"name": "custom-1", "kind": "Scheduled", "properties": {"alertRuleTemplateName": None}}],
            "nextLink": "https://evil.example/steal",
        })

    arm = ArmClient(AppConfig())
    arm._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with patch.object(arm, "_token", new=AsyncMock(return_value="tok")):
        with pytest.raises(PaginationError, match="origin"):
            await script.run_export(arm, "sub", "rg", "ws", tmp_path)
    assert seen and all(r.url.host == "management.azure.com" for r in seen)
    assert not list(tmp_path.glob("*.json"))
