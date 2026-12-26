"""Shared Sentinel analytics export contracts."""
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from shared.sentinel_xdr.export import export_rules, fetch_rules, select_rules


def rules():
    return [
        {"name": "a", "kind": "Scheduled", "properties": {"alertRuleTemplateName": None, "query": "A | take 1"}},
        {"name": "b", "kind": "Scheduled", "properties": {"alertRuleTemplateName": "template", "query": "B | take 1"}},
        {"name": "c", "kind": "Fusion", "properties": {"alertRuleTemplateName": None}},
        {"name": "d", "kind": "Fusion", "properties": {"alertRuleTemplateName": "template"}},
    ]


def test_export_scope_includes_every_custom_kind():
    assert [r["name"] for r in select_rules(rules(), "custom")] == ["a", "c"]
    assert [r["name"] for r in select_rules(rules(), "all")] == ["a", "b", "c", "d"]
    with pytest.raises(ValueError):
        select_rules(rules(), "all", include_diverged=True)
    with pytest.raises(ValueError):
        select_rules(rules(), "unknown")


class FakeArm:
    def __init__(self, items):
        self.items = items
        self.calls = []
        self.get = AsyncMock()

    async def paginate(self, path, *, params):
        self.calls.append((path, params))
        for item in reversed(self.items):
            yield item


@pytest.mark.asyncio
async def test_fetch_rules_uses_arm_path_version_and_sorts():
    arm = FakeArm(rules())
    got = await fetch_rules(arm, "sub", "rg", "ws")
    assert [r["name"] for r in got] == ["a", "b", "c", "d"]
    assert arm.calls == [(
        "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws/providers/Microsoft.SecurityInsights/alertRules",
        {"api-version": "2025-09-01"},
    )]


@pytest.mark.asyncio
async def test_export_all_writes_four_envelopes_and_manifest(tmp_path: Path):
    arm = FakeArm(rules())
    result = await export_rules(arm, "sub", "rg", "ws", tmp_path, scope="all")
    assert result["count"] == 4
    assert len(result["entries"]) == 4
    assert sorted(p.name for p in tmp_path.glob("*.json")) == ["_manifest.json", "a.json", "b.json", "c.json", "d.json"]
    assert [r["name"] for r in json.loads((tmp_path / "_manifest.json").read_text())["rules"]] == ["a", "b", "c", "d"]
    assert json.loads((tmp_path / "c.json").read_text())["resources"][0]["kind"] == "Fusion"


@pytest.mark.asyncio
async def test_diverged_template_uses_arm_get_and_missing_template_counts(tmp_path: Path):
    arm = FakeArm(rules())
    response = MagicMock()
    response.status_code = 404
    arm.get.return_value = response
    result = await export_rules(arm, "sub", "rg", "ws", tmp_path, include_diverged=True)
    assert result["count"] == 4
    assert arm.get.await_count == 2
    assert arm.get.await_args.kwargs["params"] == {"api-version": "2025-09-01"}


def test_cli_help_does_not_load_credentials():
    import subprocess
    import sys
    result = subprocess.run(
        [sys.executable, "utilities/sentinel-analytics-export.py", "--help"],
        capture_output=True, text=True, env={"PYTHONPATH": str(Path(__file__).resolve().parents[1])}, check=False,
    )
    assert result.returncode == 0
    assert "--scope {custom,all}" in result.stdout


@pytest.mark.asyncio
async def test_addon_uses_injected_sentinel_arm_for_all_scope(monkeypatch):
    import logging
    from types import SimpleNamespace
    from utilities.sentinel_analytics_export_addon import run
    arm = FakeArm(rules())
    ctx = SimpleNamespace(sentinel_arm=arm, arm=None, log=logging.getLogger(__name__))
    for key, value in {"AZURE_SUBSCRIPTION_ID": "sub", "SENTINEL_RESOURCE_GROUP": "rg", "SENTINEL_WORKSPACE_NAME": "ws"}.items():
        monkeypatch.setenv(key, value)
    entries = await run(ctx, scope="all")
    assert [entry["name"] for entry in entries] == ["a", "b", "c", "d"]
    assert arm.calls
