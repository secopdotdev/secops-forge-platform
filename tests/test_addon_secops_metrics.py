"""Tests for kpi-reporting/secops_metrics_addon.py AddonSpec wrapper.

Covers:
- Addon registered in kpi_reporting_addons with correct id and category
- run() returns non-None (empty list) when all clients are None (offline / no creds)
"""
import asyncio

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_secops_metrics_addon_registered():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    assert "secops-metrics" in addons
    assert addons["secops-metrics"].category == "kpi"


def test_secops_metrics_addon_run_no_creds_returns_empty():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    # All clients should be None with empty env
    assert ctx.sentinel is None
    assert ctx.defender is None
    assert ctx.falcon is None
    result = asyncio.run(addons["secops-metrics"].run(ctx))
    assert result is not None
    assert result == []
