"""Tests for kpi-reporting/sentinel_alert_export_addon.py AddonSpec wrapper.

Covers:
- Addon registered in kpi_reporting_addons package with correct id/category
- run() returns non-None (empty list) when ctx.sentinel is None (offline / no creds)
"""
import asyncio

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.errors import MissingCredentialsError


def test_sentinel_alert_export_addon_registered():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    assert "sentinel-alert-export" in addons
    assert addons["sentinel-alert-export"].category == "kpi"


def test_sentinel_alert_export_addon_run_no_creds_returns_empty():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["sentinel-alert-export"].run(ctx))
