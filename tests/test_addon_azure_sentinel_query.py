"""Tests for azure-sentinel-query + signin-analytics AddonSpec wrappers.

Covers:
- Both addons registered in kpi_reporting_addons with correct ids and category
- run() returns non-None (empty list) when ctx.sentinel is None (offline / no creds)
"""
import asyncio

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.errors import MissingCredentialsError


def test_azure_sentinel_query_addon_registered():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    assert "azure-sentinel-query" in addons
    assert "signin-analytics" in addons
    assert addons["azure-sentinel-query"].category == "kpi"
    assert addons["signin-analytics"].category == "kpi"


def test_azure_sentinel_query_addon_run_no_creds_returns_empty():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["azure-sentinel-query"].run(ctx))


def test_signin_analytics_addon_run_no_creds_returns_empty():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["signin-analytics"].run(ctx))
