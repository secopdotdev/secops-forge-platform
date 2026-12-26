"""Tests for utilities/kql_translate_addon.py AddonSpec wrapper.

Covers:
- Addon registered in utilities package with correct id
- run() with a valid query returns non-None (offline, no network)
- run() with empty query returns None gracefully
"""
import asyncio

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_kql_translate_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("utilities")}
    assert "kql-translate" in addons
    assert addons["kql-translate"].tier == "ro"


def test_kql_translate_addon_run_offline_works():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("utilities")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    result = asyncio.run(
        addons["kql-translate"].run(ctx, frm="sentinel", to="xdr", query="SecurityEvent | limit 10")
    )
    assert result is not None
    assert isinstance(result, list) and len(result) == 1
    assert "text" in result[0]
    assert "verdict" in result[0]


def test_kql_translate_addon_run_empty_query_returns_none():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("utilities")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    result = asyncio.run(addons["kql-translate"].run(ctx, frm="sentinel", to="xdr", query=""))
    assert result is None
