"""End-to-end: the entire notebook call-path runs offline with no credentials."""
import asyncio

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.hunt import (HuntContext, HUNTS, smart_search,
                         normalize_results, first_last_seen, render_timeline,
                         expand_from_results, render_artifact_tables)


@pytest.mark.asyncio
async def test_full_path_offline_no_creds():
    cfg = load_config()
    ctx = HuntContext.from_globals(upn="analyst@example.com", lookback_days=7)
    actx = await AddonContext.from_env(cfg, env={}, hunt_ctx=ctx)
    assert (actx.falcon, actx.defender, actx.sentinel) == (None, None, None)
    results = {}
    for h in HUNTS:
        assert (await h(actx, results=results)).empty
    await smart_search(actx, results=results)
    assert normalize_results(results).empty and first_last_seen(results) is None
    assert hasattr(render_timeline(results), "data")
    expand_from_results(results, ctx)
    render_artifact_tables(results)


def test_hunt_session_is_gone():
    import importlib.util
    assert importlib.util.find_spec("shared.hunt.session") is None
    assert importlib.util.find_spec("shared.hunt.clients") is None


def test_star_import_exposes_public_api():
    import shared.hunt as h
    for name in ("HuntContext", "print_availability", "HUNTS", "smart_search",
                 "normalize_results", "render_artifact_tables"):
        assert name in h.__all__
        assert hasattr(h, name)


def test_addon_context_offline_is_network_free():
    """AddonContext.from_env(env={}) builds an all-None-client context with no network."""
    from shared.addons.context import AddonContext

    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    assert ctx.graph is None
    assert ctx.defender is None
    assert ctx.sentinel is None
    assert ctx.arm is None
    assert ctx.falcon is None
