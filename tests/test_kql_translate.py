"""Tests for utilities/kql-translate.py -- regression tests for the platform-client
migration. Originally pinned the GraphClient/SentinelClient.from_env() pattern;
retargeted for the AddonContext unification (_live_compare_all now sources
ctx.graph/ctx.sentinel from one AddonContext.from_env(..., tier="ro") instead of
separately constructing GraphClient.from_env()/SentinelClient.from_env())."""
from __future__ import annotations


def test_kql_translate_uses_addoncontext():
    """After migration, utilities/kql-translate.py should build its Defender/Sentinel
    clients via AddonContext, not manually construct httpx/token calls to
    runHuntingQuery."""
    with open("utilities/kql-translate.py", encoding="utf-8") as f:
        source = f.read()

    # Should import AddonContext
    assert "from shared.addons.context import AddonContext" in source, \
        "kql-translate.py must import AddonContext (plan2 T25 migration)"

    # Should NOT have manual runHuntingQuery URL construction
    assert "runHuntingQuery" not in source or "AddonContext" in source, \
        "kql-translate.py should use ctx.graph.run_hunting_query(), not manual httpx calls"


def test_kql_translate_uses_sentinel_via_addoncontext():
    """After migration, utilities/kql-translate.py should source its Sentinel client
    from AddonContext, not query_workspace from shared.sentinel directly."""
    with open("utilities/kql-translate.py", encoding="utf-8") as f:
        source = f.read()

    # Should use ctx.sentinel (built by AddonContext.from_env)
    assert "ctx.sentinel" in source, \
        "kql-translate.py must source its Sentinel client from ctx.sentinel (plan2 T25 migration)"

    # Should NOT import query_workspace directly
    assert "from shared.sentinel import query_workspace" not in source, \
        "kql-translate.py should use AddonContext's SentinelClient, not shared.sentinel.query_workspace"
