"""Tests for investigations/defender_identity_alerts_addon.py AddonSpec wrapper.

Covers:
- addon is discovered by discover_addons("investigations")
- addon id, category, and params are correct
- run() with offline context (ctx.graph=None) raises MissingCredentialsError
"""
import asyncio
from unittest.mock import create_autospec

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.platform.graph import GraphClient


def test_defender_identity_alerts_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    assert "defender-identity-alerts" in addons
    spec = addons["defender-identity-alerts"]
    assert spec.category == "investigation"
    param_names = {p.name for p in spec.params}
    assert {"hours", "severity", "upn"} <= param_names


def test_defender_identity_alerts_addon_run_no_creds_raises_missing_credentials():
    from shared.addons.registry import discover_addons
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addons("investigations")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["defender-identity-alerts"].run(ctx))


def test_defender_identity_alerts_addon_run_uses_graph_client():
    """Credentialed-branch regression guard: collect(graph_client: GraphClient, ...)
    (investigations/defender-identity-alerts.py) takes a GraphClient, not a
    DefenderClient. A wrapper feeding it ctx.defender would fail against a real
    GraphClient.paginate contract (different base URL/scope). Builds ctx.graph as a
    create_autospec(GraphClient) with .paginate faked and asserts run() returns the
    real mapped row — never patches _module.collect itself."""
    from shared.addons.registry import discover_addons

    async def _fake_paginate(path, *, params=None, extra_headers=None):
        assert path == "/security/alerts_v2"
        yield {
            "id": "mdi-alert-1",
            "title": "Impossible travel",
            "category": "InitialAccess",
            "severity": "high",
            "createdDateTime": "2024-01-01T00:00:00Z",
            "lastUpdateDateTime": "2024-01-01T00:05:00Z",
            "evidence": [{"userAccount": {"userPrincipalName": "Bob@Example.com"}}],
        }

    mock_graph = create_autospec(GraphClient, instance=True)
    mock_graph.paginate = _fake_paginate

    from shared.addons.registry import discover_addons
    addons = {a.id: a for a in discover_addons("investigations")}

    class _Ctx:
        graph = mock_graph

        def client(self, name, **kw):
            return self.graph

    result = asyncio.run(addons["defender-identity-alerts"].run(_Ctx(), hours=24, severity="high"))

    assert result
    assert result[0]["upn"] == "bob@example.com"
    assert result[0]["risk_level"] == "high"
    assert result[0]["entity_id"] == "mdi-alert-1"


def test_addon_run_defaults_equal_old_addon_defaults():
    """F2 (PRESERVE): the old addon defaulted hours 24, severity 'medium', upn ''."""
    import sys
    from unittest.mock import AsyncMock
    from shared.addons.registry import discover_addons

    addon = {a.id: a for a in discover_addons("investigations")}["defender-identity-alerts"]
    mod = sys.modules[addon.run.__module__]._module
    seen = AsyncMock(return_value=[])

    class _Ctx:
        def client(self, name, **kw):
            return object()

    orig = mod.collect
    mod.collect = seen
    try:
        asyncio.run(addon.run(_Ctx()))
    finally:
        mod.collect = orig
    (_g, flt), _ = seen.call_args
    assert "severity eq 'medium'" in flt and "userPrincipalName" not in flt
    import re
    from datetime import datetime, timedelta, timezone
    since = datetime.strptime(re.search(r"createdDateTime ge (\S+)", flt).group(1), "%Y-%m-%dT%H:%M:%SZ")
    age = datetime.now(timezone.utc).replace(tzinfo=None) - since
    assert timedelta(hours=24) - timedelta(minutes=1) < age < timedelta(hours=24) + timedelta(minutes=1)
