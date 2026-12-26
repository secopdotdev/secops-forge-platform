"""Tests for investigations/falcon_identity_detections_addon.py AddonSpec wrapper.

Covers:
- addon is discovered by discover_addons("investigations")
- addon id, category, and params are correct
- run() with offline context (ctx.falcon=None) raises MissingCredentialsError
"""
import asyncio

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_falcon_identity_detections_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    assert "falcon-identity-detections" in addons
    spec = addons["falcon-identity-detections"]
    assert spec.category == "investigation"
    param_names = {p.name for p in spec.params}
    assert {"min_severity", "max_entities"} <= param_names


def test_falcon_identity_detections_addon_run_no_creds_raises_missing_credentials():
    from shared.addons.registry import discover_addons
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addons("investigations")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["falcon-identity-detections"].run(ctx))


def test_live_run_calls_real_collect_with_matching_signature():
    """Regression guard: exercises the REAL falcon-identity-detections.collect(),
    not a mock. A prior merge left the wrapper resolving a raw FalconPy
    IdentityProtection service via ctx.falcon.service(...) and calling collect()
    through run_in_executor, while the real function had become an async def
    taking the FalconClient wrapper itself (it calls falcon.call_raw(...)
    internally). This test only fakes the FalconClient.call_raw() network edge."""
    from shared.addons.registry import discover_addons

    calls = []

    from shared.platform.falcon import FalconClient

    class _FakeFalcon(FalconClient):
        async def call_raw(self, service_class, method, **kwargs):
            calls.append((service_class, method, kwargs))
            return {
                "data": {
                    "entities": {
                        "nodes": [{
                            "entityId": "e1",
                            "primaryDisplayName": "Jane Doe",
                            "riskScoreSeverity": "high",
                            "emailAddresses": ["jane@corp.example"],
                        }],
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            }

    class _Ctx:
        falcon = _FakeFalcon(None)

        def client(self, name, **kw):
            return self.falcon

    addons = {a.id: a for a in discover_addons("investigations")}
    result = asyncio.run(addons["falcon-identity-detections"].run(
        _Ctx(), min_severity="medium", max_entities=500,
    ))

    assert len(calls) == 1
    _svc, method, kwargs = calls[0]
    assert method == "graphql"
    assert result and result[0]["risk_level"] == "high"


def test_addon_run_defaults_equal_old_addon_defaults():
    """F2 (PRESERVE): the old addon defaulted min_severity 'medium', max_entities 500."""
    import sys
    from unittest.mock import AsyncMock
    from shared.addons.registry import discover_addons

    addon = {a.id: a for a in discover_addons("investigations")}["falcon-identity-detections"]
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
    (_f, min_sev, max_ent), _ = seen.call_args
    assert (min_sev, max_ent) == ("medium", 500)
