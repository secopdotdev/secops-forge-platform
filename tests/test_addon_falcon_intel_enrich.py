"""Tests for investigations/falcon_intel_enrich_addon.py AddonSpec wrapper.

Covers:
- addon is discovered by discover_addons("investigations")
- addon id, category, and params are correct
- run() with offline context (ctx.falcon=None) raises MissingCredentialsError
"""
import asyncio

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_falcon_intel_enrich_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    assert "falcon-intel-enrich" in addons
    spec = addons["falcon-intel-enrich"]
    assert spec.category == "investigation"
    param_names = {p.name for p in spec.params}
    assert {"value", "type"} <= param_names


def test_falcon_intel_enrich_addon_run_no_creds_raises_missing_credentials():
    from shared.addons.registry import discover_addons
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addons("investigations")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["falcon-intel-enrich"].run(ctx, value="1.2.3.4", type="ip"))


def test_live_run_calls_real_enrich_indicator_with_matching_signature():
    """Regression guard: exercises the REAL falcon-intel-enrich._enrich_indicator,
    not a mock. A prior merge left the wrapper resolving a raw FalconPy Intel
    service via ctx.falcon.service(Intel) and calling _enrich_indicator through
    run_in_executor, while the real function had become an async def taking the
    FalconClient wrapper itself (it calls falcon.call(Intel, ...) internally) —
    the mismatch produced an unawaited coroutine and an AttributeError. This test
    only fakes the FalconClient.call() network edge, never _enrich_indicator."""
    from shared.addons.registry import discover_addons

    calls = []

    class _FakeFalcon:
        async def call(self, service_class, method_name, **kwargs):
            calls.append((service_class, method_name, kwargs))
            return [{
                "indicator": "1.2.3.4", "malicious_confidence": "high",
                "malware_families": [], "actors": [], "kill_chains": [], "reports": [],
            }]

    class _Ctx:
        falcon = _FakeFalcon()

        def client(self, name, **kw):
            return self.falcon

    addons = {a.id: a for a in discover_addons("investigations")}
    result = asyncio.run(addons["falcon-intel-enrich"].run(_Ctx(), value="1.2.3.4", type="ip"))

    assert len(calls) == 1
    _svc, method_name, kwargs = calls[0]
    assert method_name == "query_indicator_entities"
    assert result and result[0]["ioc_value"] == "1.2.3.4"
    assert result[0]["malicious_confidence"] == "high"


def test_addon_run_defaults_equal_old_addon_defaults():
    """F2 (PRESERVE): the old addon defaulted value '' and type ''; with no value it returned []
    after the credential check. run() keeps value/type defaults empty."""
    import inspect
    import sys
    from shared.addons.registry import discover_addons

    addon = {a.id: a for a in discover_addons("investigations")}["falcon-intel-enrich"]
    mod = sys.modules[addon.run.__module__]._module
    params = inspect.signature(mod.run).parameters
    assert params["type"].default == ""
    assert not params["value"].default
