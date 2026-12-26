"""Tests for utilities/ioc_enrich_addon.py AddonSpec wrapper.

Covers:
- Addon registered in utilities package with correct id/category
- run() raises MissingCredentialsError when ctx.falcon is None (offline / no creds)
- token parsing, omitted-parameter defaults and min_confidence/apply_suggestion reach the script
"""
import asyncio

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_ioc_enrich_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("utilities")}
    assert "ioc-enrich" in addons
    assert addons["ioc-enrich"].category == "utility"


def test_ioc_enrich_addon_run_no_creds_raises_missing_credentials():
    from shared.addons.registry import discover_addons
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addons("utilities")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["ioc-enrich"].run(ctx, iocs=""))


def test_live_run_calls_real_enrich_indicator_with_matching_signature():
    """Regression guard: exercises the REAL (shared, re-exported from
    falcon-intel-enrich.py) _enrich_indicator, not a mock. A prior merge left the
    wrapper resolving a raw FalconPy Intel service via ctx.falcon.service(Intel)
    and calling _enrich_indicator through run_in_executor, while the real function
    had become an async def taking the FalconClient wrapper itself — the mismatch
    produced an unawaited coroutine, and `intel.malicious_confidence` then raised
    an unhandled AttributeError. This test only fakes the FalconClient.call()
    network edge, never _enrich_indicator itself."""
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

        def __init__(self):
            self.warnings = []
        class log:
            def warning(self, *a, **k):
                pass

    addons = {a.id: a for a in discover_addons("utilities")}
    result = asyncio.run(addons["ioc-enrich"].run(_Ctx(), iocs="ip:1.2.3.4"))

    assert len(calls) == 1
    assert calls[0][1] == "query_indicator_entities"
    assert result and result[0]["ioc_value"] == "1.2.3.4"
    assert result[0]["malicious_confidence"] == "high"


def _addon_and_module():
    import sys

    from shared.addons.registry import discover_addons

    addon = {a.id: a for a in discover_addons("utilities")}["ioc-enrich"]
    return addon, sys.modules[addon.run.__module__]._module


class _RecCtx:
    def __init__(self):
        import logging
        from unittest.mock import MagicMock

        self.falcon = object()
        self.log = MagicMock(spec=logging.Logger)

    def client(self, name, **kw):
        return self.falcon


def _patch_enrich(monkeypatch, module, table):
    from shared.result import IntelResultRow

    async def fake(falcon, value, ioc_type):
        return IntelResultRow.ok(ioc_value=value, ioc_type=ioc_type,
                                 malicious_confidence=table.get(value, ""))

    monkeypatch.setattr(module, "_enrich_indicator", fake)


def test_addon_parses_tokens_skips_bad_ones_with_a_warning_and_defaults_action(monkeypatch):
    addon, module = _addon_and_module()
    _patch_enrich(monkeypatch, module, {"1.2.3.4": "low", "evil.com": "low"})
    ctx = _RecCtx()
    rows = asyncio.run(addon.run(ctx, iocs=" ip:1.2.3.4 , nocolon,bogus:x, DOMAIN: evil.com ,,"))
    assert [(r["ioc_type"], r["ioc_value"], r["action"], r["expiration_days"]) for r in rows] == [
        ("ip", "1.2.3.4", "detect", ""), ("domain", "evil.com", "detect", "")]
    msgs = [c.args[0] % c.args[1:] for c in ctx.log.warning.call_args_list]
    assert msgs == ["ioc-enrich: skipping malformed IOC token 'nocolon'",
                    "ioc-enrich: unknown ioc_type 'bogus' — skipping"]


def test_addon_run_defaults_equal_old_addon_defaults(monkeypatch):
    """PRESERVE: omitted params behave as the old run(ctx, *, iocs="", apply_suggestion=False,
    min_confidence="") -- no filter, no promotion, empty list."""
    import inspect

    addon, module = _addon_and_module()
    params = inspect.signature(addon.run).parameters
    assert (params["iocs"].default, params["apply_suggestion"].default, params["min_confidence"].default) == ("", False, "")
    assert {p.name: p.default for p in addon.params}["min_confidence"] == ""
    _patch_enrich(monkeypatch, module, {"1.2.3.4": "high"})
    assert asyncio.run(addon.run(_RecCtx())) == []                       # nothing asked -> nothing returned
    rows = asyncio.run(addon.run(_RecCtx(), iocs="ip:1.2.3.4"))
    assert rows[0]["action"] == "detect" and rows[0]["suggested_action"] == "block"   # apply_suggestion off


def test_addon_forwards_min_confidence_and_apply_suggestion(monkeypatch):
    addon, module = _addon_and_module()
    _patch_enrich(monkeypatch, module, {"a.com": "high", "b.com": "low"})
    rows = asyncio.run(addon.run(_RecCtx(), iocs="domain:a.com,domain:b.com", apply_suggestion=True,
                                 min_confidence="medium"))
    assert [(r["ioc_value"], r["action"]) for r in rows] == [("a.com", "block")]


def test_addon_token_parser_splits_on_the_first_colon_only(monkeypatch):
    """`url:http://x:80/y` is type url, value http://x:80/y (not a malformed token)."""
    addon, module = _addon_and_module()
    _patch_enrich(monkeypatch, module, {})
    ctx = _RecCtx()
    rows = asyncio.run(addon.run(ctx, iocs="url:http://x:80/y"))
    assert [(r["ioc_type"], r["ioc_value"]) for r in rows] == [("url", "http://x:80/y")]
    ctx.log.warning.assert_not_called()
