"""Tests for kpi-reporting/falcon_spotlight_export_addon.py AddonSpec wrapper.

Covers:
- Addon registered in kpi_reporting_addons with correct id and category
- run() raises MissingCredentialsError when ctx.falcon is None (offline / no creds)
"""
import asyncio

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_falcon_spotlight_export_addon_registered():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    assert "falcon-spotlight-export" in addons
    assert addons["falcon-spotlight-export"].category == "kpi"


def test_falcon_spotlight_export_addon_run_no_creds_raises_missing_credentials():
    from shared.addons.registry import discover_addon_tree
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["falcon-spotlight-export"].run(ctx))


def test_live_run_calls_real_collect_rows_with_matching_signature():
    """Regression guard: exercises the REAL falcon-spotlight-export.collect_rows(),
    not a mock. A prior merge dropped build_falcon_spotlight() entirely from the
    script (it was replaced by ctx.falcon being an already-authenticated
    FalconClient) while the wrapper still called it via run_in_executor — an
    AttributeError silently swallowed by the wrapper's `except Exception: return []`,
    so exports silently returned zero rows. This test only fakes the
    FalconClient.call_raw() network edge, never collect_rows/build_fql."""
    from shared.addons.registry import discover_addon_tree

    calls = []

    from shared.platform.falcon import FalconClient

    class _FakeFalcon(FalconClient):
        async def call_raw(self, service_class, method, **kwargs):
            calls.append((service_class, method, kwargs))
            if method == "query_vulnerabilities":
                return {"resources": ["v1"], "meta": {"pagination": {"total": 1, "after": None}}}
            assert method == "get_vulnerabilities"
            return {"resources": [{
                "host_info": {"hostname": "ws-1"},
                "cve": {"id": "CVE-2026-0001", "severity": "critical", "base_score": 9.8},
                "apps": [{"product_name_version": "OpenSSL 3.0"}],
                "aid": "device-a",
            }]}

    class _Ctx:
        falcon = _FakeFalcon(None)

        def client(self, name, **kw):
            return self.falcon

        class log:
            @staticmethod
            def error(*a, **k):
                raise AssertionError(f"unexpected error log: {a} {k}")

    addons = {a.id: a for a in discover_addon_tree()}
    result = asyncio.run(addons["falcon-spotlight-export"].run(
        _Ctx(), severity="all", since_days=30,
    ))

    assert {c[1] for c in calls} == {"query_vulnerabilities", "get_vulnerabilities"}
    assert result and result[0]["cve_id"] == "CVE-2026-0001"
    assert result[0]["hostname"] == "ws-1"


def test_addon_run_defaults_equal_old_addon_defaults():
    """F2 (PRESERVE): omitted params fall back to run()'s defaults (validate_params drops blanks);
    the old addon's defaults were severity 'all', since_days 30."""
    import sys
    from unittest.mock import AsyncMock
    from shared.addons.registry import discover_addon_tree

    addon = {a.id: a for a in discover_addon_tree()}["falcon-spotlight-export"]
    mod = sys.modules[addon.run.__module__]._module
    seen = AsyncMock(return_value=[])
    sentinel = object()

    class _Ctx:
        def client(self, name, **kw):
            return sentinel

    orig = mod.collect_rows
    mod.collect_rows = seen
    try:
        asyncio.run(addon.run(_Ctx()))
    finally:
        mod.collect_rows = orig
    (client, fql, limit, dry), _ = seen.call_args
    assert client is sentinel and (limit, dry) == (400, False)
    assert fql.startswith("status:!'closed'+created_timestamp:>'") and "cve.severity" not in fql
    import re
    from datetime import datetime, timedelta, timezone
    since = datetime.strptime(re.search(r"created_timestamp:>'([^']+)'", fql).group(1), "%Y-%m-%dT%H:%M:%SZ")
    age = datetime.now(timezone.utc).replace(tzinfo=None) - since
    assert timedelta(days=30) - timedelta(minutes=1) < age < timedelta(days=30) + timedelta(minutes=1)
