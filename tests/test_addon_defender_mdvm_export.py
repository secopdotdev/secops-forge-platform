"""Tests for kpi-reporting/defender_mdvm_export_addon.py AddonSpec wrapper.

Covers:
- Addon registered in kpi_reporting_addons with correct id and category
- run() raises MissingCredentialsError when ctx.defender is None (offline / no creds)
"""
import asyncio
from unittest.mock import create_autospec

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.platform.defender import DefenderClient


def test_defender_mdvm_export_addon_registered():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    assert "defender-mdvm-export" in addons
    assert addons["defender-mdvm-export"].category == "kpi"


def test_defender_mdvm_export_addon_run_no_creds_raises_missing_credentials():
    from shared.addons.registry import discover_addon_tree
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["defender-mdvm-export"].run(ctx))


def test_defender_mdvm_export_addon_run_uses_defender_client(monkeypatch):
    """Credentialed-branch regression guard: collect(defender_client: DefenderClient,
    severity, no_host_join) drives 4 endpoints (paginate x3, get x1) directly on the
    client. Builds ctx.defender as a create_autospec(DefenderClient), fakes those
    methods, and asserts run() returns the real host-joined row — never patches
    _module.collect itself."""
    from shared.addons.registry import discover_addon_tree
    from unittest.mock import AsyncMock, MagicMock

    mock_defender = create_autospec(DefenderClient, instance=True)

    async def _fake_paginate(path, *, select=None, odata_filter=None, max_pages=2000):
        if path == "/machines":
            return [{"id": "dev-1", "computerDnsName": "host1.corp.com"}]
        if path == "/vulnerabilities":
            return [{"id": "CVE-2024-0001", "cvssV3": "9.8", "severity": "Critical"}]
        if path == "/vulnerabilities/machinesVulnerabilities":
            return [{"machineId": "dev-1", "cveId": "CVE-2024-0001", "severity": "Critical"}]
        return []

    mock_defender.paginate.side_effect = _fake_paginate

    fake_score_resp = MagicMock()
    fake_score_resp.raise_for_status = MagicMock()
    fake_score_resp.json.return_value = {"score": "42"}
    mock_defender.get = AsyncMock(return_value=fake_score_resp)
    monkeypatch.setattr(DefenderClient, "from_app", lambda cfg, app, **kw: mock_defender)

    class _Ctx:
        defender = mock_defender
        cfg = load_config()
        log = __import__("logging").getLogger("test")

        def client(self, name, **kw):
            return self.defender

    addons = {a.id: a for a in discover_addon_tree()}
    result = asyncio.run(addons["defender-mdvm-export"].run(_Ctx(), severity="all", no_host_join=False))

    assert result
    row = result[0]
    assert row["cve_id"] == "CVE-2024-0001"
    assert row["device_id"] == "dev-1"
    assert row["exposure_score"] == "42"


def test_addon_run_defaults_equal_old_addon_defaults(monkeypatch):
    """F2 (PRESERVE): the old addon defaulted severity 'all', no_host_join False."""
    import sys
    from unittest.mock import AsyncMock
    from shared.addons.registry import discover_addon_tree

    addon = {a.id: a for a in discover_addon_tree()}["defender-mdvm-export"]
    mod = sys.modules[addon.run.__module__]._module
    seen = AsyncMock(return_value=[])
    scoped = AsyncMock()
    monkeypatch.setattr(DefenderClient, "from_app", lambda cfg, app, **kw: scoped)
    monkeypatch.setattr(mod, "collect", seen)

    class _Ctx:
        cfg = load_config()

        def client(self, name, **kw):
            return create_autospec(DefenderClient, instance=True)

    asyncio.run(addon.run(_Ctx()))
    (_c, severity, no_join), _ = seen.call_args
    assert (severity, no_join) == ("all", False)
