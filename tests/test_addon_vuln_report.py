"""Tests for investigations/vuln_report_addon.py AddonSpec wrapper.

Covers:
- addon is discovered by discover_addons("investigations")
- addon id, category, and params are correct
- run() with offline context (ctx.falcon=None, ctx.defender=None) raises MissingCredentialsError (no silent [])
- run() shapes the script's (spotlight, mdvm) pair into report rows; query failures propagate
- the addon's omitted-parameter defaults equal the old addon's (severity "all", top 25)
"""
import asyncio

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config


def test_vuln_report_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    assert "vuln-report" in addons
    spec = addons["vuln-report"]
    assert spec.category == "investigation"
    param_names = {p.name for p in spec.params}
    assert {"severity", "top"} <= param_names


def test_vuln_report_addon_run_no_creds_raises_missing_credentials():
    from shared.addons.registry import discover_addons
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addons("investigations")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["vuln-report"].run(ctx))


def _spot_row(host, cve, sev, cvss):
    return {"hostname": host, "platform": "crowdstrike", "cve_id": cve, "severity": sev,
            "cvss": cvss, "product": "", "device_id": "", "exposure_score": ""}


def _mdvm_row(host, cve, sev, cvss):
    return {"hostname": host, "platform": "defender", "cve_id": cve, "severity": sev,
            "cvss": cvss, "product": "", "device_id": "", "exposure_score": "7"}


def _addon():
    from shared.addons.registry import discover_addons

    return {a.id: a for a in discover_addons("investigations")}["vuln-report"]


def test_vuln_report_addon_run_shapes_script_pair_into_report_rows(monkeypatch):
    """The addon awaits the SCRIPT's run(ctx, severity) and returns _report's union rows."""
    import sys

    addon = _addon()
    module = sys.modules[addon.run.__module__]._module
    seen = []

    async def fake_run(ctx, severity):
        seen.append((ctx, severity))
        return ([_spot_row("web01", "CVE-1", "high", "8.1"), _spot_row("lo", "CVE-9", "low", "2.0")],
                [_mdvm_row("web01", "CVE-2", "critical", "9.8")])

    monkeypatch.setattr(module, "run", fake_run)
    ctx = object()
    rows = asyncio.run(addon.run(ctx, severity="high-crit", top=3))
    assert seen == [(ctx, "high-crit")]
    assert sorted(r["cve_id"] for r in rows) == ["CVE-1", "CVE-2"]   # high-crit filter applied
    assert {r["platforms"] for r in rows} == {"cs+def"}
    assert rows[0]["status"] == "ok" and "timestamp_utc" in rows[0]


def test_vuln_report_addon_run_does_not_swallow_failures(monkeypatch):
    """The old addon turned any live-path exception into an empty report; failures propagate."""
    import sys

    addon = _addon()
    module = sys.modules[addon.run.__module__]._module

    async def boom(ctx, severity):
        raise RuntimeError("spotlight exploded")

    monkeypatch.setattr(module, "run", boom)
    with pytest.raises(RuntimeError, match="spotlight exploded"):
        asyncio.run(addon.run(object()))


def test_addon_run_defaults_equal_old_addon_defaults(monkeypatch):
    """PRESERVE: omitted params behave as the old addon's run(ctx, *, severity="all", top=25)."""
    import sys

    addon = _addon()
    module = sys.modules[addon.run.__module__]._module
    seen = []

    async def fake_run(ctx, severity):
        seen.append(severity)
        # 30 distinct CVEs so the table length (top) is observable in the markdown-free rows
        return ([_spot_row(f"h{i}", f"CVE-{i}", "high", "5.0") for i in range(30)],
                [_mdvm_row(f"h{i}", f"CVE-{i}", "high", "5.0") for i in range(30)])

    monkeypatch.setattr(module, "run", fake_run)
    captured = {}
    real_report = module._report

    def spy(spotlight, mdvm, severity, top):
        captured["args"] = (severity, top)
        return real_report(spotlight, mdvm, severity, top)

    monkeypatch.setattr(module, "_report", spy)
    asyncio.run(addon.run(object()))
    assert seen == ["all"] and captured["args"] == ("all", 25)
    import inspect
    params = inspect.signature(addon.run).parameters
    assert params["severity"].default == "all" and params["top"].default == 25
    assert {p.name: p.default for p in addon.params} == {"severity": "all", "top": 25}
