"""Tests for investigations/shift_handoff_brief_addon.py AddonSpec wrapper.

Covers:
- addon is discovered by discover_addons("investigations")
- addon id, category, and params are correct
- run() with offline context (all clients None) returns a non-None value without raising
"""
import asyncio
from unittest.mock import MagicMock, create_autospec

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.platform.defender import DefenderClient


def test_shift_handoff_brief_addon_registered():
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}
    assert "shift-handoff-brief" in addons
    spec = addons["shift-handoff-brief"]
    assert spec.category == "investigation"
    param_names = {p.name for p in spec.params}
    assert "hours" in param_names


def test_shift_handoff_brief_addon_run_no_creds_returns_empty():
    import pytest
    from shared.addons.registry import discover_addons
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addons("investigations")}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["shift-handoff-brief"].run(ctx))


def test_shift_handoff_brief_addon_run_uses_defender_client():
    """Credentialed-branch regression guard: _fetch_defender_alerts(defender:
    DefenderClient, start_iso) takes a DefenderClient. Builds ctx.defender as a
    create_autospec(DefenderClient); never patches _module._fetch_defender_alerts itself."""
    from shared.addons.registry import discover_addons

    addons = {a.id: a for a in discover_addons("investigations")}

    mock_defender = create_autospec(DefenderClient, instance=True)

    async def _fake_paginate(path, *, select=None, odata_filter=None, max_pages=2000):
        assert path == "/api/alerts"
        return [{
            "id": "da-1", "title": "Ransomware behavior", "severity": "High",
            "status": "New", "createdDateTime": "2024-01-01T00:00:00Z",
            "computerDnsName": "host9.corp.com", "assignedTo": "",
        }]

    mock_defender.paginate.side_effect = _fake_paginate

    class _Ctx:
        falcon = None
        defender = mock_defender
        log = MagicMock()

    result = asyncio.run(addons["shift-handoff-brief"].run(_Ctx(), hours=8))

    assert result
    entry = result[0]
    assert entry["defender_count"] == 1
    assert "Ransomware behavior" in entry["markdown"]


def test_shift_handoff_brief_addon_logs_plane_failure_with_exc_info():
    """Item 9: a per-plane fetch failure must be logged via ctx.log.warning(...,
    exc_info=True) -- not silently swallowed -- while the result shape (a list with
    one markdown dict, counts unaffected) stays unchanged."""
    mock_defender = MagicMock()

    async def _boom(*a, **k):
        raise RuntimeError("Defender plane boom")
    mock_defender.paginate = _boom

    class _Ctx:
        falcon = None
        defender = mock_defender
        log = MagicMock()

    from shared.addons.registry import discover_addons
    addons = {a.id: a for a in discover_addons("investigations")}

    ctx = _Ctx()
    result = asyncio.run(addons["shift-handoff-brief"].run(ctx, hours=8))

    assert result
    assert result[0]["defender_count"] == 0
    ctx.log.warning.assert_called_once()
    _, kwargs = ctx.log.warning.call_args
    assert kwargs.get("exc_info") is True
