"""Tests for kpi-reporting/mdca_alerts_export_addon.py AddonSpec wrapper.

Covers:
- Addon registered in kpi_reporting_addons with correct id and category
- run() raises MissingCredentialsError when ctx.graph / ctx.defender are None (offline / no creds)
- the addon returns the script's row dicts unprojected; omitted-parameter defaults equal the old addon's
"""
import asyncio
from unittest.mock import AsyncMock, create_autospec

import pytest

from shared.addons.context import AddonContext
from shared.config import load as load_config
from shared.platform.defender import DefenderClient
from shared.platform.graph import GraphClient


def test_mdca_alerts_export_addon_registered():
    from shared.addons.registry import discover_addon_tree

    addons = {a.id: a for a in discover_addon_tree()}
    assert "mdca-alerts-export" in addons
    assert addons["mdca-alerts-export"].category == "kpi"


def test_mdca_alerts_export_addon_run_no_creds_raises_missing_credentials():
    from shared.addons.registry import discover_addon_tree
    from shared.errors import MissingCredentialsError

    addons = {a.id: a for a in discover_addon_tree()}
    cfg = load_config()
    ctx = asyncio.run(AddonContext.from_env(cfg, env={}))
    with pytest.raises(MissingCredentialsError):
        asyncio.run(addons["mdca-alerts-export"].run(ctx))


def test_mdca_alerts_export_addon_run_uses_graph_and_defender_clients():
    """Credentialed-branch regression guard: _collect_alerts(graph_client: GraphClient, ...)
    takes a GraphClient (list_alerts) while _collect_activities(defender_client:
    DefenderClient, ...) takes a DefenderClient (run_hunting_query) — two different client
    types on the same wrapper. Builds ctx.graph / ctx.defender as separate
    create_autospec()'d clients and asserts both restored functions get fed the right
    one — never patches _module._collect_alerts/_collect_activities themselves."""
    from shared.addons.registry import discover_addon_tree

    mock_graph = create_autospec(GraphClient, instance=True)

    async def _fake_list_alerts(filter_expr=""):
        yield {
            "id": "alert-1", "title": "Cloud app anomaly", "severity": "High",
            "status": "New", "serviceSource": "microsoftCloudAppSecurity",
            "createdDateTime": "2024-01-01T00:00:00Z",
        }

    mock_graph.list_alerts = _fake_list_alerts

    mock_defender = create_autospec(DefenderClient, instance=True)
    mock_defender.run_hunting_query = AsyncMock(return_value=[{
        "ActionType": "FileDownloaded",
        "Application": "Box",
        "AccountDisplayName": "bob@corp.com",
        "IPAddress": "10.0.0.1",
        "Timestamp": "2024-01-01T01:00:00Z",
    }])

    class _Ctx:
        graph = mock_graph
        defender = mock_defender
        log = __import__("logging").getLogger("test")

        def client(self, name, **kw):
            return getattr(self, name)

    addons = {a.id: a for a in discover_addon_tree()}
    result = asyncio.run(addons["mdca-alerts-export"].run(_Ctx(), source="both", hours=24))

    sources = {r["source"] for r in result}
    assert sources == {"alert", "activity"}
    alert_row = next(r for r in result if r["source"] == "alert")
    activity_row = next(r for r in result if r["source"] == "activity")
    assert alert_row["alert_id"] == "alert-1"
    assert activity_row["app"] == "Box"


def _addon():
    from shared.addons.registry import discover_addon_tree

    return {a.id: a for a in discover_addon_tree()}["mdca-alerts-export"]


def _fake_clients():
    mock_graph = create_autospec(GraphClient, instance=True)

    async def _list_alerts(filter_expr=""):
        yield {"id": "alert-1", "title": "T", "severity": "High", "status": "New",
               "serviceSource": "microsoftDefenderForCloudApps", "createdDateTime": "2024-01-01T00:00:00Z"}

    mock_graph.list_alerts = _list_alerts
    mock_defender = create_autospec(DefenderClient, instance=True)
    mock_defender.run_hunting_query = AsyncMock(return_value=[{"ActionType": "X", "Application": "Box"}])
    return mock_graph, mock_defender


class _OnlyCtx:
    """A ctx exposing only the named clients (the others raise like a missing credential)."""

    def __init__(self, **held):
        self._held = held
        self.log = __import__("logging").getLogger("test")

    def client(self, name, **kw):
        from shared.errors import MissingCredentialsError

        if self._held.get(name) is None:
            raise MissingCredentialsError(f"{name} missing", platform=name)
        return self._held[name]


def test_addon_returns_the_scripts_row_dicts_unprojected():
    """F4 style (accepted): the addon returns the script run's full row dicts (leading timestamp_utc)."""
    from shared.result import CloudAlertResultRow

    graph, defender = _fake_clients()
    result = asyncio.run(_addon().run(_OnlyCtx(graph=graph, defender=defender), source="both"))
    assert len(result) == 2
    want = list(CloudAlertResultRow.ok(source="alert").to_dict())
    assert want[0] == "timestamp_utc"
    for row in result:
        assert list(row) == want


def test_addon_source_alerts_does_not_need_a_defender_client():
    graph, _ = _fake_clients()
    result = asyncio.run(_addon().run(_OnlyCtx(graph=graph)))            # default source = alerts
    assert [r["source"] for r in result] == ["alert"]


def test_addon_source_activities_does_not_need_a_graph_client():
    _, defender = _fake_clients()
    result = asyncio.run(_addon().run(_OnlyCtx(defender=defender), source="activities"))
    assert [r["source"] for r in result] == ["activity"] and result[0]["app"] == "Box"


def test_addon_source_both_without_graph_raises_instead_of_returning_half_the_data():
    from shared.errors import MissingCredentialsError

    _, defender = _fake_clients()
    with pytest.raises(MissingCredentialsError):
        asyncio.run(_addon().run(_OnlyCtx(defender=defender), source="both"))


def test_addon_run_defaults_equal_old_addon_defaults_and_pass_no_filters(monkeypatch):
    """PRESERVE: omitted params behave as the old run(ctx, *, source="alerts", hours=24, limit=5000)
    with empty severity/status filters."""
    import inspect
    import sys

    addon = _addon()
    module = sys.modules[addon.run.__module__]._module
    sig = inspect.signature(module.run).parameters
    assert (sig["source"].default, sig["hours"].default, sig["limit"].default) == ("alerts", 24, 5000)
    assert {p.name: p.default for p in addon.params} == {"source": "alerts", "hours": 24, "limit": 5000}
    ca, cact = AsyncMock(return_value=[]), AsyncMock(return_value=[])
    monkeypatch.setattr(module, "_collect_alerts", ca)
    monkeypatch.setattr(module, "_collect_activities", cact)
    for k in ("DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    graph, defender = object(), object()
    asyncio.run(addon.run(_OnlyCtx(graph=graph, defender=defender), source="both"))
    ca.assert_awaited_once_with(graph, 24, set(), set())
    cact.assert_awaited_once_with(defender, 24, 5000)


def test_addon_forwards_limit_and_hours_to_the_activities_query():
    _, defender = _fake_clients()
    asyncio.run(_addon().run(_OnlyCtx(defender=defender), source="activities", hours=6, limit=7))
    (kql,), _ = defender.run_hunting_query.call_args
    assert "ago(6h)" in kql and "limit 7" in kql
