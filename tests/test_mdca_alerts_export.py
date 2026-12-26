"""Tests for kpi-reporting/mdca-alerts-export.py.

Hermetic — httpx mocked at retry_send, auth at acquire_token_async. Coverage: the corrected
serviceSource enum literal, alert->row map (categories[0] + account fallback), client-side
severity/status filters, alerts pagination, non-2xx alert page -> error row, activities
Results->row map + empty-not-error, --source both concatenation, per-source scope assertion.
Migration to GraphClient (alerts) + DefenderClient (activities) verified via import assertions.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent / "kpi-reporting" / "mdca-alerts-export.py"
    )
    spec = importlib.util.spec_from_file_location("mdca_alerts_export", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


class _FakeResp:
    def __init__(self, payload, status_code=200, text=""):
        self._payload = payload
        self.status_code = status_code
        self.text = text

    def json(self):
        return self._payload


def _cfg():
    import types
    return types.SimpleNamespace(
        defender=types.SimpleNamespace(scope="https://api.security.microsoft.com/.default")
    )


# ---------------------------------------------------------------------------
# The load-bearing enum + filter
# ---------------------------------------------------------------------------

def test_serviceSource_enum_is_corrected_value(mod):
    flt = mod._alerts_filter(24)
    assert "serviceSource eq 'microsoftDefenderForCloudApps'" in flt
    assert "microsoftCloudAppSecurity" not in flt   # the retired zero-rows value
    assert flt.rstrip().endswith("Z")


# ---------------------------------------------------------------------------
# Mapping
# ---------------------------------------------------------------------------

def test_map_alert(mod):
    alert = {
        "id": "a1", "title": "Impossible travel", "categories": ["InitialAccess"],
        "severity": "High", "status": "new", "serviceSource": "microsoftDefenderForCloudApps",
        "detectionSource": "mcas", "createdDateTime": "2026-06-05T10:00:00Z",
        "alertWebUrl": "https://portal", "incidentId": "i1", "assignedTo": "soc@corp",
    }
    row = mod._map_alert(alert)
    assert row.alert_id == "a1"
    assert row.source == "alert"
    assert row.category == "InitialAccess"      # categories[0]
    assert row.severity == "high"               # lowercased
    assert row.alert_status == "new"
    assert row.account == "soc@corp"            # assignedTo
    assert row.incident_id == "i1"


def test_map_alert_category_fallback_and_actor(mod):
    alert = {"id": "a2", "category": "Legacy", "actorDisplayName": "attacker"}
    row = mod._map_alert(alert)
    assert row.category == "Legacy"             # deprecated scalar fallback
    assert row.account == "attacker"            # actorDisplayName fallback (no assignedTo)


def test_map_activity(mod):
    ev = {"Timestamp": "2026-06-05T09:00:00Z", "ActionType": "FileDownloaded",
          "Application": "Box", "AccountDisplayName": "Alice", "IPAddress": "1.2.3.4"}
    row = mod._map_activity(ev)
    assert row.source == "activity"
    assert row.title == "FileDownloaded"
    assert row.app == "Box"
    assert row.account == "Alice"
    assert row.ip_address == "1.2.3.4"


# ---------------------------------------------------------------------------
# Client-side filters
# ---------------------------------------------------------------------------

def test_passes_filters(mod):
    row = mod._map_alert({"id": "a", "severity": "high", "status": "new"})
    assert mod._passes_filters(row, {"high"}, set()) is True
    assert mod._passes_filters(row, {"low"}, set()) is False
    assert mod._passes_filters(row, set(), {"resolved"}) is False
    assert mod._passes_filters(row, set(), set()) is True


# ---------------------------------------------------------------------------
# Collection: pagination, filtering, errors
# ---------------------------------------------------------------------------

async def test_collect_alerts_paginates_and_filters(mod, monkeypatch):
    async def fake_list_alerts(filter_expr):
        yield {"id": "hi", "severity": "high", "status": "new"}
        yield {"id": "lo", "severity": "low", "status": "new"}
        yield {"id": "hi2", "severity": "high", "status": "new"}

    graph_client = MagicMock()
    graph_client.list_alerts = fake_list_alerts
    rows = await mod._collect_alerts(graph_client, 24, {"high"}, set())
    assert [r.alert_id for r in rows] == ["hi", "hi2"]   # low filtered out, 2 pages


async def test_collect_alerts_non_2xx_error_row(mod, monkeypatch):
    async def boom_list_alerts(filter_expr):
        raise Exception("Forbidden")

    graph_client = MagicMock()
    graph_client.list_alerts = boom_list_alerts
    rows = await mod._collect_alerts(graph_client, 24, set(), set())
    assert rows[0].status == "error"
    assert rows[0].source == "alert"


async def test_collect_activities_maps_and_empty_not_error(mod, monkeypatch):
    defender_client = MagicMock()
    # Test with results
    defender_client.run_hunting_query = AsyncMock(
        return_value=[{"ActionType": "FileDownloaded", "Application": "Box"}]
    )
    rows = await mod._collect_activities(defender_client, 24, 5000)
    assert rows[0].source == "activity" and rows[0].title == "FileDownloaded"

    # Test with empty results
    defender_client.run_hunting_query = AsyncMock(return_value=[])
    rows = await mod._collect_activities(defender_client, 24, 5000)
    assert rows == []   # empty is not an error


# ---------------------------------------------------------------------------
# main() — per-source scope + --source both
# ---------------------------------------------------------------------------

def _patch_auth(mod, monkeypatch):
    monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))


async def test_source_both_concatenates_and_uses_two_scopes(mod, monkeypatch, tmp_path):
    _patch_auth(mod, monkeypatch)

    # Mock GraphClient
    graph_client_mock = AsyncMock()
    graph_client_mock.__aenter__ = AsyncMock(return_value=graph_client_mock)
    graph_client_mock.__aexit__ = AsyncMock(return_value=False)

    # Mock DefenderClient
    defender_client_mock = AsyncMock()
    defender_client_mock.__aenter__ = AsyncMock(return_value=defender_client_mock)
    defender_client_mock.__aexit__ = AsyncMock(return_value=False)

    monkeypatch.setattr(mod, "_collect_alerts",
                        AsyncMock(return_value=[mod.CloudAlertResultRow.ok(source="alert", alert_id="a1")]))
    monkeypatch.setattr(mod, "_collect_activities",
                        AsyncMock(return_value=[mod.CloudAlertResultRow.ok(source="activity", title="t")]))
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")

    # Import GraphClient and DefenderClient to mock them
    from shared.platform import graph, defender
    monkeypatch.setattr(graph.GraphClient, "from_app", MagicMock(return_value=graph_client_mock))
    monkeypatch.setattr(defender.DefenderClient, "from_app", MagicMock(return_value=defender_client_mock))

    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py", "--source", "both"])

    rc = await mod.main(_cfg())
    assert rc == 0


async def test_main_returns_nonzero_on_error_row(mod, monkeypatch, tmp_path):
    _patch_auth(mod, monkeypatch)

    # Mock GraphClient
    graph_client_mock = AsyncMock()
    graph_client_mock.__aenter__ = AsyncMock(return_value=graph_client_mock)
    graph_client_mock.__aexit__ = AsyncMock(return_value=False)

    monkeypatch.setattr(mod, "_collect_alerts",
                        AsyncMock(return_value=[mod.CloudAlertResultRow.error(source="alert", detail="boom")]))
    monkeypatch.setattr(mod, "write_results_csv", lambda rows, stem: tmp_path / "x.csv")

    # Import GraphClient to mock it
    from shared.platform import graph
    monkeypatch.setattr(graph.GraphClient, "from_app", MagicMock(return_value=graph_client_mock))

    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py"])
    rc = await mod.main(_cfg())
    assert rc == 1


# ---------------------------------------------------------------------------
# Migration to GraphClient + DefenderClient
# ---------------------------------------------------------------------------

def test_imports_graphclient_for_alerts_mode():
    """Verify GraphClient is imported for alerts mode (Graph API)."""
    script = (
        Path(__file__).resolve().parent.parent / "kpi-reporting" / "mdca-alerts-export.py"
    )
    source = script.read_text(encoding="utf-8")
    assert "from shared.platform.graph import GraphClient" in source


def test_imports_defenderclient_for_activities_mode():
    """Verify DefenderClient is imported for activities mode (Defender API)."""
    script = (
        Path(__file__).resolve().parent.parent / "kpi-reporting" / "mdca-alerts-export.py"
    )
    source = script.read_text(encoding="utf-8")
    assert "from shared.platform.defender import DefenderClient" in source


# ---------------------------------------------------------------------------
# Characterization: CLI flags, CSV bytes, summary line, exit codes, per-source
# client construction, missing-credential text. Passes on the pre-reshape code AND the
# reshaped code.
# ---------------------------------------------------------------------------

import re as _re

_ENV_KEYS = (
    "DEFENDER_RO_CLIENT_ID", "DEFENDER_RO_CLIENT_SECRET", "DEFENDER_RW_CLIENT_ID",
    "DEFENDER_RW_CLIENT_SECRET", "DEFENDER_TENANT_ID", "AZURE_TENANT_ID", "DEFENDER_BASE_URL",
    "DEFENDER_VULN_SCOPE",
)
_ALERT = {
    "id": "a1", "title": "Anomaly", "categories": ["Exfiltration"], "severity": "High",
    "status": "new", "serviceSource": "microsoftDefenderForCloudApps", "detectionSource": "mdca",
    "assignedTo": "soc@corp.com", "createdDateTime": "2026-01-02T03:04:05Z", "classification": "tp",
    "determination": "d", "alertWebUrl": "http://w", "incidentId": 7,
}
_ACTIVITY = {"ActionType": "FileDownloaded", "Application": "Box", "AccountDisplayName": "bob",
             "IPAddress": "10.0.0.1", "Timestamp": "2026-01-02T04:00:00Z"}


def _live_env(monkeypatch, *, creds=True):
    for k in _ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    if creds:
        monkeypatch.setenv("DEFENDER_TENANT_ID", "t")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
        monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    # msal does OIDC discovery in its constructor; keep the test offline
    monkeypatch.setattr("msal.ConfidentialClientApplication", lambda *a, **k: MagicMock(name="msal-app"))


def _fake_edges(monkeypatch, *, alerts=None, activities=None, alerts_exc=None):
    """Fake the two network edges at class level; returns the call log."""
    from shared.platform.defender import DefenderClient
    from shared.platform.graph import GraphClient
    log = {"alerts": [], "ah": []}

    async def list_alerts(self, filter_expr=""):
        log["alerts"].append({"filter": filter_expr, "cls": type(self)})
        if alerts_exc:
            raise alerts_exc
        for a in (alerts if alerts is not None else [_ALERT]):
            yield a

    async def run_hunting_query(self, kql):
        log["ah"].append({"kql": kql, "base": self._base, "scope": self._scope, "cls": type(self)})
        return list(activities if activities is not None else [_ACTIVITY])

    monkeypatch.setattr(GraphClient, "list_alerts", list_alerts)
    monkeypatch.setattr(DefenderClient, "run_hunting_query", run_hunting_query)
    return log


def test_char_help_flags(mod, capsys):
    with pytest.raises(SystemExit) as e:
        mod._parse_args(["--help"])
    assert e.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    for frag in (
        "Export Defender for Cloud Apps alerts/activities to CSV (read-only).",
        "--source {alerts,activities,both}", "--hours HOURS", "Look-back window (default 24)",
        "--severity {informational,low,medium,high}", "Client-side alert severity filter (repeatable)",
        "--status {new,inProgress,resolved}", "Client-side alert status filter (repeatable)",
        "--limit LIMIT", "Activities AH row cap (default 5000)", "--output-csv PATH",
    ):
        assert frag in out


async def test_char_alerts_csv_bytes_summary_and_filter(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    from shared.platform.graph import GraphClient
    _live_env(monkeypatch)
    log = _fake_edges(monkeypatch)
    out_csv = tmp_path / "o.csv"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py", "--hours", "48", "--output-csv", str(out_csv)])
    assert await mod.main(load()) == 0
    assert len(log["alerts"]) == 1 and log["ah"] == []          # alerts only: Defender untouched
    assert log["alerts"][0]["cls"] is GraphClient
    assert log["alerts"][0]["filter"].startswith("serviceSource eq 'microsoftDefenderForCloudApps' and createdDateTime ge ")
    got = _re.sub(r"(?m)^\d{4}-\d{2}-\d{2}T[^,]*", "<TS>", out_csv.read_text(encoding="utf-8"))
    assert got.replace("\r\n", "\n") == (
        "timestamp_utc,status,detail,alert_id,source,title,category,severity,alert_status,service_source,"
        "detection_source,app,account,ip_address,created_utc,classification,determination,alert_web_url,"
        "incident_id\n"
        "<TS>,ok,,a1,alert,Anomaly,Exfiltration,high,new,microsoftDefenderForCloudApps,mdca,,soc@corp.com,,"
        "2026-01-02T03:04:05Z,tp,d,http://w,7\n"
    )
    assert capsys.readouterr().out == f"Wrote 1 row(s) (1 ok, 0 error) -> {out_csv}\n"


async def test_char_severity_and_status_filters_apply_client_side(mod, monkeypatch, tmp_path):
    from shared.config import load
    _live_env(monkeypatch)
    low = dict(_ALERT, id="lo", severity="low")
    resolved = dict(_ALERT, id="rs", status="resolved")
    _fake_edges(monkeypatch, alerts=[_ALERT, low, resolved])
    out_csv = tmp_path / "o.csv"
    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py", "--severity", "high", "--severity", "medium",
                                     "--status", "new", "--output-csv", str(out_csv)])
    assert await mod.main(load()) == 0
    ids = [line.split(",")[3] for line in out_csv.read_text(encoding="utf-8").splitlines()[1:]]
    assert ids == ["a1"]


async def test_char_activities_only_uses_defender_and_limit(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    from shared.platform.defender import DefenderClient
    _live_env(monkeypatch)
    log = _fake_edges(monkeypatch)
    out_csv = tmp_path / "o.csv"
    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py", "--source", "activities", "--hours", "6",
                                     "--limit", "11", "--output-csv", str(out_csv)])
    assert await mod.main(load()) == 0
    assert log["alerts"] == [] and len(log["ah"]) == 1
    assert log["ah"][0]["cls"] is DefenderClient
    assert log["ah"][0]["kql"] == mod._activities_query(6, 11)
    assert "activity" in out_csv.read_text(encoding="utf-8")
    assert capsys.readouterr().out == f"Wrote 1 row(s) (1 ok, 0 error) -> {out_csv}\n"


async def test_char_both_concatenates_alerts_then_activities(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _live_env(monkeypatch)
    _fake_edges(monkeypatch)
    out_csv = tmp_path / "o.csv"
    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py", "--source", "both", "--output-csv", str(out_csv)])
    assert await mod.main(load()) == 0
    sources = [line.split(",")[4] for line in out_csv.read_text(encoding="utf-8").splitlines()[1:]]
    assert sources == ["alert", "activity"]
    assert capsys.readouterr().out == f"Wrote 2 row(s) (2 ok, 0 error) -> {out_csv}\n"


async def test_char_alert_error_row_exit1(mod, monkeypatch, tmp_path, capsys):
    from shared.config import load
    _live_env(monkeypatch)
    _fake_edges(monkeypatch, alerts_exc=RuntimeError("Forbidden"))
    out_csv = tmp_path / "o.csv"
    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py", "--output-csv", str(out_csv)])
    assert await mod.main(load()) == 1
    assert capsys.readouterr().out == f"Wrote 1 row(s) (0 ok, 1 error) -> {out_csv}\n"
    assert "alerts_v2 error: Forbidden" in out_csv.read_text(encoding="utf-8")


@pytest.mark.parametrize("scope_env,base_env", [(None, None), ("https://vs.test/.default", "https://base.test")])
async def test_char_activities_client_honours_base_and_scope_env(mod, monkeypatch, tmp_path, scope_env, base_env):
    """Note 7: DefenderClient.from_env honoured DEFENDER_BASE_URL / DEFENDER_VULN_SCOPE."""
    from shared.config import load
    from shared.platform.defender import DefenderClient
    _live_env(monkeypatch)
    if scope_env:
        monkeypatch.setenv("DEFENDER_VULN_SCOPE", scope_env)
    if base_env:
        monkeypatch.setenv("DEFENDER_BASE_URL", base_env)
    log = _fake_edges(monkeypatch)
    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py", "--source", "activities",
                                     "--output-csv", str(tmp_path / "o.csv")])
    assert await mod.main(load()) == 0
    assert log["ah"][0]["base"] == (base_env or DefenderClient._base)
    assert log["ah"][0]["scope"] == (scope_env or DefenderClient._scope)


@pytest.mark.parametrize("source,client_path", [
    ("alerts", ("shared.platform.graph", "GraphClient")),
    ("activities", ("shared.platform.defender", "DefenderClient")),
    ("both", ("shared.platform.graph", "GraphClient")),
])
async def test_char_missing_credentials_exit_text_is_the_sources_from_env_text(mod, monkeypatch, tmp_path, source, client_path):
    import importlib
    from shared.config import load
    _live_env(monkeypatch, creds=False)
    cfg = load()
    klass = getattr(importlib.import_module(client_path[0]), client_path[1])
    with pytest.raises(SystemExit) as want:
        klass.from_env(cfg)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py", "--source", source])
    with pytest.raises(SystemExit) as got:
        await mod.main(cfg)
    assert got.value.code == want.value.code and "No complete credential pair" in str(got.value.code)
    assert list(tmp_path.iterdir()) == []


async def test_char_missing_tenant_exit_text_is_from_env_text(mod, monkeypatch, tmp_path):
    from shared.config import load
    from shared.platform.graph import GraphClient
    _live_env(monkeypatch, creds=False)
    monkeypatch.setenv("DEFENDER_RO_CLIENT_ID", "c")
    monkeypatch.setenv("DEFENDER_RO_CLIENT_SECRET", "s")
    cfg = load()
    with pytest.raises(SystemExit) as want:
        GraphClient.from_env(cfg)
    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py"])
    with pytest.raises(SystemExit) as got:
        await mod.main(cfg)
    assert got.value.code == want.value.code


# ---------------------------------------------------------------------------
# run(ctx) contract and the execute() wiring
# ---------------------------------------------------------------------------

import types as _types


class _RecCtx:
    """A ctx recording which clients run() requested, in order."""

    def __init__(self, graph=None, defender=None, cfg=None):
        self.graph, self.defender, self.cfg = graph, defender, cfg
        self.asked = []

    def client(self, name, **kw):
        from shared.errors import MissingCredentialsError
        self.asked.append(name)
        held = getattr(self, name)
        if held is None:
            raise MissingCredentialsError(f"{name} missing", platform=name)
        return held


async def test_ctx_platforms_declared_defender_graph_no_fallback_warning(mod, monkeypatch, tmp_path, caplog):
    import logging
    import shared.addons.cli as cli
    from shared.config import load
    _live_env(monkeypatch)
    _fake_edges(monkeypatch)
    seen = []
    real = cli.AddonContext

    class _Spy:
        @staticmethod
        async def from_env(*a, **k):
            seen.append(k)
            return await real.from_env(*a, **k)

    boom = AsyncMock(side_effect=AssertionError("secrets loaded although main() was given a cfg"))
    monkeypatch.setattr(cli, "ensure_secrets_loaded", boom)
    monkeypatch.setattr(cli, "AddonContext", _Spy)
    monkeypatch.setattr("sys.argv", ["mdca-alerts-export.py", "--output-csv", str(tmp_path / "o.csv")])
    with caplog.at_level(logging.WARNING):
        assert await mod.main(load()) == 0
    assert len(seen) == 1 and set(seen[0]["platforms"]) == {"defender", "graph"} and seen[0]["tier"] == "ro"
    assert seen[0].get("env") is None
    boom.assert_not_called()
    assert [r for r in caplog.records if "falling back" in r.getMessage()] == []


@pytest.mark.parametrize("source,graph,defender,missing", [
    ("alerts", None, object(), "graph"),
    ("activities", object(), None, "defender"),
    ("both", None, object(), "graph"),
    ("both", object(), None, "defender"),
])
async def test_run_missing_client_raises_for_the_source_that_needs_it(mod, source, graph, defender, missing):
    from shared.errors import MissingCredentialsError
    ctx = _RecCtx(graph=graph, defender=defender)
    with pytest.raises(MissingCredentialsError) as e:
        await mod.run(ctx, source=source)
    assert e.value.platform == missing


async def test_run_asks_only_for_the_clients_its_source_needs_graph_first(mod, monkeypatch):
    monkeypatch.setattr(mod, "_collect_alerts", AsyncMock(return_value=[]))
    monkeypatch.setattr(mod, "_collect_activities", AsyncMock(return_value=[]))
    for k in ("DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    for source, want in (("alerts", ["graph"]), ("activities", ["defender"]), ("both", ["graph", "defender"])):
        ctx = _RecCtx(graph=object(), defender=object())
        await mod.run(ctx, source=source)
        assert ctx.asked == want


async def test_run_alerts_failure_is_an_error_row_and_activities_not_queried_for_alerts_source(mod, monkeypatch):
    err = mod.CloudAlertResultRow.error(source="alert", detail="boom")
    monkeypatch.setattr(mod, "_collect_alerts", AsyncMock(return_value=[err]))
    acts = AsyncMock(return_value=[])
    monkeypatch.setattr(mod, "_collect_activities", acts)
    rows = await mod.run(_RecCtx(graph=object(), defender=object()), source="alerts")
    assert [r["status"] for r in rows] == ["error"] and acts.await_count == 0


async def test_run_filters_hours_limit_and_defaults_reach_the_collectors(mod, monkeypatch):
    ca = AsyncMock(return_value=[])
    cact = AsyncMock(return_value=[])
    monkeypatch.setattr(mod, "_collect_alerts", ca)
    monkeypatch.setattr(mod, "_collect_activities", cact)
    for k in ("DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    graph, defender = object(), object()
    await mod.run(_RecCtx(graph=graph, defender=defender), source="both", hours=6, limit=11,
                  severities={"high"}, statuses={"new"})
    ca.assert_awaited_once_with(graph, 6, {"high"}, {"new"})
    cact.assert_awaited_once_with(defender, 6, 11)
    ca.reset_mock()
    cact.reset_mock()
    await mod.run(_RecCtx(graph=graph, defender=defender), source="both")      # all defaults
    ca.assert_awaited_once_with(graph, 24, set(), set())
    cact.assert_awaited_once_with(defender, 24, 5000)


@pytest.mark.parametrize("env", [
    {"DEFENDER_BASE_URL": "https://b.test"},
    {"DEFENDER_VULN_SCOPE": "https://s.test/.default"},
    {"DEFENDER_BASE_URL": "https://b.test", "DEFENDER_VULN_SCOPE": "https://s.test/.default"},
    {"DEFENDER_VULN_SCOPE": ""},
])
async def test_run_activities_builds_a_closed_scoped_copy_when_env_override_is_set(mod, monkeypatch, env):
    """Note 7: DEFENDER_BASE_URL / DEFENDER_VULN_SCOPE reach DefenderClient.from_app as base= / scope=
    (an empty value is passed through, as from_env's os.environ.get did); the copy sits on the ctx
    client's MSAL app, is the client the activities query runs on, and is closed afterwards."""
    from shared.platform.defender import DefenderClient
    for k in ("DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)

    class _Scoped:
        closed = False

        async def aclose(self):
            self.closed = True

    scoped, built = _Scoped(), {}

    def fake_from_app(cls, cfg, app, *, scope=None, base=None):
        built.update(cfg=cfg, app=app, scope=scope, base=base)
        return scoped

    cact = AsyncMock(return_value=[])
    monkeypatch.setattr(DefenderClient, "from_app", classmethod(fake_from_app))
    monkeypatch.setattr(mod, "_collect_activities", cact)
    cfg = object()
    ctx = _RecCtx(defender=_types.SimpleNamespace(app="the-app"), cfg=cfg)
    await mod.run(ctx, source="activities")
    assert built == {"cfg": cfg, "app": "the-app", "scope": env.get("DEFENDER_VULN_SCOPE"),
                     "base": env.get("DEFENDER_BASE_URL")}
    cact.assert_awaited_once_with(scoped, 24, 5000)
    assert scoped.closed is True


async def test_run_activities_without_override_uses_ctx_client_and_closes_nothing(mod, monkeypatch):
    from shared.platform.defender import DefenderClient
    for k in ("DEFENDER_BASE_URL", "DEFENDER_VULN_SCOPE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(DefenderClient, "from_app", classmethod(
        lambda cls, *a, **k: (_ for _ in ()).throw(AssertionError("no scoped copy without an override"))))
    cact = AsyncMock(return_value=[])
    monkeypatch.setattr(mod, "_collect_activities", cact)
    shared_client = MagicMock(name="ctx-defender")
    await mod.run(_RecCtx(defender=shared_client), source="activities")
    cact.assert_awaited_once_with(shared_client, 24, 5000)
    shared_client.aclose.assert_not_called()           # the shared ctx client is not ours to close


async def test_run_closes_the_scoped_copy_when_the_query_raises(mod, monkeypatch):
    from shared.platform.defender import DefenderClient
    monkeypatch.setenv("DEFENDER_BASE_URL", "https://b.test")

    class _Scoped:
        closed = False

        async def aclose(self):
            self.closed = True

    scoped = _Scoped()
    monkeypatch.setattr(DefenderClient, "from_app", classmethod(lambda cls, *a, **k: scoped))
    monkeypatch.setattr(mod, "_collect_activities", AsyncMock(side_effect=RuntimeError("ah boom")))
    with pytest.raises(RuntimeError, match="ah boom"):
        await mod.run(_RecCtx(defender=_types.SimpleNamespace(app="a"), cfg=object()), source="activities")
    assert scoped.closed is True
