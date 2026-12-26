"""Tests for kpi-reporting/secops-metrics.py.

Hermetic — pure KPI compute + history/delta logic; platform fetchers mocked. Coverage: the
SecurityIncident arg_max dedup in the KQL, MTTD/MTTR/TP formulas, severity-dimensioned volume,
graceful per-plane degradation, history append (not overwrite), delta-vs-previous markdown,
vuln-SLA present/absent.  Also covers _fetch_cs pagination and ID batching.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

import pandas as pd
import pytest


def _import_module():
    script = (
        Path(__file__).resolve().parent.parent / "kpi-reporting" / "secops-metrics.py"
    )
    spec = importlib.util.spec_from_file_location("secops_metrics", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def mod():
    return _import_module()


# ---------------------------------------------------------------------------
# Regression: no Detects reference
# ---------------------------------------------------------------------------

def test_module_does_not_reference_detects():
    """Verify secops-metrics.py has migrated off decommissioned falconpy.Detects."""
    source = Path("kpi-reporting/secops-metrics.py").read_text(encoding="utf-8")
    assert "Detects" not in source, "Script still references decommissioned falconpy.Detects"
    assert "FalconClient" in source, "Script does not use FalconClient"
    assert "SentinelClient" in source, "Script does not use SentinelClient"


# ---------------------------------------------------------------------------
# KQL dedup + incident metrics
# ---------------------------------------------------------------------------

def test_incident_kql_has_argmax_dedup(mod):
    kql = mod._build_incident_kql(168)
    assert "summarize arg_max(TimeGenerated, *) by IncidentNumber" in kql   # audit-table dedup
    assert "SecurityIncident" in kql


def test_incident_metrics_mttd_mttr_tp(mod):
    incidents = [
        {"CreatedTime": "2026-06-06T10:00:00Z", "FirstActivityTime": "2026-06-06T09:00:00Z",
         "ClosedTime": "2026-06-06T14:00:00Z", "Classification": "TruePositive"},
        {"CreatedTime": "2026-06-06T12:00:00Z", "FirstActivityTime": "2026-06-06T11:30:00Z",
         "ClosedTime": "2026-06-06T13:00:00Z", "Classification": "FalsePositive"},
        {"CreatedTime": "2026-06-06T12:00:00Z", "FirstActivityTime": "2026-06-06T11:00:00Z"},  # open
    ]
    rows = {r.metric: r.value for r in mod._incident_metrics(incidents, "snap")}
    assert rows["mttd_detection_latency_hours"] == 0.833         # round((1+0.5+1)/3, 3)
    assert rows["mttr_hours"] == pytest.approx((4.0 + 1.0) / 2)   # only the 2 closed
    assert rows["tp_rate"] == pytest.approx(1 / 2)                # 1 TP of 2 classified


def test_incident_metrics_empty(mod):
    rows = {r.metric: r.value for r in mod._incident_metrics([], "snap")}
    assert rows["mttd_detection_latency_hours"] is None
    assert rows["tp_rate"] is None


# ---------------------------------------------------------------------------
# Volume
# ---------------------------------------------------------------------------

def test_volume_rows_by_severity(mod):
    items = [{"severity": "High"}, {"severity": "high"}, {"severity": "Low"}]
    rows = {(r.dimension): r.value for r in mod._volume_rows("defender", items, "severity", "snap")}
    assert rows["high"] == 2.0     # case-insensitive bucket
    assert rows["low"] == 1.0
    assert rows["total"] == 3.0


# ---------------------------------------------------------------------------
# History + delta
# ---------------------------------------------------------------------------

def test_history_append_not_overwrite(mod, tmp_path):
    h = tmp_path / "hist.csv"
    r1 = [mod.MetricResultRow.ok(snapshot_utc="2026-06-06T00:00:00Z", platform="sentinel",
                                 metric="alert_volume", dimension="total", value=100.0, unit="count")]
    r2 = [mod.MetricResultRow.ok(snapshot_utc="2026-06-07T00:00:00Z", platform="sentinel",
                                 metric="alert_volume", dimension="total", value=120.0, unit="count")]
    mod._append_history(r1, str(h))
    mod._append_history(r2, str(h))
    data = pd.read_csv(h, dtype=str).fillna("").to_dict(orient="records")
    assert len(data) == 2   # second snapshot appended, not overwritten
    assert {d["snapshot_utc"] for d in data} == {"2026-06-06T00:00:00Z", "2026-06-07T00:00:00Z"}


def test_append_history_no_tmp_file_left(mod, tmp_path):
    """A successful _append_history must leave no .csv.tmp file in the output dir."""
    h = tmp_path / "hist.csv"
    r = [mod.MetricResultRow.ok(snapshot_utc="2026-06-10T00:00:00Z", platform="sentinel",
                                metric="alert_volume", dimension="total", value=50.0, unit="count")]
    mod._append_history(r, str(h))
    assert h.exists()
    assert list(tmp_path.glob("*.csv.tmp")) == []


def test_previous_snapshot_and_delta_markdown(mod):
    history = [
        {"snapshot_utc": "2026-06-06T00:00:00Z", "platform": "sentinel", "metric": "alert_volume",
         "dimension": "total", "value": "100", "unit": "count"},
    ]
    prev = mod._previous_snapshot(history, current_snapshot="2026-06-07T00:00:00Z")
    assert prev[("sentinel", "alert_volume", "total")] == 100.0
    rows = [mod.MetricResultRow.ok(snapshot_utc="2026-06-07T00:00:00Z", platform="sentinel",
                                   metric="alert_volume", dimension="total", value=120.0, unit="count")]
    md = mod._render_markdown(rows, prev, skipped=["crowdstrike: skipped (no creds)"])
    assert "# SecOps Metrics" in md
    assert "+20" in md                              # delta vs previous snapshot
    assert "## Skipped platforms" in md


# ---------------------------------------------------------------------------
# Vuln SLA
# ---------------------------------------------------------------------------

def test_vuln_sla_rows(mod, tmp_path):
    vr = tmp_path / "vuln-report-results-2026-06-06.csv"
    pd.DataFrame({"severity": ["critical", "critical", "high", "low"]}).to_csv(vr, index=False)
    rows = {r.dimension: r.value for r in mod._vuln_sla_rows("snap", str(tmp_path))}
    assert rows["critical"] == 2.0 and rows["high"] == 1.0


def test_vuln_sla_absent_returns_empty(mod, tmp_path):
    assert mod._vuln_sla_rows("snap", str(tmp_path)) == []


# ---------------------------------------------------------------------------
# Graceful degradation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_safe_swallows_plane_error(mod):
    skipped = []

    async def boom():
        raise RuntimeError("api down")

    out = await mod._safe("defender", boom(), skipped)
    assert out == []                                # one dead plane -> empty, not raised
    assert skipped == ["defender: skipped (api down)"]


# ---------------------------------------------------------------------------
# _fetch_cs — pagination and alert details fetching (TDD: written before fix)
# ---------------------------------------------------------------------------

async def _make_falcon_async(ids: list[str], alerts: list[dict]) -> MagicMock:
    """Mock FalconClient with paginate_alerts and call methods."""
    falcon = MagicMock()

    # Mock paginate_alerts as an async generator
    async def mock_paginate_alerts(fql_filter: str):
        for alert_id in ids:
            yield alert_id

    falcon.paginate_alerts = mock_paginate_alerts

    # Mock call method for get_alerts_v2 — return only the requested composite_ids
    async def mock_call(alerts_class, method, **kwargs):
        requested_ids = kwargs.get("composite_ids", [])
        # Build a dict for quick lookup
        alerts_by_id = {a.get("composite_id"): a for a in alerts}
        # Return only the requested alerts in the requested order
        return [alerts_by_id[cid] for cid in requested_ids if cid in alerts_by_id]

    falcon.call = mock_call
    return falcon


@pytest.mark.asyncio
async def test_pagination_exhausts_all_pages_async(mod):
    """_fetch_cs should collect all alert IDs from paginate_alerts."""
    ids = [f"ldt:{i:08d}" for i in range(800)]
    alerts = [{"composite_id": id_, "status": "new"} for id_ in ids]
    falcon = await _make_falcon_async(ids, alerts)

    result = await mod._fetch_cs(falcon, "2026-01-01T00:00:00Z")
    assert len(result) == 800


@pytest.mark.asyncio
async def test_batching_50_id_limit(mod):
    """get_alerts_v2 should receive alerts in 50-ID batches."""
    ids = [f"ldt:{i:08d}" for i in range(150)]
    alerts = [{"composite_id": id_, "status": "new"} for id_ in ids]

    call_args = []

    async def mock_call_tracking(alerts_class, method, **kwargs):
        call_args.append(kwargs.get("composite_ids", []))
        # Return the requested subset
        return [a for a in alerts if a["composite_id"] in kwargs.get("composite_ids", [])]

    falcon = MagicMock()

    async def mock_paginate_alerts(fql_filter: str):
        for alert_id in ids:
            yield alert_id

    falcon.paginate_alerts = mock_paginate_alerts
    falcon.call = mock_call_tracking

    await mod._fetch_cs(falcon, "2026-01-01T00:00:00Z")

    # Verify each batch respects the 50-ID limit
    for batch in call_args:
        assert len(batch) <= 50


@pytest.mark.asyncio
async def test_empty_ids_returns_empty(mod):
    """_fetch_cs should return empty list if no alert IDs found."""
    falcon = await _make_falcon_async([], [])
    result = await mod._fetch_cs(falcon, "2026-01-01T00:00:00Z")
    assert result == []
