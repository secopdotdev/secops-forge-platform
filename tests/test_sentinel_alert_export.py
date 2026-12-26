"""Tests for kpi-reporting/sentinel-alert-export.py.

Coverage targets:
  - results_to_dataframe: col-0 is 'table', col-1 is 'exported_at_utc', original keys follow
  - results_to_dataframe: multi-row — every row shares the same table/exported_at_utc stamp
  - results_to_dataframe: empty rows list — returns zero-row DataFrame without raising
  - append_to_csv: creates file + parent dirs from scratch (index=False)
  - append_to_csv: merge existing cols A,B with new cols B,C -> union A,B,C (first-seen order, NaN fills)
  - append_to_csv: zero-byte existing file treated as new (no merge attempted)
  - query_workspace (re-exported via mod): parses LA table/columns/rows format into list-of-dicts
  - query_workspace: empty tables list returns []
  - query_workspace: correct workspace URL and Bearer header sent
  - query_workspace: 'timespan' key present in payload only when kwarg is passed
  - query_workspace: raise_for_status propagates httpx.HTTPStatusError
  - KQL template SECURITY_ALERT_KQL.format(hours=8) contains 'ago(8h)' and 'SecurityAlert'
  - KQL template SECURITY_INCIDENT_KQL.format(hours=8) contains 'ago(8h)' and 'SecurityIncident'
  - _parse_args defaults: table='both', hours=24, output_csv='sentinel-alerts.csv', no dry_run attr

Hermetic: every network call is mocked (AsyncMock client.post + sync .json()/.raise_for_status()).
All CSV writes use tmp_path — never the repo or cwd.
"""
from __future__ import annotations

import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pandas as pd
import pytest

# ---------------------------------------------------------------------------
# Module load (importlib — hyphenated filename)
# ---------------------------------------------------------------------------

_SCRIPT = Path(__file__).resolve().parent.parent / "kpi-reporting" / "sentinel-alert-export.py"


def _import_module():
    """Load sentinel-alert-export.py via importlib. Returns module object."""
    spec = importlib.util.spec_from_file_location("sentinel_alert_export", _SCRIPT)
    assert spec is not None and spec.loader is not None, "Could not locate sentinel-alert-export.py"
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("sentinel_alert_export", mod)
    spec.loader.exec_module(mod)
    return mod


# Load once at module scope; individual tests reference the module directly.
_mod = _import_module()


# ---------------------------------------------------------------------------
# Import check (SentinelClient)
# ---------------------------------------------------------------------------

def test_module_uses_ctx_built_sentinel_client():
    source = Path("kpi-reporting/sentinel-alert-export.py").read_text(encoding="utf-8")
    assert 'ctx.client("sentinel")' in source
    assert "from shared.addons.cli import execute" in source


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_la_client(response_payload: dict) -> MagicMock:
    """Return a MagicMock httpx.AsyncClient whose .post() is an AsyncMock."""
    resp = MagicMock()
    resp.raise_for_status = MagicMock()
    resp.json.return_value = response_payload
    client = MagicMock()
    client.post = AsyncMock(return_value=resp)
    return client


_LA_RESPONSE_ONE_ROW = {
    "tables": [
        {
            "columns": [{"name": "TimeGenerated"}, {"name": "AlertName"}],
            "rows": [["2026-06-01T00:00:00Z", "Suspicious Process"]],
        }
    ]
}

_LA_RESPONSE_TWO_ROWS = {
    "tables": [
        {
            "columns": [{"name": "TimeGenerated"}, {"name": "AlertName"}],
            "rows": [
                ["2026-06-01T00:00:00Z", "Suspicious Process"],
                ["2026-06-01T01:00:00Z", "Credential Dump"],
            ],
        }
    ]
}


# ---------------------------------------------------------------------------
# results_to_dataframe
# ---------------------------------------------------------------------------

class TestResultsToDataframe:
    def test_single_row_col0_is_table(self):
        df = _mod.results_to_dataframe([{"AlertName": "Brute Force"}], "SecurityAlert")
        assert list(df.columns)[0] == "table"
        assert df["table"].iloc[0] == "SecurityAlert"

    def test_single_row_col1_is_exported_at_utc_iso(self):
        df = _mod.results_to_dataframe([{"AlertName": "Brute Force"}], "SecurityAlert")
        assert list(df.columns)[1] == "exported_at_utc"
        ts = df["exported_at_utc"].iloc[0]
        assert isinstance(ts, str) and len(ts) > 0
        parsed = datetime.fromisoformat(ts)
        assert parsed.tzinfo is not None, "exported_at_utc must be timezone-aware"

    def test_single_row_original_keys_follow_metadata(self):
        df = _mod.results_to_dataframe([{"AlertName": "Brute Force", "Severity": "High"}], "SecurityAlert")
        cols = list(df.columns)
        assert "AlertName" in cols and "Severity" in cols
        # original keys must come AFTER the two metadata columns
        assert cols.index("AlertName") > cols.index("exported_at_utc")
        assert df["AlertName"].iloc[0] == "Brute Force"
        assert df["Severity"].iloc[0] == "High"

    def test_multi_row_all_share_same_table_and_exported_at(self):
        rows = [
            {"AlertName": "Alert A", "Severity": "High"},
            {"AlertName": "Alert B", "Severity": "Medium"},
            {"AlertName": "Alert C", "Severity": "Low"},
        ]
        df = _mod.results_to_dataframe(rows, "SecurityAlert")
        assert len(df) == 3
        assert (df["table"] == "SecurityAlert").all()
        assert df["exported_at_utc"].nunique() == 1, "All rows must carry the same timestamp"

    def test_multi_row_table_name_matches_argument(self):
        rows = [{"IncidentName": "INC-001"}, {"IncidentName": "INC-002"}]
        df = _mod.results_to_dataframe(rows, "SecurityIncident")
        assert (df["table"] == "SecurityIncident").all()

    def test_empty_rows_returns_zero_row_dataframe_without_raising(self):
        # Must not raise; returns a DataFrame (possibly with or without columns).
        df = _mod.results_to_dataframe([], "SecurityAlert")
        assert isinstance(df, pd.DataFrame)
        assert len(df) == 0


# ---------------------------------------------------------------------------
# append_to_csv
# ---------------------------------------------------------------------------

class TestAppendToCsv:
    def test_creates_new_file_with_correct_rows(self, tmp_path: Path):
        df = pd.DataFrame([{"table": "SecurityAlert", "AlertName": "X"}])
        out = tmp_path / "output" / "alerts.csv"
        _mod.append_to_csv(df, out)
        assert out.exists()
        written = pd.read_csv(out)
        assert list(written.columns) == ["table", "AlertName"]
        assert written["AlertName"].iloc[0] == "X"

    def test_creates_parent_directories(self, tmp_path: Path):
        df = pd.DataFrame([{"col": "val"}])
        out = tmp_path / "deep" / "nested" / "dir" / "alerts.csv"
        _mod.append_to_csv(df, out)
        assert out.exists()

    def test_new_file_written_without_index_column(self, tmp_path: Path):
        df = pd.DataFrame([{"A": 1, "B": 2}])
        out = tmp_path / "out.csv"
        _mod.append_to_csv(df, out)
        text = out.read_text(encoding="utf-8")
        # Pandas index would produce an unnamed first column or "Unnamed: 0"
        assert "Unnamed" not in text

    def test_merge_unions_columns_in_first_seen_order(self, tmp_path: Path):
        # existing: A, B  |  new: B, C  → merged should be A, B, C
        existing_df = pd.DataFrame([{"A": 1, "B": 2}])
        out = tmp_path / "merged.csv"
        existing_df.to_csv(out, index=False)

        new_df = pd.DataFrame([{"B": 3, "C": 4}])
        _mod.append_to_csv(new_df, out)

        combined = pd.read_csv(out)
        assert list(combined.columns) == ["A", "B", "C"], (
            f"Expected first-seen union A,B,C but got {list(combined.columns)}"
        )
        assert len(combined) == 2

    def test_merge_fills_missing_cells_with_nan(self, tmp_path: Path):
        # Row from existing has A and B; new row has only B and C.
        existing_df = pd.DataFrame([{"A": "existing-a", "B": "existing-b"}])
        out = tmp_path / "nan_fill.csv"
        existing_df.to_csv(out, index=False)

        new_df = pd.DataFrame([{"B": "new-b", "C": "new-c"}])
        _mod.append_to_csv(new_df, out)

        combined = pd.read_csv(out)
        # Row 0 (original): C should be NaN
        assert pd.isna(combined.loc[0, "C"])
        # Row 1 (new): A should be NaN
        assert pd.isna(combined.loc[1, "A"])
        # Non-missing cells intact
        assert combined.loc[0, "A"] == "existing-a"
        assert combined.loc[1, "C"] == "new-c"

    def test_zero_byte_existing_file_treated_as_new(self, tmp_path: Path):
        out = tmp_path / "empty.csv"
        out.touch()  # creates a zero-byte file
        assert out.stat().st_size == 0

        df = pd.DataFrame([{"X": 10, "Y": 20}])
        _mod.append_to_csv(df, out)

        written = pd.read_csv(out)
        assert list(written.columns) == ["X", "Y"]
        assert len(written) == 1

    def test_append_to_existing_nonempty_file_adds_rows(self, tmp_path: Path):
        out = tmp_path / "growing.csv"
        df1 = pd.DataFrame([{"A": 1}])
        _mod.append_to_csv(df1, out)

        df2 = pd.DataFrame([{"A": 2}])
        _mod.append_to_csv(df2, out)

        combined = pd.read_csv(out)
        assert len(combined) == 2
        assert list(combined["A"]) == [1, 2]


# ---------------------------------------------------------------------------
# query_workspace (re-exported via mod — proves line-31 re-export is live)
# ---------------------------------------------------------------------------

class TestQueryWorkspace:
    async def test_parses_table_columns_rows_to_list_of_dicts(self):
        client = _mock_la_client(_LA_RESPONSE_ONE_ROW)
        rows = await _mod.query_workspace(client, "tok", "ws-guid", "SecurityAlert | take 1")
        assert len(rows) == 1
        assert rows[0]["AlertName"] == "Suspicious Process"
        assert rows[0]["TimeGenerated"] == "2026-06-01T00:00:00Z"

    async def test_parses_multiple_rows(self):
        client = _mock_la_client(_LA_RESPONSE_TWO_ROWS)
        rows = await _mod.query_workspace(client, "tok", "ws-guid", "SecurityAlert | take 2")
        assert len(rows) == 2
        assert rows[1]["AlertName"] == "Credential Dump"

    async def test_empty_tables_list_returns_empty_list(self):
        client = _mock_la_client({"tables": []})
        rows = await _mod.query_workspace(client, "tok", "ws-guid", "Heartbeat | take 0")
        assert rows == []

    async def test_posts_to_correct_workspace_url(self):
        client = _mock_la_client({"tables": []})
        await _mod.query_workspace(client, "tok", "abc-def-workspace-id", "SecurityAlert")
        called_url = client.post.await_args.args[0]
        assert called_url == "https://api.loganalytics.io/v1/workspaces/abc-def-workspace-id/query"

    async def test_sends_bearer_authorization_header(self):
        client = _mock_la_client({"tables": []})
        await _mod.query_workspace(client, "my-bearer-token", "ws-guid", "SecurityAlert")
        kwargs = client.post.await_args.kwargs
        assert kwargs["headers"]["Authorization"] == "Bearer my-bearer-token"

    async def test_timespan_in_payload_when_kwarg_passed(self):
        client = _mock_la_client({"tables": []})
        await _mod.query_workspace(client, "tok", "ws-guid", "SecurityAlert", timespan="PT24H")
        payload = client.post.await_args.kwargs["json"]
        assert payload.get("timespan") == "PT24H"

    async def test_timespan_absent_from_payload_when_not_passed(self):
        client = _mock_la_client({"tables": []})
        await _mod.query_workspace(client, "tok", "ws-guid", "SecurityAlert")
        payload = client.post.await_args.kwargs["json"]
        assert "timespan" not in payload, (
            "timespan key must not appear in payload when the kwarg is omitted"
        )

    async def test_raise_for_status_propagates_http_status_error(self):
        req = httpx.Request("POST", "https://api.loganalytics.io/v1/workspaces/ws/query")
        err = httpx.HTTPStatusError("403 Forbidden", request=req, response=httpx.Response(403, request=req))
        resp = MagicMock()
        resp.raise_for_status.side_effect = err
        resp.json.return_value = {}
        client = MagicMock()
        client.post = AsyncMock(return_value=resp)

        with pytest.raises(httpx.HTTPStatusError):
            await _mod.query_workspace(client, "tok", "ws-guid", "SecurityAlert")


# ---------------------------------------------------------------------------
# KQL template constants
# ---------------------------------------------------------------------------

class TestKqlTemplates:
    def test_security_alert_kql_contains_table_name(self):
        kql = _mod.SECURITY_ALERT_KQL.format(hours=8)
        assert "SecurityAlert" in kql

    def test_security_alert_kql_contains_hours_substituted(self):
        kql = _mod.SECURITY_ALERT_KQL.format(hours=8)
        assert "ago(8h)" in kql
        assert "{hours}" not in kql

    def test_security_incident_kql_contains_table_name(self):
        kql = _mod.SECURITY_INCIDENT_KQL.format(hours=8)
        assert "SecurityIncident" in kql

    def test_security_incident_kql_contains_hours_substituted(self):
        kql = _mod.SECURITY_INCIDENT_KQL.format(hours=8)
        assert "ago(8h)" in kql
        assert "{hours}" not in kql

    def test_alert_and_incident_templates_target_different_tables(self):
        alert_kql = _mod.SECURITY_ALERT_KQL.format(hours=1)
        incident_kql = _mod.SECURITY_INCIDENT_KQL.format(hours=1)
        assert "SecurityIncident" not in alert_kql
        assert "SecurityAlert" not in incident_kql


# ---------------------------------------------------------------------------
# _parse_args defaults
# ---------------------------------------------------------------------------

class TestParseArgs:
    def test_default_table_is_both(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["prog"])
        args = _mod._parse_args()
        assert args.table == "both"

    def test_default_hours_is_24(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["prog"])
        args = _mod._parse_args()
        assert args.hours == 24

    def test_default_output_csv(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["prog"])
        args = _mod._parse_args()
        assert args.output_csv == "sentinel-alerts.csv"

    def test_no_dry_run_flag(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["prog"])
        args = _mod._parse_args()
        assert not hasattr(args, "dry_run"), "sentinel-alert-export has no --dry-run flag"

    def test_table_choices_accepted(self, monkeypatch):
        for choice in ("SecurityAlert", "SecurityIncident", "both"):
            monkeypatch.setattr(sys, "argv", ["prog", "--table", choice])
            args = _mod._parse_args()
            assert args.table == choice

    def test_hours_override(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["prog", "--hours", "8"])
        args = _mod._parse_args()
        assert args.hours == 8

    def test_output_csv_override(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["prog", "--output-csv", "brief.csv"])
        args = _mod._parse_args()
        assert args.output_csv == "brief.csv"
