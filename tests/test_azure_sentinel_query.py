"""Tests for kpi-reporting/azure-sentinel-query.py."""
from __future__ import annotations

import csv
import importlib.util
import pathlib
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

_SCRIPT = pathlib.Path(__file__).parent.parent / "kpi-reporting" / "azure-sentinel-query.py"
_spec = importlib.util.spec_from_file_location("azure_sentinel_query", _SCRIPT)
assert _spec is not None and _spec.loader is not None
_mod = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("azure_sentinel_query", _mod)
_spec.loader.exec_module(_mod)

_resolve_query = _mod._resolve_query
_write_csv     = _mod._write_csv


# ---------------------------------------------------------------------------
# Import check (SentinelClient)
# ---------------------------------------------------------------------------

def test_module_uses_ctx_built_sentinel_client():
    source = pathlib.Path("kpi-reporting/azure-sentinel-query.py").read_text(encoding="utf-8")
    assert 'ctx.client("sentinel")' in source
    assert "from shared.addons.cli import execute" in source


# ---------------------------------------------------------------------------
# _resolve_query
# ---------------------------------------------------------------------------

class TestResolveQuery:
    def test_inline_query_returned_as_is(self):
        args = MagicMock(query="Heartbeat | take 10", query_file=None, hours=None)
        assert _resolve_query(args) == "Heartbeat | take 10"

    def test_hours_substituted(self):
        args = MagicMock(
            query="SecurityAlert | where TimeGenerated > ago({hours}h)",
            query_file=None,
            hours=8,
        )
        result = _resolve_query(args)
        assert "{hours}" not in result
        assert "ago(8h)" in result

    def test_hours_none_leaves_placeholder_intact(self):
        args = MagicMock(
            query="SecurityAlert | where TimeGenerated > ago({hours}h)",
            query_file=None,
            hours=None,
        )
        result = _resolve_query(args)
        assert "{hours}" in result

    def test_query_file_loaded(self, tmp_path):
        kql_file = tmp_path / "hunt.kql"
        kql_file.write_text("Heartbeat | take 5", encoding="utf-8")
        args = MagicMock(query=None, query_file=kql_file, hours=None)
        assert _resolve_query(args) == "Heartbeat | take 5"

    def test_missing_query_file_exits(self, tmp_path):
        args = MagicMock(query=None, query_file=tmp_path / "missing.kql", hours=None)
        with pytest.raises(SystemExit):
            _resolve_query(args)


# ---------------------------------------------------------------------------
# _write_csv
# ---------------------------------------------------------------------------

class TestWriteCsv:
    def test_rows_written_with_exported_at_column(self, tmp_path):
        rows = [{"Computer": "host1", "Count": 5}, {"Computer": "host2", "Count": 3}]
        out = tmp_path / "out.csv"
        _write_csv(rows, out)
        assert out.exists()
        with out.open(newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            data = list(reader)
        assert len(data) == 2
        assert "exported_at_utc" in data[0]
        assert data[0]["Computer"] == "host1"

    def test_empty_rows_writes_header_only(self, tmp_path):
        out = tmp_path / "empty.csv"
        _write_csv([], out)
        assert out.exists()
        assert "exported_at_utc" in out.read_text(encoding="utf-8")

    def test_output_dir_created(self, tmp_path):
        out = tmp_path / "subdir" / "results.csv"
        _write_csv([{"col": "val"}], out)
        assert out.exists()


# ---------------------------------------------------------------------------
# query_workspace integration (shared.sentinel)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_query_workspace_parses_la_response():
    from shared.sentinel import query_workspace

    la_response = {
        "tables": [{
            "columns": [{"name": "TimeGenerated"}, {"name": "AlertName"}],
            "rows": [["2026-06-02T10:00:00Z", "Suspicious Process"]],
        }]
    }
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = la_response

    mock_client = AsyncMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    rows = await query_workspace(mock_client, "token", "ws-id", "SecurityAlert | take 1")
    assert len(rows) == 1
    assert rows[0]["AlertName"] == "Suspicious Process"
    assert rows[0]["TimeGenerated"] == "2026-06-02T10:00:00Z"


@pytest.mark.asyncio
async def test_query_workspace_empty_tables_returns_empty():
    from shared.sentinel import query_workspace

    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = {"tables": []}

    mock_client = AsyncMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    rows = await query_workspace(mock_client, "token", "ws-id", "Heartbeat | take 0")
    assert rows == []


@pytest.mark.asyncio
async def test_query_workspace_passes_timespan():
    from shared.sentinel import query_workspace

    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = {"tables": []}

    mock_client = AsyncMock()
    mock_client.post = AsyncMock(return_value=mock_resp)

    await query_workspace(mock_client, "tok", "ws", "Heartbeat", timespan="PT1H")
    call_json = mock_client.post.call_args.kwargs["json"]
    assert call_json.get("timespan") == "PT1H"
