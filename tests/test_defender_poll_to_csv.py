"""Tests for kpi-reporting/defender-poll-to-csv.py.

Coverage targets:
  - DefenderClient.run_hunting_query() is used instead of manual httpx calls
  - Results are properly passed to results_to_dataframe()
  - The polling loop uses DefenderClient context manager

Hermetic: DefenderClient is fully mocked (AsyncMock); no network, no credentials.
"""
from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pandas as pd
import pytest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _import_module():
    """Import the hyphenated script under test via importlib."""
    script = Path(__file__).resolve().parent.parent / "kpi-reporting" / "defender-poll-to-csv.py"
    spec = importlib.util.spec_from_file_location("defender_poll_to_csv", script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# DefenderClient integration
# ---------------------------------------------------------------------------

async def test_results_to_dataframe_converts_results_list():
    """results_to_dataframe now accepts a list of results, not a payload dict."""
    mod = _import_module()
    results = [{"FileName": "conhost.exe", "ProcessId": 1234}]

    frame = mod.results_to_dataframe(results)

    assert len(frame) == 1
    assert "FileName" in frame.columns
    assert "ProcessId" in frame.columns
    assert "polled_at_utc" in frame.columns
    assert frame.iloc[0]["FileName"] == "conhost.exe"


# ---------------------------------------------------------------------------
# One-iteration characterization (pre-migration): main() loop runs one query +
# CSV write, then asyncio.sleep's SECOND call raises CancelledError to abort the
# otherwise-infinite loop.
# ---------------------------------------------------------------------------

async def test_run_one_iteration_writes_csv_then_cancels(tmp_path, monkeypatch):
    """run(ctx, ...) polling loop: one query+CSV-write iteration, then CancelledError.

    NOTE: the loop calls sleep() once per completed iteration, AFTER the query + CSV
    write, right before the next iteration's query would start. So raising on sleep's
    FIRST call is what yields exactly one query+write (raising on the second call, as
    a naive reading of "second call" might suggest, would let a second query run first
    since the query precedes the sleep call within each iteration).
    """
    mod = _import_module()

    out_path = tmp_path / "out.csv"

    fake_client = AsyncMock()
    fake_client.run_hunting_query = AsyncMock(
        return_value=[{"FileName": "conhost.exe", "ProcessId": 1234}]
    )
    fake_ctx = MagicMock()
    fake_ctx.client = MagicMock(return_value=fake_client)

    sleep_calls = {"n": 0}

    async def fake_sleep(_seconds):
        sleep_calls["n"] += 1
        if sleep_calls["n"] >= 1:
            raise asyncio.CancelledError()
        return None

    with patch.object(mod.asyncio, "sleep", fake_sleep):
        with pytest.raises(asyncio.CancelledError):
            await mod.run(
                fake_ctx,
                query="DeviceInfo | limit 1",
                interval_seconds=0,
                output_path=out_path,
            )

    assert out_path.exists()
    frame = pd.read_csv(out_path)
    assert len(frame) == 1
    assert frame.iloc[0]["FileName"] == "conhost.exe"
    assert fake_client.run_hunting_query.call_count == 1
    fake_ctx.client.assert_called_once_with("defender")
