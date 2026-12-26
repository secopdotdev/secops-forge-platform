"""Hermetic tests for the persistence hunt module (T1547 / T1053 / T1543)."""
from __future__ import annotations

import sys
from pathlib import Path

_HUNT_DIR = Path(__file__).resolve().parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from workflows._harness import _NORM_COLS  # noqa: E402
from workflows import persistence as ps  # noqa: E402


def test_metadata():
    assert ps.name == "persistence"
    assert "T1547" in ps.mitre


def test_build_queries_two_platforms():
    q = ps.build_queries({"hours": 24})
    assert set(q) == {"defender", "sentinel"}
    assert "CurrentVersion\\Run" in q["defender"]
    assert "schtasks.exe" in q["defender"]
    assert "7045" in q["sentinel"]


def test_normalize_defender_registry():
    raw = [{
        "Timestamp": "2026-06-06T07:00:00Z", "HuntEventType": "registry", "DeviceName": "WS04",
        "Detail": "HKLM\\...\\Run :: Updater = C:\\evil.exe", "InitiatingProcessFileName": "reg.exe",
        "Account": "SYSTEM",
    }]
    row = ps.normalize(raw, "defender")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["event-type"] == "registry" and row["source-table"] == "DeviceRegistryEvents"
    assert "Updater" in row["description"]


def test_normalize_defender_scheduled_task():
    raw = [{
        "Timestamp": "2026-06-06T07:30:00Z", "HuntEventType": "scheduled-task", "DeviceName": "WS04",
        "Detail": "schtasks /create /tn evil /tr c:\\evil.exe", "InitiatingProcessFileName": "cmd.exe",
        "Account": "admin",
    }]
    row = ps.normalize(raw, "defender")[0]
    assert row["event-type"] == "scheduled-task" and row["source-table"] == "DeviceProcessEvents"


def test_normalize_sentinel_service():
    raw = [{
        "TimeGenerated": "2026-06-06T08:00:00Z", "Computer": "SRV05", "ServiceName": "EvilSvc",
        "ServiceFileName": "C:\\evil.exe", "ServiceType": "kernel", "Account": "SYSTEM",
    }]
    row = ps.normalize(raw, "sentinel")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["event-type"] == "service"
    assert row["process-name"] == "EvilSvc"
