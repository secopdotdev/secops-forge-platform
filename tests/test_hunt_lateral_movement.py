"""Hermetic tests for the lateral-movement hunt module (T1021).

Includes the LogonType landmine assertion (spec §9/§10): Defender query uses the STRING enum
and must NOT use the int form; Sentinel query uses the INT form.
"""
from __future__ import annotations

import sys
from pathlib import Path

_HUNT_DIR = Path(__file__).resolve().parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from workflows._harness import _NORM_COLS  # noqa: E402
from workflows import lateral_movement as lm  # noqa: E402


def test_metadata():
    assert lm.name == "lateral-movement"
    assert lm.mitre == "T1021"


def test_logontype_landmine():
    q = lm.build_queries({"hours": 24})
    assert set(q) == {"defender", "sentinel"}
    # Defender AH: string enum, NOT (3, 10)
    assert '"RemoteInteractive"' in q["defender"]
    assert "(3, 10)" not in q["defender"]
    assert "DeviceLogonEvents" in q["defender"]
    # Sentinel: int enum
    assert "LogonType in (3, 10)" in q["sentinel"]
    assert "SecurityEvent" in q["sentinel"]


def test_normalize_defender_logon():
    raw = [{
        "Timestamp": "2026-06-06T05:00:00Z", "DeviceName": "WS02", "AccountName": "admin",
        "RemoteIP": "10.0.0.5", "RemoteDeviceName": "WS01", "LogonType": "RemoteInteractive",
        "InitiatingProcessFileName": "mstsc.exe",
    }]
    row = lm.normalize(raw, "defender")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["platform"] == "defender" and row["event-type"] == "logon"
    assert row["hostname"] == "WS02"
    assert row["source-ip"] == "10.0.0.5"
    assert "RemoteInteractive" in row["description"]


def test_normalize_sentinel_logon():
    raw = [{
        "TimeGenerated": "2026-06-06T06:00:00Z", "Computer": "SRV03", "Account": "CORP\\admin",
        "IpAddress": "10.0.0.7", "LogonType": 10, "LogonProcessName": "User32",
    }]
    row = lm.normalize(raw, "sentinel")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["platform"] == "sentinel" and row["event-type"] == "logon"
    assert row["upn"] == "CORP\\admin"
