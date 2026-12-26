"""Hermetic tests for the credential-access hunt module (T1003 / T1558)."""
from __future__ import annotations

import sys
from pathlib import Path

_HUNT_DIR = Path(__file__).resolve().parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from workflows._harness import _NORM_COLS  # noqa: E402
from workflows import credential_access as ca  # noqa: E402


def test_metadata():
    assert ca.name == "credential-access"
    assert "T1003" in ca.mitre


def test_build_queries_two_platforms():
    q = ca.build_queries({"hours": 12})
    assert set(q) == {"defender", "sentinel"}
    assert "ago(12h)" in q["defender"] and "DeviceProcessEvents" in q["defender"]
    assert "comsvcs.dll" in q["defender"]                 # LSASS minidump signal
    assert "4769" in q["sentinel"] and "0x17" in q["sentinel"]  # RC4 Kerberoasting


def test_normalize_defender_process():
    raw = [{
        "Timestamp": "2026-06-06T03:00:00Z", "DeviceName": "WS01", "AccountName": "svc-bkp",
        "FileName": "rundll32.exe", "ProcessCommandLine": "rundll32 comsvcs.dll MiniDump",
        "FolderPath": "C:\\Windows\\System32\\rundll32.exe", "SHA256": "", "SHA1": "abc123",
    }]
    row = ca.normalize(raw, "defender")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["platform"] == "defender" and row["event-type"] == "process"
    assert row["hostname"] == "WS01"
    assert row["process-name"] == "rundll32.exe"
    assert row["sha256"] == "abc123"                      # SHA256 empty -> SHA1 fallback


def test_normalize_sentinel_kerberos():
    raw = [{
        "TimeGenerated": "2026-06-06T04:00:00Z", "Computer": "DC01",
        "TargetUserName": "sqlsvc", "ServiceName": "MSSQLSvc/db01",
        "IpAddress": "10.0.0.9", "TicketEncryptionType": "0x17",
    }]
    row = ca.normalize(raw, "sentinel")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["platform"] == "sentinel" and row["event-type"] == "kerberos"
    assert row["upn"] == "sqlsvc"
    assert "MSSQLSvc/db01" in row["description"]
