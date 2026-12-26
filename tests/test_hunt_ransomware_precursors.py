"""Hermetic tests for the ransomware-precursors hunt module (T1490 / T1486)."""
from __future__ import annotations

import sys
from pathlib import Path

_HUNT_DIR = Path(__file__).resolve().parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from workflows._harness import _NORM_COLS  # noqa: E402
from workflows import ransomware_precursors as rp  # noqa: E402


def test_metadata():
    assert rp.name == "ransomware-precursors"
    assert "T1490" in rp.mitre


def test_build_queries_defender_only():
    q = rp.build_queries({"hours": 24})
    assert set(q) == {"defender"}
    kql = q["defender"]
    assert "vssadmin.exe" in kql and "shadowcopy delete" in kql
    assert "DeviceFileEvents" in kql and "RenameCount" in kql


def test_normalize_recovery_tamper():
    raw = [{
        "Timestamp": "2026-06-06T10:00:00Z", "HuntEventType": "recovery-tamper", "DeviceName": "WS08",
        "FileName": "vssadmin.exe", "Detail": "vssadmin delete shadows /all /quiet",
        "InitiatingProcessFileName": "cmd.exe", "RenameCount": 0,
    }]
    row = rp.normalize(raw, "defender")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["event-type"] == "recovery-tamper"
    assert row["source-table"] == "DeviceProcessEvents"
    assert row["process-name"] == "vssadmin.exe"
    assert "delete shadows" in row["command-line"]


def test_normalize_mass_rename():
    raw = [{
        "Timestamp": "2026-06-06T10:05:00Z", "HuntEventType": "mass-rename", "DeviceName": "WS08",
        "FileName": "", "Detail": "", "InitiatingProcessFileName": "evil.exe", "RenameCount": 873,
    }]
    row = rp.normalize(raw, "defender")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["event-type"] == "mass-rename"
    assert row["source-table"] == "DeviceFileEvents"
    assert "873" in row["description"]
