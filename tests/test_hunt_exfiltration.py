"""Hermetic tests for the exfiltration hunt module (T1048 / T1567)."""
from __future__ import annotations

import sys
from pathlib import Path

_HUNT_DIR = Path(__file__).resolve().parent.parent / "threat-hunting"
sys.path.insert(0, str(_HUNT_DIR))

from workflows._harness import _NORM_COLS  # noqa: E402
from workflows import exfiltration as ex  # noqa: E402


def test_metadata():
    assert ex.name == "exfiltration"
    assert "T1048" in ex.mitre


def test_build_queries_defender_only():
    q = ex.build_queries({"hours": 48})
    assert set(q) == {"defender"}
    kql = q["defender"]
    assert "ago(48h)" in kql
    assert "dropbox.com" in kql
    assert "RemotePort in (21, 22)" in kql               # FTP/SCP egress


def test_normalize_exfil_candidate():
    raw = [{
        "DeviceName": "WS07", "RemoteUrl": "dropbox.com", "RemoteIP": "162.125.1.1",
        "InitiatingProcessFileName": "powershell.exe", "ConnCount": 30,
        "FirstSeen": "2026-06-06T00:00:00Z", "LastSeen": "2026-06-06T01:00:00Z",
    }]
    row = ex.normalize(raw, "defender")[0]
    assert set(row.keys()) == set(_NORM_COLS)
    assert row["event-type"] == "exfil-candidate"
    assert row["dest-ip"] == "162.125.1.1"
    assert "dropbox.com" in row["description"]
